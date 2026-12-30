package tunnel

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Stream multiplexer frame layout (inside the reliable KCP stream):
//
//	[type u8][streamID u32][length u16][payload]
//
// Control frames (PING/PONG) use streamID 0.
const (
	frameHeaderLen = 7
	maxFrameData   = 16 * 1024

	frameSYN       byte = 1
	frameDATA      byte = 2
	frameFIN       byte = 3
	frameRST       byte = 4
	framePING      byte = 5
	framePONG      byte = 6
	frameUDP       byte = 7  // [flowID u32][port u16][payload]
	frameLAN       byte = 8  // legacy raw LAN announcement (owner = host)
	frameROSTER    byte = 9  // binary member list (host -> clients)
	frameSYNTarget byte = 10 // [port u16][targetLen u8][target login]: player -> host -> another player's service
	frameLAN2      byte = 11 // [ownerLen u8][owner login][raw LAN announcement]

	udpHeaderLen = 4 + 2
	maxTargetLen = 64

	pingInterval     = 3 * time.Second
	maxStreamsPerMux = 64
	streamQueueSize  = 64
)

var (
	// ErrMuxClosed is returned when the mux (or its KCP session) is gone.
	ErrMuxClosed = errors.New("tunnel: mux closed")
	// ErrStreamClosed is returned when a stream was reset or its mux closed.
	ErrStreamClosed = errors.New("tunnel: stream closed")
	// ErrTooManyStreams is returned when the per-player stream limit is hit.
	ErrTooManyStreams = errors.New("tunnel: too many streams")
)

// Mux multiplexes independent TCP connections, UDP datagrams, LAN discovery
// announcements and roster updates over one reliable session.
type Mux struct {
	conn io.ReadWriteCloser
	// isClient selects the stream-ID parity: client-opened streams use odd IDs,
	// host-opened streams use even IDs, so both sides may open streams at once.
	isClient   bool
	onOpen     func(*Stream, uint16)
	targetOpen func(*Stream, uint16, string)
	writeMu    sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*Stream
	nextID  uint32
	closed  bool

	handlersMu   sync.RWMutex
	udpHandler   func(flowID uint32, port uint16, data []byte)
	lanHandler   func(owner string, data []byte)
	rosterHandle func(data []byte)

	pingNs    atomic.Int64
	closeCh   chan struct{}
	closeOnce sync.Once
	readDone  chan struct{}
}

// NewMux starts a multiplexer over conn. onOpen is called in a new goroutine
// for every SYN opened by the peer with the requested target port; the
// callback must validate the port, dial the local service and pump the stream
// (or call Abort). Both sides may open streams: the client uses odd stream IDs,
// the host uses even ones.
func NewMux(conn io.ReadWriteCloser, isClient bool, onOpen func(*Stream, uint16)) *Mux {
	m := &Mux{
		conn:     conn,
		isClient: isClient,
		onOpen:   onOpen,
		streams:  make(map[uint32]*Stream),
		closeCh:  make(chan struct{}),
		readDone: make(chan struct{}),
	}
	if isClient {
		m.nextID = 1
	} else {
		m.nextID = 2
	}
	go m.readLoop()
	go m.pingLoop()
	return m
}

// SetUDPHandler installs the callback for incoming UDP relay frames
// (flowID, target port on the host side or 0 in replies, datagram payload).
func (m *Mux) SetUDPHandler(h func(flowID uint32, port uint16, data []byte)) {
	m.handlersMu.Lock()
	m.udpHandler = h
	m.handlersMu.Unlock()
}

// SetLANHandler installs the callback for LAN discovery announcements. owner
// is the login of the player whose PC hosts the announced server, or "" when
// the server runs on the host itself (or for legacy raw LAN frames).
func (m *Mux) SetLANHandler(h func(owner string, data []byte)) {
	m.handlersMu.Lock()
	m.lanHandler = h
	m.handlersMu.Unlock()
}

// SetTargetHandler installs the host-side callback for frameSYNTarget: a player
// asks the host to connect a stream to another player's announced local port.
func (m *Mux) SetTargetHandler(h func(st *Stream, port uint16, target string)) {
	m.targetOpen = h
}

// SetRosterHandler installs the callback for member list updates.
func (m *Mux) SetRosterHandler(h func(data []byte)) {
	m.handlersMu.Lock()
	m.rosterHandle = h
	m.handlersMu.Unlock()
}

// SendUDP sends one datagram for flowID. On the client->host direction port is
// the target service port on the host; host->client replies use port 0.
func (m *Mux) SendUDP(flowID uint32, port uint16, data []byte) error {
	if len(data) > maxFrameData-udpHeaderLen {
		return fmt.Errorf("tunnel: UDP datagram too large (%d)", len(data))
	}
	b := make([]byte, udpHeaderLen+len(data))
	binary.BigEndian.PutUint32(b[0:4], flowID)
	binary.BigEndian.PutUint16(b[4:6], port)
	copy(b[udpHeaderLen:], data)
	return m.writeFrame(frameUDP, 0, b)
}

// SendLAN forwards a raw LAN discovery announcement to the peer (legacy frame,
// the host treats the sender as the owner; host -> clients uses SendLANOwned).
func (m *Mux) SendLAN(data []byte) error {
	return m.writeFrame(frameLAN, 0, data)
}

// SendLANOwned forwards a LAN discovery announcement together with the login
// of the player whose PC hosts the announced server. An empty owner means the
// server runs on the host itself.
func (m *Mux) SendLANOwned(owner string, data []byte) error {
	if len(owner) > maxTargetLen {
		owner = owner[:maxTargetLen]
	}
	if len(data) == 0 || len(data) > maxFrameData-1-len(owner) {
		return fmt.Errorf("tunnel: LAN announcement too large (%d)", len(data))
	}
	b := make([]byte, 1+len(owner)+len(data))
	b[0] = byte(len(owner))
	copy(b[1:], owner)
	copy(b[1+len(owner):], data)
	return m.writeFrame(frameLAN2, 0, b)
}

// SendRoster sends a serialized member list to the peer.
func (m *Mux) SendRoster(data []byte) error {
	return m.writeFrame(frameROSTER, 0, data)
}

// openStream allocates a local stream ID (odd on the client, even on the host)
// and sends it with the given frame type and payload.
func (m *Mux) openStream(typ byte, payload []byte) (*Stream, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrMuxClosed
	}
	if len(m.streams) >= maxStreamsPerMux {
		m.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	id := m.nextID
	m.nextID += 2
	if m.nextID == 0 {
		m.nextID = 2
	}
	st := newStream(m, id)
	m.streams[id] = st
	m.mu.Unlock()
	if err := m.writeFrame(typ, id, payload); err != nil {
		m.removeStream(id, st)
		st.closeLocal()
		return nil, err
	}
	return st, nil
}

// OpenStream opens a new TCP stream to the given service port on the peer:
// on the client it reaches a local service on the host, on the host it reaches
// a local service on the player's PC (used for LAN servers hosted by players).
func (m *Mux) OpenStream(port uint16) (*Stream, error) {
	if port == 0 {
		return nil, errors.New("tunnel: stream port must not be zero")
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	return m.openStream(frameSYN, portBuf[:])
}

// OpenStreamTo (client side) opens a stream to a service announced by another
// player: the host resolves target (login) and relays the stream to that
// player's PC (its LAN-exposed port).
func (m *Mux) OpenStreamTo(port uint16, target string) (*Stream, error) {
	if port == 0 {
		return nil, errors.New("tunnel: stream port must not be zero")
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return m.OpenStream(port)
	}
	if len(target) > maxTargetLen {
		return nil, errors.New("tunnel: target login too long")
	}
	payload := make([]byte, 3+len(target))
	binary.BigEndian.PutUint16(payload[0:2], port)
	payload[2] = byte(len(target))
	copy(payload[3:], target)
	return m.openStream(frameSYNTarget, payload)
}

// StreamCount returns the number of active streams.
func (m *Mux) StreamCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// PingMs returns the latest measured PING/PONG round-trip time in milliseconds
// (0 if no PONG has arrived yet).
func (m *Mux) PingMs() int {
	ns := m.pingNs.Load()
	if ns <= 0 {
		return 0
	}
	ms := ns / int64(time.Millisecond)
	if ms < 1 {
		ms = 1
	}
	return int(ms)
}

// Done is closed when the read loop has exited.
func (m *Mux) Done() <-chan struct{} { return m.readDone }

// Close closes the mux, its streams and the underlying session.
func (m *Mux) Close() error {
	m.closeOnce.Do(func() {
		close(m.closeCh)
		m.mu.Lock()
		m.closed = true
		streams := make([]*Stream, 0, len(m.streams))
		for _, s := range m.streams {
			streams = append(streams, s)
		}
		m.streams = make(map[uint32]*Stream)
		m.mu.Unlock()
		for _, s := range streams {
			s.closeLocal()
		}
		_ = m.conn.Close()
	})
	return nil
}

func (m *Mux) writeFrame(typ byte, id uint32, payload []byte) error {
	if len(payload) > maxFrameData {
		return fmt.Errorf("tunnel: frame too large (%d)", len(payload))
	}
	frame := make([]byte, frameHeaderLen+len(payload))
	frame[0] = typ
	binary.BigEndian.PutUint32(frame[1:5], id)
	binary.BigEndian.PutUint16(frame[5:7], uint16(len(payload)))
	copy(frame[frameHeaderLen:], payload)
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	select {
	case <-m.closeCh:
		return ErrMuxClosed
	default:
	}
	if _, err := m.conn.Write(frame); err != nil {
		return err
	}
	return nil
}

func (m *Mux) stream(id uint32) *Stream {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.streams[id]
}

func (m *Mux) removeStream(id uint32, st *Stream) {
	m.mu.Lock()
	if cur, ok := m.streams[id]; ok && cur == st {
		delete(m.streams, id)
	}
	m.mu.Unlock()
}

// validPeerID checks that a stream ID was allocated by the peer: the client
// allocates odd IDs, the host allocates even IDs.
func (m *Mux) validPeerID(id uint32) bool {
	if id == 0 {
		return false
	}
	if m.isClient {
		return id%2 == 0
	}
	return id%2 == 1
}

// acceptStream registers an incoming peer-initiated stream; returns nil if the
// ID is invalid/duplicated or the stream limit is reached.
func (m *Mux) acceptStream(id uint32) *Stream {
	if !m.validPeerID(id) {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	if _, exists := m.streams[id]; exists {
		m.mu.Unlock()
		return nil
	}
	if len(m.streams) >= maxStreamsPerMux {
		m.mu.Unlock()
		_ = m.writeFrame(frameRST, id, nil)
		return nil
	}
	st := newStream(m, id)
	m.streams[id] = st
	m.mu.Unlock()
	return st
}

func (m *Mux) handleSYN(id uint32, payload []byte) {
	if len(payload) != 2 {
		return
	}
	port := binary.BigEndian.Uint16(payload)
	if port == 0 {
		return
	}
	st := m.acceptStream(id)
	if st == nil {
		return
	}
	onOpen := m.onOpen
	if onOpen == nil {
		st.Abort()
		return
	}
	go onOpen(st, port)
}

// handleTargetSYN handles a player's request to reach another player's local
// service (frameSYNTarget: [port u16][targetLen u8][target login]). Only the
// host routes such streams.
func (m *Mux) handleTargetSYN(id uint32, payload []byte) {
	if m.isClient || len(payload) < 4 {
		return
	}
	port := binary.BigEndian.Uint16(payload[0:2])
	tlen := int(payload[2])
	if port == 0 || tlen == 0 || tlen > maxTargetLen || len(payload) != 3+tlen {
		return
	}
	target := string(payload[3 : 3+tlen])
	st := m.acceptStream(id)
	if st == nil {
		return
	}
	onOpen := m.targetOpen
	if onOpen == nil {
		st.Abort()
		return
	}
	go onOpen(st, port, target)
}

func (m *Mux) readLoop() {
	defer close(m.readDone)
	defer m.Close()
	r := bufio.NewReaderSize(m.conn, 4*maxFrameData)
	hdr := make([]byte, frameHeaderLen)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			return
		}
		typ := hdr[0]
		id := binary.BigEndian.Uint32(hdr[1:5])
		length := int(binary.BigEndian.Uint16(hdr[5:7]))
		var payload []byte
		if length > 0 {
			if length > maxFrameData+8 {
				return
			}
			payload = make([]byte, length)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
		}
		switch typ {
		case frameSYN:
			m.handleSYN(id, payload)
		case frameSYNTarget:
			m.handleTargetSYN(id, payload)
		case frameDATA:
			if length == 0 {
				continue
			}
			if st := m.stream(id); st != nil {
				st.pushData(payload)
			}
		case frameFIN:
			if length != 0 {
				return
			}
			if st := m.stream(id); st != nil {
				st.handleRemoteFIN()
			}
		case frameRST:
			if st := m.stream(id); st != nil {
				st.abortFromPeer()
			}
		case framePING:
			if length != 8 {
				continue
			}
			_ = m.writeFrame(framePONG, 0, payload)
		case framePONG:
			if length != 8 {
				continue
			}
			sent := int64(binary.BigEndian.Uint64(payload))
			if rtt := time.Since(time.Unix(0, sent)); rtt > 0 {
				m.pingNs.Store(int64(rtt))
			}
		case frameUDP:
			if length < udpHeaderLen {
				continue
			}
			flowID := binary.BigEndian.Uint32(payload[0:4])
			port := binary.BigEndian.Uint16(payload[4:6])
			m.handlersMu.RLock()
			h := m.udpHandler
			m.handlersMu.RUnlock()
			if h != nil {
				h(flowID, port, payload[udpHeaderLen:])
			}
		case frameLAN:
			if length == 0 {
				continue
			}
			m.handlersMu.RLock()
			h := m.lanHandler
			m.handlersMu.RUnlock()
			if h != nil {
				h("", payload) // legacy frame: server on the host
			}
		case frameLAN2:
			if length < 2 {
				continue
			}
			ownerLen := int(payload[0])
			if ownerLen > maxTargetLen || len(payload) < 1+ownerLen+1 {
				continue
			}
			owner := string(payload[1 : 1+ownerLen])
			data := payload[1+ownerLen:]
			m.handlersMu.RLock()
			h := m.lanHandler
			m.handlersMu.RUnlock()
			if h != nil {
				h(owner, data)
			}
		case frameROSTER:
			if length == 0 {
				continue
			}
			m.handlersMu.RLock()
			h := m.rosterHandle
			m.handlersMu.RUnlock()
			if h != nil {
				h(payload)
			}
		default:
			return
		}
	}
}

func (m *Mux) pingLoop() {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	m.sendPing()
	for {
		select {
		case <-m.closeCh:
			return
		case <-t.C:
			m.sendPing()
		}
	}
}

func (m *Mux) sendPing() {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	_ = m.writeFrame(framePING, 0, b[:])
}

// Stream is one reliable, ordered, bidirectional byte stream inside a Mux.
type Stream struct {
	id         uint32
	mux        *Mux
	inCh       chan []byte
	done       chan struct{}
	remoteDone chan struct{}

	writeMu   sync.Mutex
	closeOnce sync.Once
	reset     atomic.Bool
	remoteFIN atomic.Bool

	readMu  sync.Mutex
	readBuf []byte

	mu       sync.Mutex
	localFIN bool
	closed   bool
}

func newStream(m *Mux, id uint32) *Stream {
	return &Stream{
		id:         id,
		mux:        m,
		inCh:       make(chan []byte, streamQueueSize),
		done:       make(chan struct{}),
		remoteDone: make(chan struct{}),
	}
}

func (s *Stream) finish() {
	s.closeOnce.Do(func() {
		close(s.done)
		if s.mux != nil {
			s.mux.removeStream(s.id, s)
		}
	})
}

// ID returns the stream identifier.
func (s *Stream) ID() uint32 { return s.id }

// Write sends p in DATA frames.
func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxFrameData {
			chunk = chunk[:maxFrameData]
		}
		s.mu.Lock()
		bad := s.closed || s.localFIN
		s.mu.Unlock()
		if bad || s.reset.Load() {
			return written, ErrStreamClosed
		}
		if err := s.mux.writeFrame(frameDATA, s.id, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// Read returns payload bytes from the peer. After the peer's FIN and all
// buffered data it returns io.EOF. A reset or mux shutdown returns
// ErrStreamClosed.
func (s *Stream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for len(s.readBuf) == 0 {
		if s.reset.Load() {
			return 0, ErrStreamClosed
		}
		select {
		case msg := <-s.inCh:
			if s.reset.Load() {
				return 0, ErrStreamClosed
			}
			s.readBuf = msg
		case <-s.remoteDone:
			// The peer half-closed: deliver everything already queued (DATA
			// frames precede FIN on the reliable stream), then EOF.
			if s.reset.Load() {
				return 0, ErrStreamClosed
			}
			select {
			case msg := <-s.inCh:
				if s.reset.Load() {
					return 0, ErrStreamClosed
				}
				s.readBuf = msg
				continue
			default:
			}
			return 0, io.EOF
		case <-s.done:
			if s.reset.Load() {
				return 0, ErrStreamClosed
			}
			select {
			case msg := <-s.inCh:
				s.readBuf = msg
				continue
			default:
			}
			if s.remoteFIN.Load() {
				return 0, io.EOF
			}
			return 0, ErrStreamClosed
		}
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

// CloseWrite half-closes the stream: no more DATA will be sent and a FIN is
// transmitted. Reading from the peer remains possible until its FIN arrives.
func (s *Stream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	if s.closed || s.localFIN {
		s.mu.Unlock()
		return nil
	}
	s.localFIN = true
	s.mu.Unlock()
	// Always transmit our FIN, even if the peer's FIN has already arrived;
	// otherwise the peer would wait forever for our half-close.
	if err := s.mux.writeFrame(frameFIN, s.id, nil); err != nil {
		s.Abort()
		return err
	}
	if s.remoteFIN.Load() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.finish()
	}
	return nil
}

// Abort resets the stream (sends RST) and wakes all readers/writers.
func (s *Stream) Abort() {
	s.mu.Lock()
	if s.closed {
		s.reset.Store(true)
		s.mu.Unlock()
		s.finish()
		return
	}
	s.reset.Store(true)
	s.closed = true
	s.mu.Unlock()
	s.finish()
	_ = s.mux.writeFrame(frameRST, s.id, nil)
}

// Close aborts the stream.
func (s *Stream) Close() error {
	s.Abort()
	return nil
}

func (s *Stream) pushData(b []byte) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	select {
	case s.inCh <- b:
	default:
		// The consumer is too slow: reset this stream instead of blocking the
		// whole multiplexer and growing memory without bound.
		s.Abort()
	}
}

func (s *Stream) handleRemoteFIN() {
	s.mu.Lock()
	if s.closed || s.remoteFIN.Load() {
		s.mu.Unlock()
		return
	}
	s.remoteFIN.Store(true)
	close(s.remoteDone)
	both := s.localFIN
	if both {
		s.closed = true
	}
	s.mu.Unlock()
	if both {
		s.finish()
	}
}

func (s *Stream) abortFromPeer() {
	s.reset.Store(true)
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.finish()
}

func (s *Stream) closeLocal() {
	s.reset.Store(true)
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.finish()
}

// PumpTCP copies bytes in both directions between a TCP connection and a mux
// stream, propagating half-close (FIN) and abort (RST), and closes the TCP
// connection when both directions are finished.
func PumpTCP(tcp net.Conn, st *Stream) {
	var wg sync.WaitGroup
	wg.Add(2)

	// TCP -> stream. When the TCP reader sees EOF or an error, send FIN.
	go func() {
		defer wg.Done()
		defer st.CloseWrite()
		buf := make([]byte, maxFrameData)
		for {
			n, err := tcp.Read(buf)
			if n > 0 {
				if _, werr := st.Write(buf[:n]); werr != nil {
					_ = tcp.Close()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// Stream -> TCP.
	go func() {
		defer wg.Done()
		buf := make([]byte, maxFrameData)
		gotEOF := false
		for {
			n, err := st.Read(buf)
			if n > 0 {
				if _, werr := tcp.Write(buf[:n]); werr != nil {
					st.Abort()
					_ = tcp.Close()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					gotEOF = true
				} else {
					st.Abort()
				}
				break
			}
		}
		if gotEOF {
			if cw, ok := tcp.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			} else {
				_ = tcp.Close()
			}
		} else {
			_ = tcp.Close()
		}
	}()

	wg.Wait()
	_ = tcp.Close()
}

// PumpStreams copies bytes in both directions between two mux streams
// (host relaying between two players), propagating half-close (FIN) and
// aborting on errors.
func PumpStreams(a, b *Stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(src, dst *Stream) {
		defer wg.Done()
		buf := make([]byte, maxFrameData)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					dst.Abort()
					src.Abort()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = dst.CloseWrite()
				} else {
					dst.Abort()
				}
				return
			}
		}
	}
	go copyDir(a, b)
	go copyDir(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
