package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"runet/internal/crypto"
)

const (
	sessionMTU           = 1200
	maxKCPMessage        = 32 * 1024
	defaultMaxQueuedSegs = 512
	defaultIdleTimeout   = 35 * time.Second
	recvQueueSize        = 128
	inQueueSize          = 256
	keepAliveInterval    = 10 * time.Second
)

var (
	// ErrSessionClosed is returned when a session is closed locally.
	ErrSessionClosed = errors.New("tunnel: session closed")
	// ErrKicked is returned when the host kicked this client.
	ErrKicked = errors.New("tunnel: kicked by host")
	// ErrIdleTimeout is returned when no valid packet arrived from the peer
	// for defaultIdleTimeout (missing keep-alives / peer went offline).
	ErrIdleTimeout = errors.New("tunnel: peer timed out")
)

// replayWindow is a 128-packet sliding anti-replay window for AEAD counters.
type replayWindow struct {
	init   bool
	max    uint64
	lo, hi uint64 // bit d set => counter (max-d) has been accepted
}

func (w *replayWindow) check(c uint64) bool {
	if !w.init || c > w.max {
		return true
	}
	d := w.max - c
	if d >= 128 {
		return false
	}
	if d < 64 {
		return w.lo&(1<<d) == 0
	}
	return w.hi&(1<<(d-64)) == 0
}

func (w *replayWindow) accept(c uint64) {
	if !w.init {
		w.init, w.max, w.lo, w.hi = true, c, 1, 0
		return
	}
	if c > w.max {
		shift := c - w.max
		switch {
		case shift >= 128:
			w.lo, w.hi = 1, 0
		case shift >= 64:
			w.hi = w.lo << (shift - 64)
			w.lo = 1
		default:
			w.hi = (w.hi << shift) | (w.lo >> (64 - shift))
			w.lo = (w.lo << shift) | 1
		}
		w.max = c
		return
	}
	d := w.max - c
	if d >= 128 {
		return
	}
	if d < 64 {
		w.lo |= 1 << d
	} else {
		w.hi |= 1 << (d - 64)
	}
}

// kcpSession is a reliable, ordered, encrypted message stream over UDP: KCP
// (ARQ) on top of a shared UDP socket, every KCP packet sealed separately
// with ChaCha20-Poly1305 using a per-direction key and counter nonce.
type kcpSession struct {
	conv        uint32
	remote      *net.UDPAddr
	writeTo     func(pkt []byte, addr *net.UDPAddr) error
	idleTimeout time.Duration
	maxQueued   int

	kcp  *kcp.KCP
	mu   sync.Mutex // guards kcp state and closed
	cond *sync.Cond

	sendMu      sync.Mutex
	sendKey     [32]byte
	recvKey     [32]byte
	sendCounter uint64

	recvMu sync.Mutex
	replay replayWindow

	readMu  sync.Mutex
	readBuf []byte

	inCh   chan []byte
	recvCh chan []byte

	closeCh   chan struct{}
	closeOnce sync.Once
	done      chan struct{}

	reasonMu  sync.Mutex
	reason    error
	kicked    atomic.Bool
	lastRecv  atomic.Int64 // unix nanos of last authenticated packet
	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64
	createdAt time.Time
}

func newKCPSession(conv uint32, sendKey, recvKey [32]byte, remote *net.UDPAddr, writeTo func([]byte, *net.UDPAddr) error, idleTimeout time.Duration) *kcpSession {
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	s := &kcpSession{
		conv:        conv,
		remote:      remote,
		writeTo:     writeTo,
		idleTimeout: idleTimeout,
		maxQueued:   defaultMaxQueuedSegs,
		sendKey:     sendKey,
		recvKey:     recvKey,
		inCh:        make(chan []byte, inQueueSize),
		recvCh:      make(chan []byte, recvQueueSize),
		closeCh:     make(chan struct{}),
		done:        make(chan struct{}),
		createdAt:   time.Now(),
	}
	s.cond = sync.NewCond(&s.mu)
	s.kcp = kcp.NewKCP(conv, func(buf []byte, size int) {
		// Called from Send/Update/Input with s.mu held.
		_ = s.sendPacket(PktData, buf[:size])
	})
	s.kcp.SetMtu(sessionMTU)
	s.kcp.NoDelay(1, 10, 2, 1)
	s.kcp.WndSize(128, 128)
	s.lastRecv.Store(time.Now().UnixNano())
	go s.loop()
	return s
}

func (s *kcpSession) isClosed() bool {
	select {
	case <-s.closeCh:
		return true
	default:
		return false
	}
}

func (s *kcpSession) setReason(err error) {
	s.reasonMu.Lock()
	if s.reason == nil {
		s.reason = err
	}
	s.reasonMu.Unlock()
}

func (s *kcpSession) closeReason() error {
	s.reasonMu.Lock()
	defer s.reasonMu.Unlock()
	if s.reason != nil {
		return s.reason
	}
	return ErrSessionClosed
}

func (s *kcpSession) closeWithReason(err error) {
	s.setReason(err)
	s.closeOnce.Do(func() { close(s.closeCh) })
	s.mu.Lock()
	s.cond.Broadcast()
	s.mu.Unlock()
}

// Close terminates the session and wakes all blocked Read/Write calls.
func (s *kcpSession) Close() error {
	s.closeWithReason(ErrSessionClosed)
	return nil
}

// Done is closed after the session loop has exited.
func (s *kcpSession) Done() <-chan struct{} { return s.done }

// Kicked reports whether a Kick packet was received from the host.
func (s *kcpSession) Kicked() bool { return s.kicked.Load() }

// Stats returns cumulative encrypted wire bytes for this session.
func (s *kcpSession) Stats() (sent, recv uint64) {
	return s.bytesSent.Load(), s.bytesRecv.Load()
}

// sendPacket encrypts plaintext and writes one UDP datagram of the form
// [type][conv][counter][ciphertext+tag] with the header as AEAD AAD.
func (s *kcpSession) sendPacket(pktType byte, plaintext []byte) error {
	if len(plaintext) == 0 {
		return nil
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.isClosed() {
		return s.closeReason()
	}
	hdr := make([]byte, sessionHeaderLen)
	hdr[0] = pktType
	binary.BigEndian.PutUint32(hdr[1:5], s.conv)
	counter := s.sendCounter
	s.sendCounter++ // consumed even if sealing/writing fails: nonces are never reused
	binary.BigEndian.PutUint64(hdr[5:13], counter)
	nonce := crypto.CounterNonce(counter)
	ct, err := crypto.Seal(s.sendKey[:], nonce[:], plaintext, hdr)
	if err != nil {
		return err
	}
	pkt := make([]byte, 0, len(hdr)+len(ct))
	pkt = append(pkt, hdr...)
	pkt = append(pkt, ct...)
	if err := s.writeTo(pkt, s.remote); err != nil {
		return err
	}
	s.bytesSent.Add(uint64(len(pkt)))
	return nil
}

// sendKeepAlive sends an authenticated keep-alive datagram.
func (s *kcpSession) sendKeepAlive() error {
	return s.sendPacket(PktKeepAlive, []byte{0})
}

// SendBye sends an authenticated "graceful disconnect" notice so the peer can
// remove the session immediately instead of waiting for the idle timeout.
func (s *kcpSession) SendBye() error {
	return s.sendPacket(PktBye, []byte{1})
}

// HandleDatagram authenticates one session datagram (data, keep-alive or
// kick) and feeds it to the KCP machine. Invalid, replayed or spoofed packets
// are dropped silently. It is safe to call from the UDP read loop.
func (s *kcpSession) HandleDatagram(pkt []byte) bool {
	if len(pkt) < sessionHeaderLen+1+crypto.TagSize {
		return false
	}
	typ := pkt[0]
	if typ != PktData && typ != PktKeepAlive && typ != PktBye && typ != PktKick {
		return false
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != s.conv {
		return false
	}
	hdr := pkt[:sessionHeaderLen]
	counter := binary.BigEndian.Uint64(hdr[5:13])
	nonce := crypto.CounterNonce(counter)
	ct := pkt[sessionHeaderLen:]

	s.recvMu.Lock()
	if !s.replay.check(counter) {
		s.recvMu.Unlock()
		return false
	}
	pt, err := crypto.Open(s.recvKey[:], nonce[:], ct, hdr)
	if err != nil {
		s.recvMu.Unlock()
		return false
	}
	s.replay.accept(counter)
	s.recvMu.Unlock()

	s.lastRecv.Store(time.Now().UnixNano())
	s.bytesRecv.Add(uint64(len(pkt)))

	switch typ {
	case PktData:
		select {
		case s.inCh <- pt:
		default:
			// Input queue busy; dropping makes KCP retransmit later.
		}
	case PktKeepAlive:
	case PktBye:
		s.closeWithReason(ErrSessionClosed)
	case PktKick:
		s.kicked.Store(true)
		s.closeWithReason(ErrKicked)
	}
	return true
}

// loop owns periodic KCP updates, input draining and keep-alives.
func (s *kcpSession) loop() {
	defer close(s.done)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	recvBuf := make([]byte, maxKCPMessage+1024)
	var lastMaintenance time.Time
	var lastKA time.Time

	fail := func(err error) {
		s.closeWithReason(err)
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	}

	for {
		select {
		case <-s.closeCh:
			return
		case pkt := <-s.inCh:
			s.inputPacket(pkt)
		case <-ticker.C:
		}
		// Drain further queued input packets in this wake-up.
		for drained := false; !drained; {
			select {
			case pkt := <-s.inCh:
				s.inputPacket(pkt)
			default:
				drained = true
			}
		}

		s.mu.Lock()
		if s.isClosed() {
			s.cond.Broadcast()
			s.mu.Unlock()
			return
		}
		s.kcp.Update()
		for len(s.recvCh) < cap(s.recvCh) {
			n := s.kcp.Recv(recvBuf)
			if n <= 0 {
				break
			}
			msg := make([]byte, n)
			copy(msg, recvBuf[:n])
			s.recvCh <- msg
		}
		s.cond.Broadcast()
		s.mu.Unlock()

		now := time.Now()
		if lastMaintenance.IsZero() || now.Sub(lastMaintenance) >= time.Second {
			lastMaintenance = now
			if now.Sub(time.Unix(0, s.lastRecv.Load())) > s.idleTimeout {
				fail(ErrIdleTimeout)
				return
			}
		}
		if lastKA.IsZero() || now.Sub(lastKA) >= keepAliveInterval {
			lastKA = now
			_ = s.sendKeepAlive()
		}
	}
}

func (s *kcpSession) inputPacket(pkt []byte) {
	s.mu.Lock()
	if !s.isClosed() {
		s.kcp.Input(pkt, kcp.IKCP_PACKET_REGULAR, false)
	}
	s.mu.Unlock()
}

// Write sends p as one or more KCP messages, blocking while the KCP send
// queue is above its backpressure threshold.
func (s *kcpSession) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxKCPMessage {
			chunk = chunk[:maxKCPMessage]
		}
		if err := s.writeChunk(chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (s *kcpSession) writeChunk(chunk []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.isClosed() {
			return s.closeReason()
		}
		if s.kcp.WaitSnd() < s.maxQueued {
			break
		}
		s.cond.Wait()
	}
	if rc := s.kcp.Send(chunk); rc < 0 {
		return fmt.Errorf("tunnel: kcp send failed (%d)", rc)
	}
	return nil
}

// Read returns the decrypted byte stream fed by the KCP receive loop.
func (s *kcpSession) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for len(s.readBuf) == 0 {
		select {
		case msg := <-s.recvCh:
			s.readBuf = msg
		case <-s.closeCh:
			select {
			case msg := <-s.recvCh:
				s.readBuf = msg
				continue
			default:
			}
			return 0, s.closeReason()
		}
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}
