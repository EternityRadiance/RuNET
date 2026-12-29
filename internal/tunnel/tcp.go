package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
)

const (
	tcpMaxChunk           = 16 * 1024
	tcpFrameHeaderLen     = 4 + 8 // ciphertext length (u32) + counter (u64)
	tcpHandshakePacketMax = 4096
	tcpHandshakeTimeout   = 8 * time.Second
	tcpDialTimeout        = 900 * time.Millisecond
	tcpSimDialTimeout     = 600 * time.Millisecond
	// tcpFallbackStartDelay lets the primary UDP hole-punching channel connect
	// first (on LAN/direct-port networks it succeeds in well under a second),
	// so the TCP fallback is only dialled when UDP is slow or blocked.
	tcpFallbackStartDelay = 1500 * time.Millisecond
)

// ---------------------------------------------------------------------------
// Encrypted framed stream over the TCP fallback channel.
// Frame: [cipherLen u32][counter u64][ciphertext+tag], AAD = header,
// nonce = CounterNonce(counter); separate key/counter per direction.
// ---------------------------------------------------------------------------

type tcpSecureSession struct {
	conn      *net.TCPConn
	remoteStr string
	logf      func(format string, args ...any)

	sendMu      sync.Mutex
	sendKey     [32]byte
	recvKey     [32]byte
	sendCounter uint64

	recvMu sync.Mutex
	replay replayWindow

	readMu  sync.Mutex
	readBuf []byte

	closed    atomic.Bool
	closeOnce sync.Once
	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64
}

func newTCPSecureSession(conn *net.TCPConn, sendKey, recvKey [32]byte, logf ...func(string, ...any)) *tcpSecureSession {
	s := &tcpSecureSession{conn: conn, remoteStr: conn.RemoteAddr().String(), sendKey: sendKey, recvKey: recvKey}
	if len(logf) > 0 {
		s.logf = logf[0]
	}
	return s
}

func (s *tcpSecureSession) log(format string, args ...any) {
	if s.logf != nil {
		s.logf(format, args...)
	}
}

func (s *tcpSecureSession) isClosed() bool { return s.closed.Load() }

func (s *tcpSecureSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		_ = s.conn.Close()
	})
	return nil
}

func (s *tcpSecureSession) Stats() (sent, recv uint64) {
	return s.bytesSent.Load(), s.bytesRecv.Load()
}

func (s *tcpSecureSession) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > tcpMaxChunk {
			chunk = chunk[:tcpMaxChunk]
		}
		if err := s.writeChunk(chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (s *tcpSecureSession) writeChunk(chunk []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.closed.Load() {
		return ErrSessionClosed
	}
	hdr := make([]byte, tcpFrameHeaderLen)
	counter := s.sendCounter
	s.sendCounter++
	// The header (including the ciphertext length) is the AEAD additional
	// data, so the length must be final before Seal is called.
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(chunk)+crypto.TagSize))
	binary.BigEndian.PutUint64(hdr[4:12], counter)
	nonce := crypto.CounterNonce(counter)
	ct, err := crypto.Seal(s.sendKey[:], nonce[:], chunk, hdr)
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(hdr)+len(ct))
	buf = append(buf, hdr...)
	buf = append(buf, ct...)
	if _, err := s.conn.Write(buf); err != nil {
		s.closed.Store(true)
		s.log("TCP-поток %s: ошибка записи кадра (counter=%d, %d байт): %v", s.remoteStr, counter, len(buf), err)
		return err
	}
	s.bytesSent.Add(uint64(len(buf)))
	return nil
}

func (s *tcpSecureSession) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for len(s.readBuf) == 0 {
		hdr := make([]byte, tcpFrameHeaderLen)
		if _, err := io.ReadFull(s.conn, hdr); err != nil {
			s.closed.Store(true)
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.log("TCP-поток %s: ошибка чтения заголовка кадра: %v", s.remoteStr, err)
			}
			return 0, err
		}
		clen := int(binary.BigEndian.Uint32(hdr[0:4]))
		if clen < crypto.TagSize || clen > tcpMaxChunk+crypto.TagSize+64 {
			s.log("TCP-поток %s: некорректная длина кадра %d (заголовок %x) — закрываем", s.remoteStr, clen, hdr)
			_ = s.Close()
			return 0, errors.New("tunnel: bad TCP frame length")
		}
		counter := binary.BigEndian.Uint64(hdr[4:12])
		ct := make([]byte, clen)
		if _, err := io.ReadFull(s.conn, ct); err != nil {
			s.closed.Store(true)
			s.log("TCP-поток %s: ошибка чтения тела кадра (counter=%d, %d байт): %v", s.remoteStr, counter, clen, err)
			return 0, err
		}
		nonce := crypto.CounterNonce(counter)
		s.recvMu.Lock()
		if !s.replay.check(counter) {
			s.recvMu.Unlock()
			s.log("TCP-поток %s: повторный/устаревший counter=%d — закрываем", s.remoteStr, counter)
			_ = s.Close()
			return 0, errors.New("tunnel: TCP replay")
		}
		pt, err := crypto.Open(s.recvKey[:], nonce[:], ct, hdr)
		if err != nil {
			s.recvMu.Unlock()
			s.log("TCP-поток %s: ошибка расшифровки кадра (counter=%d): %v", s.remoteStr, counter, err)
			_ = s.Close()
			return 0, fmt.Errorf("tunnel: TCP decrypt: %w", err)
		}
		s.replay.accept(counter)
		s.recvMu.Unlock()
		s.bytesRecv.Add(uint64(tcpFrameHeaderLen + clen))
		s.readBuf = pt
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

// ---------------------------------------------------------------------------
// TCP helpers (simultaneous open friendly: SO_REUSEADDR on listener and dialer)
// ---------------------------------------------------------------------------

func writeTCPPacket(w io.Writer, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > tcpHandshakePacketMax {
		return errors.New("tunnel: bad TCP handshake packet size")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

func readTCPPacket(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > tcpHandshakePacketMax {
		return nil, errors.New("tunnel: bad TCP handshake frame length")
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, err
	}
	return pkt, nil
}

func reuseAddrControl(network, address string, c syscall.RawConn) error {
	var soErr error
	if err := c.Control(func(fd uintptr) {
		soErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return soErr
}

func listenTCPFallback(ip net.IP, port int) (*net.TCPListener, error) {
	lc := net.ListenConfig{Control: reuseAddrControl}
	ln, err := lc.Listen(context.Background(), "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	return ln.(*net.TCPListener), nil
}

// dialTCPFromLocalPort binds the local TCP port (SO_REUSEADDR) and connects to
// remote — the client half of TCP simultaneous open.
func dialTCPFromLocalPort(localPort int, remote *net.TCPAddr, timeout time.Duration) (*net.TCPConn, error) {
	d := net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: net.IPv4zero, Port: localPort},
		Control:   reuseAddrControl,
	}
	conn, err := d.Dial("tcp4", remote.String())
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		return tc, nil
	}
	_ = conn.Close()
	return nil, errors.New("tunnel: not a TCP connection")
}

func dialTCPDirect(remote *net.TCPAddr, timeout time.Duration) (*net.TCPConn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp4", remote.String())
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		return tc, nil
	}
	_ = conn.Close()
	return nil, errors.New("tunnel: not a TCP connection")
}

// ---------------------------------------------------------------------------
// Host side: TCP listener, incoming TCP handshake (also used for connections
// established by simultaneous open dials).
// ---------------------------------------------------------------------------

func (h *Host) tcpAcceptLoop(ln *net.TCPListener) {
	defer h.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			h.handleTCPConn(conn)
		}()
	}
}

func (h *Host) tcpRegisterPending(conn *net.TCPConn, add bool) {
	h.tcpMu.Lock()
	if h.tcpPending == nil {
		h.tcpPending = make(map[*net.TCPConn]bool)
	}
	if add {
		h.tcpPending[conn] = true
	} else {
		delete(h.tcpPending, conn)
	}
	h.tcpMu.Unlock()
}

// handleTCPConn serves one incoming (accepted or dialed) TCP connection: it
// performs the same Hello/Challenge/Proof/Accept handshake as over UDP, then
// creates an encrypted framed stream + mux for the fallback channel.
func (h *Host) handleTCPConn(conn *net.TCPConn) {
	remote := conn.RemoteAddr().String()
	ip, _, _ := net.SplitHostPort(remote)
	h.tcpRegisterPending(conn, true)
	defer h.tcpRegisterPending(conn, false)
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()

	if blocked, _ := h.guard.Blocked(ip); blocked {
		h.log("TCP-резерв: пакет от заблокированного IP %s проигнорирован", ip)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(tcpHandshakeTimeout))

	// 1) Hello
	raw, err := readTCPPacket(conn)
	if err != nil {
		h.log("TCP-резерв: %s — не удалось прочитать Hello: %v", remote, err)
		return
	}
	if len(raw) == 0 || raw[0] != PktHello {
		h.log("TCP-резерв: %s — неожиданный первый пакет (%s, %d байт, заголовок %s)", remote, PacketTypeName(raw), len(raw), PacketHeaderHex(raw, 16))
		return
	}
	hello, err := ParseHello(raw)
	if err != nil {
		h.log("TCP-резерв: %s — некорректный Hello: %v", remote, err)
		return
	}
	h.log("TCP-резерв: RX HELLO от %s, логин %q, conv=0x%08x", remote, hello.Username, hello.Conv)
	if hello.RoomID != h.roomID {
		_ = writeTCPPacket(conn, (&Reject{Conv: hello.Conv, Reason: RejectRoomMismatch}).Marshal())
		h.log("TCP-резерв: %s — неверный roomID (чужое приглашение)", remote)
		return
	}
	ch, keys, th, err := h.buildChallenge(hello, raw)
	if err != nil {
		h.log("TCP-резерв: %s — не удалось сформировать Challenge: %v", remote, err)
		return
	}
	chRaw := ch.Marshal()
	if err := writeTCPPacket(conn, chRaw); err != nil {
		h.log("TCP-резерв: %s — не удалось отправить Challenge: %v", remote, err)
		return
	}
	h.log("TCP-резерв: TX CHALLENGE -> %s (%d байт)", remote, len(chRaw))

	// 2) Proof
	praw, err := readTCPPacket(conn)
	if err != nil {
		h.log("TCP-резерв: %s — не удалось прочитать Proof: %v", remote, err)
		return
	}
	proof, err := ParseProof(praw)
	if err != nil || proof.Conv != hello.Conv || proof.HandshakeID != ch.HandshakeID {
		h.log("TCP-резерв: %s — некорректный Proof (%s)", remote, PacketTypeName(praw))
		_ = writeTCPPacket(conn, (&Reject{Conv: hello.Conv, HandshakeID: ch.HandshakeID, Reason: RejectProtocol}).Marshal())
		return
	}
	expected := ComputeClientProof(keys, th)
	if !ProofsEqual(expected, proof.Proof) {
		_, _ = h.guard.Failure(ip)
		_ = writeTCPPacket(conn, (&Reject{Conv: hello.Conv, HandshakeID: ch.HandshakeID, Reason: RejectBadCredentials}).Marshal())
		h.log("Отказ аутентификации (TCP-резерв): логин %q с %s (неверный логин или пароль)", hello.Username, remote)
		return
	}
	if blocked, _ := h.guard.Blocked(ip); blocked {
		return
	}
	acceptRaw := (&Accept{Conv: hello.Conv, HandshakeID: ch.HandshakeID, HostProof: ComputeHostProof(keys, th, expected)}).Marshal()

	// 3) Admit session (same 20-session limit and conv uniqueness as UDP).
	// Pre-check the limits, send Accept first and only then start the mux:
	// the mux ping loop writes an encrypted PING frame immediately, which must
	// not interleave with the plaintext handshake Accept frame on the wire.
	checkAdmit := func() byte {
		h.mu.Lock()
		defer h.mu.Unlock()
		switch {
		case h.closed:
			return RejectProtocol
		case h.sessions[hello.Conv] != nil:
			return RejectProtocol
		case len(h.sessions) >= h.maxSessions:
			return RejectRoomFull
		}
		return 0
	}
	if reason := checkAdmit(); reason != 0 {
		_ = writeTCPPacket(conn, (&Reject{Conv: hello.Conv, HandshakeID: ch.HandshakeID, Reason: reason}).Marshal())
		h.log("TCP-резерв: %s (%s) отклонён: %s", hello.Username, remote, RejectReasonText(reason))
		return
	}
	if err := writeTCPPacket(conn, acceptRaw); err != nil {
		h.log("TCP-резерв: %s — не удалось отправить Accept: %v", remote, err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	hs := h.newHostTCPSession(hello.Conv, keys, conn, hello.Username, ip)
	h.mu.Lock()
	reason := byte(0)
	switch {
	case h.closed:
		reason = RejectProtocol
	case h.sessions[hello.Conv] != nil:
		reason = RejectProtocol
	case len(h.sessions) >= h.maxSessions:
		reason = RejectRoomFull
	default:
		h.sessions[hello.Conv] = hs
	}
	h.mu.Unlock()
	if reason != 0 {
		hs.closeTransport()
		_ = writeTCPPacket(conn, (&Reject{Conv: hello.Conv, HandshakeID: ch.HandshakeID, Reason: reason}).Marshal())
		h.log("TCP-резерв: %s (%s) отклонён: %s", hello.Username, remote, RejectReasonText(reason))
		return
	}
	ok = true
	h.guard.Success(ip)
	h.log("Игрок подключился (TCP-резерв / Simultaneous Open): %s (%s), conv=0x%08x", hello.Username, remote, hello.Conv)
	h.associateAdmittedHint(hello.Username, ip)
	h.notifyRoster()
	go func() {
		<-hs.mux.Done()
		hs.closeTransport()
		if hs.udpRelay != nil {
			hs.udpRelay.close()
		}
		h.removeSession(hello.Conv, hs)
	}()
}

// tcpDialPunchLoop is the host half of TCP simultaneous open: when the host
// admits a player's reply code, it dials the player's hinted address (and the
// predicted port fan for symmetric NAT, ±SprayRadius) from its own TCP listener
// port, so the two TCP SYNs can cross. The caller owns a wg slot and launches
// it in a goroutine.
func (h *Host) tcpDialPunchLoop(hint *stun.ClientHint, localPort int, deadline time.Duration) {
	targets := make([]*net.TCPAddr, 0, 128)
	seen := make(map[int]bool)
	addPort := func(port int) {
		if port < 1 || port > 65535 || seen[port] {
			return
		}
		seen[port] = true
		targets = append(targets, &net.TCPAddr{IP: hint.Addr.IP, Port: port})
	}
	addPort(hint.Addr.Port)
	if hint.Symmetric {
		base := int(hint.Port2)
		if base == 0 {
			base = hint.Addr.Port
		}
		for _, p := range stun.SprayPorts(base, int(hint.Delta), stun.SprayRadius) {
			addPort(p)
		}
	}
	h.log("TCP Simultaneous Open (хост): шлём SYN с локального порта %d на %s (целей: %d, веер ±%d)", localPort, hint.Addr, len(targets), stun.SprayRadius)
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	stop := time.NewTimer(deadline)
	defer stop.Stop()
	sem := make(chan struct{}, 4)
	idx := 0
	var tries, fails atomic.Int64
	tcpSuccess := false
	for {
		select {
		case <-h.closeCh:
			return
		case <-stop.C:
			h.log("TCP Simultaneous Open (хост): завершено (попыток %d, неудачных %d, успех=%v)", tries.Load(), fails.Load(), tcpSuccess)
			return
		case <-ticker.C:
			for k := 0; k < 2 && len(targets) > 0; k++ {
				select {
				case sem <- struct{}{}:
				default:
					k = 2
					break
				}
				target := targets[idx%len(targets)]
				idx++
				tries.Add(1)
				go func(t *net.TCPAddr) {
					defer func() {
						time.Sleep(tcpSimDialTimeout + 30*time.Millisecond)
						<-sem
					}()
					conn, err := dialTCPFromLocalPort(localPort, t, tcpSimDialTimeout)
					if err != nil {
						fails.Add(1)
						return
					}
					h.log("TCP Simultaneous Open (хост): TCP-соединение установлено с %s (цель %s) — выполняем рукопожатие", conn.RemoteAddr(), t)
					h.tcpRegisterPending(conn, true)
					h.wg.Add(1)
					go func() {
						defer h.wg.Done()
						h.handleTCPConn(conn)
					}()
				}(target)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Client side: framed TCP handshake + simultaneous-open fallback attempts.
// ---------------------------------------------------------------------------

func (c *Client) clientTCPHandshake(conn *net.TCPConn) (*acceptedSession, error) {
	_ = conn.SetDeadline(time.Now().Add(tcpHandshakeTimeout))
	conv, err := randomConv()
	if err != nil {
		return nil, err
	}
	clientPriv, err := crypto.GenerateX25519Key(nil)
	if err != nil {
		return nil, err
	}
	var clientNonce [8]byte
	if err := crypto.FillRandom(clientNonce[:]); err != nil {
		return nil, err
	}
	hello := &Hello{Conv: conv, RoomID: c.invite.RoomID, ClientNonce: clientNonce, Username: c.cfg.Login}
	copy(hello.ClientPub[:], clientPriv.PublicKey().Bytes())
	helloRaw, err := hello.Marshal()
	if err != nil {
		return nil, err
	}
	if err := writeTCPPacket(conn, helloRaw); err != nil {
		return nil, err
	}
	chRaw, err := readTCPPacket(conn)
	if err != nil {
		return nil, err
	}
	if len(chRaw) > 0 && chRaw[0] == PktReject {
		if r, perr := ParseReject(chRaw); perr == nil {
			return nil, errors.New(RejectReasonText(r.Reason))
		}
		return nil, errors.New("tunnel: rejected")
	}
	ch, err := UnmarshalChallenge(chRaw)
	if err != nil || ch.Conv != conv {
		return nil, errors.New("tunnel: bad challenge over TCP")
	}
	if !VerifyChallenge(c.invite.IdentityPub[:], helloRaw, chRaw) {
		return nil, errors.New("tunnel: bad challenge signature over TCP")
	}
	shared, err := crypto.X25519Shared(clientPriv, ch.HostPub[:])
	if err != nil {
		return nil, err
	}
	passwordKey := crypto.DeriveArgon2id(c.cfg.Password, ch.Salt[:], ch.Argon)
	keys, err := DeriveHandshakeKeys(shared, passwordKey, clientNonce[:], ch.ServerNonce[:])
	crypto.ZeroBytes(shared)
	crypto.ZeroBytes(passwordKey)
	if err != nil {
		return nil, err
	}
	th := TranscriptHash(helloRaw, chRaw)
	clientProof := ComputeClientProof(keys, th)
	expectedHost := ComputeHostProof(keys, th, clientProof)
	if err := writeTCPPacket(conn, (&Proof{Conv: conv, HandshakeID: ch.HandshakeID, Proof: clientProof}).Marshal()); err != nil {
		return nil, err
	}
	resp, err := readTCPPacket(conn)
	if err != nil {
		return nil, err
	}
	switch resp[0] {
	case PktReject:
		if r, perr := ParseReject(resp); perr == nil {
			return nil, errors.New(RejectReasonText(r.Reason))
		}
		return nil, errors.New("tunnel: rejected over TCP")
	case PktAccept:
		a, aerr := ParseAccept(resp)
		if aerr != nil || a.Conv != conv || a.HandshakeID != ch.HandshakeID {
			return nil, errors.New("tunnel: bad accept over TCP")
		}
		if !ProofsEqual(a.HostProof, expectedHost) {
			return nil, errors.New("tunnel: bad host proof over TCP")
		}
		_ = conn.SetDeadline(time.Time{})
		return &acceptedSession{conv: conv, keys: keys, transport: "tcp", tcpConn: conn, remoteStr: conn.RemoteAddr().String()}, nil
	default:
		return nil, errors.New("tunnel: unexpected handshake response over TCP")
	}
}

type tcpTryResult struct {
	acc *acceptedSession
	err error
}

// tcpFallbackLoop runs the TCP fallback channel attempts in parallel with UDP
// hole punching:
//   - direct TCP connect to LAN / UPnP-TCP / TCP endpoints (works when the
//     host has a reachable TCP mapping, even if UDP is blocked);
//   - TCP Simultaneous Open: dials from the client's local UDP port number to
//     the host's STUN endpoints and predicted port fan (±50) so two SYNs can
//     cross through CGNAT/symmetric NATs.
func (c *Client) tcpFallbackLoop(ctx context.Context, endpoints []stun.Endpoint) (*acceptedSession, error) {
	if !c.invite.TCPFallback {
		return nil, errors.New("tcp fallback is not offered by the host")
	}
	// Wait a short grace period: if UDP connects first, the caller cancels ctx
	// and no TCP connection (and no second host session) is ever created.
	grace := time.NewTimer(tcpFallbackStartDelay)
	select {
	case <-ctx.Done():
		grace.Stop()
		return nil, ctx.Err()
	case <-grace.C:
	}
	type candidate struct {
		addr       *net.TCPAddr
		localPort  int
		sprayLabel bool
	}
	var direct, sim []candidate
	seen := make(map[string]bool)
	add := func(list *[]candidate, ip net.IP, port int, localPort int, spray bool) {
		v4 := ip.To4()
		if v4 == nil || port < 1 || port > 65535 {
			return
		}
		key := fmt.Sprintf("%d|%s:%d", localPort, v4.String(), port)
		if seen[key] {
			return
		}
		seen[key] = true
		*list = append(*list, candidate{addr: &net.TCPAddr{IP: v4, Port: port}, localPort: localPort, sprayLabel: spray})
	}
	for _, ep := range endpoints {
		if ep.Addr == nil {
			continue
		}
		switch ep.Kind {
		case stun.EndpointUPnP, stun.EndpointTCP, stun.EndpointLAN, stun.EndpointManual:
			add(&direct, ep.Addr.IP, ep.Addr.Port, 0, false)
		}
	}
	localUDPPort := c.udp.LocalAddr().(*net.UDPAddr).Port
	for _, ep := range endpoints {
		if ep.Addr == nil || ep.Kind != stun.EndpointSTUN {
			continue
		}
		add(&sim, ep.Addr.IP, ep.Addr.Port, localUDPPort, false)
		base := int(c.invite.Port2)
		if base == 0 {
			base = ep.Addr.Port
		}
		for _, p := range stun.SprayPorts(base, int(c.invite.Delta), stun.SprayRadius) {
			add(&sim, ep.Addr.IP, p, localUDPPort, true)
		}
	}
	if len(direct) == 0 && len(sim) == 0 {
		return nil, errors.New("tcp fallback: no candidate endpoints")
	}
	c.log("TCP-резерв (Simultaneous Open): прямых TCP-целей %d, веерных целей %d (±%d вокруг предсказанного порта), локальный порт SYN %d",
		len(direct), len(sim), stun.SprayRadius, localUDPPort)

	resultCh := make(chan tcpTryResult, 128)
	launch := func(cand candidate) {
		go func() {
			var conn *net.TCPConn
			var err error
			timeout := tcpDialTimeout
			if cand.localPort > 0 {
				timeout = tcpSimDialTimeout
				conn, err = dialTCPFromLocalPort(cand.localPort, cand.addr, timeout)
			} else {
				conn, err = dialTCPDirect(cand.addr, timeout)
			}
			if err != nil {
				select {
				case resultCh <- tcpTryResult{err: err}:
				default:
				}
				return
			}
			acc, herr := c.clientTCPHandshake(conn)
			if herr != nil {
				_ = conn.Close()
				select {
				case resultCh <- tcpTryResult{err: herr}:
				default:
				}
				return
			}
			if ctx.Err() != nil {
				_ = acc.tcpConn.Close()
				return
			}
			select {
			case resultCh <- tcpTryResult{acc: acc}:
			case <-ctx.Done():
				_ = acc.tcpConn.Close()
			}
		}()
	}

	simSem := make(chan struct{}, 6)
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()
	start := time.Now()
	simStart := start.Add(3 * time.Second)
	if c.invite.CGNAT || c.invite.Symmetric {
		simStart = start
	}
	// Immediate first direct attempts.
	for i := 0; i < len(direct) && i < 3; i++ {
		launch(direct[i])
	}
	directIdx := 3
	if directIdx > len(direct) {
		directIdx = len(direct)
	}
	simIdx := 0
	dialTries, dialFails, handshakesOK := 0, 0, 0
	lastReport := start
	sprayActive := false

	for {
		select {
		case <-ctx.Done():
			c.log("TCP-резерв: остановлен (попыток дозвона %d, ошибок %d, TCP-рукопожатий %d)", dialTries, dialFails, handshakesOK)
			return nil, ctx.Err()
		case res := <-resultCh:
			if res.acc != nil {
				handshakesOK++
				c.log("TCP-резерв: УСПЕХ — рукопожатие по TCP завершено, соединение с %s", res.acc.remoteStr)
				return res.acc, nil
			}
			dialFails++
			if res.err != nil && !isBenignDialError(res.err) {
				c.log("TCP-резерв: ошибка попытки: %v", res.err)
			}
		case <-ticker.C:
			now := time.Now()
			// Direct endpoints: 2 per tick.
			for k := 0; k < 2 && len(direct) > 0; k++ {
				launch(direct[directIdx%len(direct)])
				directIdx++
				dialTries++
			}
			// Simultaneous-open fan: 2 dials per tick with limited concurrency.
			if len(sim) > 0 && now.After(simStart) {
				if !sprayActive {
					sprayActive = true
					c.log("TCP Simultaneous Open (клиент): начинаем веер SYN с локального порта %d по %d целям", localUDPPort, len(sim))
				}
				for k := 0; k < 2; k++ {
					select {
					case simSem <- struct{}{}:
					default:
						k = 2
						break
					}
					cand := sim[simIdx%len(sim)]
					simIdx++
					dialTries++
					go func(cd candidate) {
						launch(cd)
						// launch spawns its own goroutine; release the semaphore
						// after a short delay corresponding to the dial timeout.
						time.Sleep(tcpSimDialTimeout + 50*time.Millisecond)
						<-simSem
					}(cand)
				}
			}
			if now.Sub(lastReport) >= 2*time.Second {
				lastReport = now
				c.log("TCP-резерв: t=%.0f с, попыток=%d, ошибок=%d, рукопожатий=%d, целей direct=%d sim=%d", now.Sub(start).Seconds(), dialTries, dialFails, handshakesOK, len(direct), len(sim))
			}
		}
	}
}

func isBenignDialError(err error) bool {
	if err == nil {
		return true
	}
	s := err.Error()
	for _, sub := range []string{"refused", "timeout", "i/o timeout", "No connection could be made", "actively refused", "unreachable", "network is unreachable", "A connection attempt failed"} {
		if containsFold(s, sub) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	ls, lsub := len(s), len(sub)
	if lsub == 0 {
		return true
	}
	for i := 0; i+len(sub) <= ls; i++ {
		match := true
		for j := 0; j < lsub; j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
