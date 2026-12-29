package tests

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCapture) logf(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

func (l *logCapture) contains(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func (l *logCapture) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// twoFreePortsApart binds a UDP listener on 127.0.0.1:p and another one on
// 127.0.0.1:p+delta. It retries with fresh ports until such a pair is free.
func twoFreePortsApart(t *testing.T, delta int) (base *net.UDPConn, predicted *net.UDPConn, basePort int, predictedPort int) {
	t.Helper()
	for attempt := 0; attempt < 60; attempt++ {
		b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("bind base listener: %v", err)
		}
		p := b.LocalAddr().(*net.UDPAddr).Port
		pp := p + delta
		if pp < 1 || pp > 65535 {
			_ = b.Close()
			continue
		}
		pr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pp})
		if err != nil {
			_ = b.Close()
			continue
		}
		t.Cleanup(func() { _ = b.Close(); _ = pr.Close() })
		return b, pr, p, pp
	}
	t.Fatalf("could not find two free UDP ports %d apart", delta)
	return nil, nil, 0, 0
}

// TestClientSpraysSymmetricHostPorts verifies Level 3: when the host invite
// says "Symmetric NAT" with Port1/Port2/Delta, the client sends hole-punch
// packets 10 times per second and additionally sprays the predicted range
// (Port2+Delta ± 15, stepping by Delta) — the predicted port receives Hello.
func TestClientSpraysSymmetricHostPorts(t *testing.T) {
	const delta = 2
	base, predicted, basePort, predictedPort := twoFreePortsApart(t, delta)
	_ = base

	// A fake STUN server so the client can classify its own NAT quickly.
	fakeSTUN, _ := startFakeSTUNPort(t, 0)

	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: true, Symmetric: true,
		Port1: uint16(basePort), Port2: uint16(basePort), Delta: delta,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: basePort}}},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}

	logs := &logCapture{}
	cfg := tunnel.ClientConfig{
		Invite:             token,
		Login:              "Alice",
		Password:           "secret123",
		Ports:              []int{freeLocalPort(t)},
		NoLANRelay:         true,
		DisableTCPFallback: true,
		STUNServers:        []string{fakeSTUN.LocalAddr().String()},
		STUNTimeout:        600 * time.Millisecond,
		HandshakeTimeout:   6 * time.Second,
		Logf:               logs.logf,
	}
	client, err := tunnel.StartClient(cfg)
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	// The predicted port (basePort+delta) is in the spray fan (±50) and must
	// receive Hello packets from the client (one spray target per 100 ms tick).
	if err := predicted.SetReadDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 256)
	gotHello := false
	spawnedAt := time.Now()
	for time.Since(spawnedAt) < 6*time.Second {
		n, _, err := predicted.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if n >= 55 && buf[0] == tunnel.PktHello && bytes.Equal(buf[6:14], room[:]) {
			gotHello = true
			break
		}
	}
	if !gotHello {
		t.Fatalf("predicted symmetric port %d (base %d, delta %d) never received a Hello packet; logs:\n%s", predictedPort, basePort, delta, logs.String())
	}
	waitFor(t, 2*time.Second, "spray log line", func() bool { return logs.contains("веерное пробитие") })
	_ = base
}

// TestClientShowsReplyCodeAfter4s verifies Level 4: if the host has no direct
// port (DirectPort=false in the invite) and one-way punching does not succeed
// within 4 seconds, the client raises NeedReplyCode and exposes its reply code
// (including its own NAT parameters from multi-server STUN).
func TestClientShowsReplyCodeAfter4s(t *testing.T) {
	// Silent endpoint: receives punches but never answers.
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("silent endpoint: %v", err)
	}
	defer silent.Close()
	silentPort := silent.LocalAddr().(*net.UDPAddr).Port

	// Two fake STUN servers reporting different ports -> symmetric client NAT.
	stun1, _ := startFakeSTUNPort(t, 41000)
	stun2, _ := startFakeSTUNPort(t, 41004)

	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: false, Symmetric: false,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: silentPort}}},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}

	logs := &logCapture{}
	start := time.Now()
	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:             token,
		Login:              "Alice",
		Password:           "secret123",
		Ports:              []int{freeLocalPort(t)},
		NoLANRelay:         true,
		DisableTCPFallback: true,
		STUNServers:        []string{stun1.LocalAddr().String(), stun2.LocalAddr().String()},
		STUNTimeout:        600 * time.Millisecond,
		HandshakeTimeout:   7 * time.Second,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	// At 2 seconds the reply code must NOT be shown yet.
	time.Sleep(2 * time.Second)
	if st := client.Status(); st.NeedReplyCode {
		t.Fatalf("reply code shown too early: %+v", st)
	}

	// After ~4 seconds of unsuccessful one-way punching it must appear.
	deadline := time.Now().Add(4 * time.Second)
	var st tunnel.ClientStatus
	shownAt := time.Time{}
	for time.Now().Before(deadline) {
		st = client.Status()
		if st.NeedReplyCode {
			shownAt = time.Now()
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !st.NeedReplyCode {
		t.Fatalf("NeedReplyCode not raised within 4s after start; status=%+v logs:\n%s", st, logs.String())
	}
	if elapsed := shownAt.Sub(start); elapsed < 3500*time.Millisecond {
		t.Fatalf("reply code shown too early after start: %v", elapsed)
	}
	if st.HintCode == "" {
		t.Fatalf("NeedReplyCode raised but reply code is empty")
	}
	hint, err := stun.ParseClientHint(st.HintCode)
	if err != nil {
		t.Fatalf("reply code does not parse: %v", err)
	}
	if hint.RoomID != room || !hint.Symmetric || hint.Port1 != 41000 || hint.Port2 != 41004 || hint.Delta != 4 {
		t.Fatalf("reply code does not carry client's NAT info: %+v", hint)
	}
	if hint.Addr == nil || hint.Addr.Port == 0 {
		t.Fatalf("reply code has no mapped address: %+v", hint)
	}
	nats := client.NATInfo()
	if nats.Kind != stun.NATSymmetric || nats.Port1 != 41000 || nats.Port2 != 41004 || nats.Delta != 4 {
		t.Fatalf("client NATInfo wrong: %+v", nats)
	}
	if !logs.contains("ответный код") {
		t.Fatalf("logs do not mention the reply code:\n%s", logs.String())
	}
}

// TestHostAdmitPunchesSeriesAndSpray verifies the host side of Level 3/4:
// AddPunchHint sends a series of 10 packets/second for 15 s and, for a
// symmetric player, sprays the predicted port range (Port2+Delta ± 15).
func TestHostAdmitPunchesSeriesAndSpray(t *testing.T) {
	const delta = 2
	base, predicted, basePort, predictedPort := twoFreePortsApart(t, delta)

	logs := &logCapture{}
	host := startTestHost(t, []int{freeLocalPort(t)}, oneUser(t, "Alice", "secret123"), func(c *tunnel.HostConfig) {
		c.Logf = logs.logf
	})
	room := host.RoomID()
	nonce, _ := stun.NewPunchNonce()
	hint := &stun.ClientHint{
		RoomID: room, Nonce: nonce,
		Addr:      &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: basePort},
		Symmetric: true, Port1: uint16(basePort), Port2: uint16(basePort), Delta: delta,
	}
	code, err := hint.Encode()
	if err != nil {
		t.Fatalf("encode hint: %v", err)
	}

	type arrival struct {
		at  time.Time
		pkt []byte
	}
	collect := func(c *net.UDPConn) (func() []arrival, func()) {
		var mu sync.Mutex
		var list []arrival
		done := make(chan struct{})
		go func() {
			buf := make([]byte, 256)
			for {
				_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, _, err := c.ReadFromUDP(buf)
				if err != nil {
					select {
					case <-done:
						return
					default:
						continue
					}
				}
				cp := make([]byte, n)
				copy(cp, buf[:n])
				mu.Lock()
				list = append(list, arrival{at: time.Now(), pkt: cp})
				mu.Unlock()
			}
		}()
		get := func() []arrival {
			mu.Lock()
			defer mu.Unlock()
			return append([]arrival(nil), list...)
		}
		stop := func() { close(done) }
		return get, stop
	}
	getBase, stopBase := collect(base)
	defer stopBase()
	getPred, stopPred := collect(predicted)
	defer stopPred()

	if err := host.AddPunchHint(code); err != nil {
		t.Fatalf("AddPunchHint: %v", err)
	}
	// Observe the series for ~4 s: the spray fan is ±50 ports (51 candidates),
	// one candidate per 100 ms tick, so the predicted port is hit around 2.6 s.
	time.Sleep(4000 * time.Millisecond)

	baseArr := getBase()
	predArr := getPred()
	if len(baseArr) < 30 {
		t.Fatalf("host sent only %d packets to the hinted address in 4s (want >= 30, 10 pps); logs:\n%s", len(baseArr), logs.String())
	}
	// Rate in the first second must be around 10 packets/second.
	first := time.Now()
	if len(baseArr) > 0 {
		first = baseArr[0].at
	}
	firstSecond := 0
	for _, a := range baseArr {
		if a.at.Sub(first) <= 1050*time.Millisecond {
			firstSecond++
		}
	}
	if firstSecond < 7 || firstSecond > 14 {
		t.Fatalf("host punch rate in the first second = %d packets, want ~10", firstSecond)
	}
	if len(predArr) == 0 {
		t.Fatalf("predicted port %d received no spray packets (base %d, delta %d); logs:\n%s", predictedPort, basePort, delta, logs.String())
	}
	// Every received packet must be a valid punch packet for our room.
	for _, a := range append(append([]arrival(nil), baseArr...), predArr...) {
		typ, gotRoom, gotNonce, ok := stun.ParsePunch(a.pkt)
		if !ok || typ != stun.PktPunchAck || gotRoom != room || gotNonce != nonce {
			t.Fatalf("unexpected packet at listener: ok=%v typ=%x room=%x", ok, a.pkt[0], a.pkt[1:9])
		}
	}
	if !logs.contains("Впуск:") || !logs.contains("веер") {
		t.Fatalf("host logs missing admit/spray lines:\n%s", logs.String())
	}

	// Closing the host while the puncher is active must not block.
	startClose := time.Now()
	if err := host.Close(); err != nil {
		t.Fatalf("host close: %v", err)
	}
	if d := time.Since(startClose); d > 2*time.Second {
		t.Fatalf("host.Close blocked for %v with an active puncher", d)
	}
}

// TestInviteFlagsAndDirectPort checks the host invite flags in LAN-only mode
// (direct port, no reply code needed) and the client status fields.
func TestInviteFlagsAndDirectPort(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	host := startTestHost(t, []int{echoPort}, oneUser(t, "Alice", "secret123"))
	inv, err := stun.ParseInvite(host.InviteToken())
	if err != nil {
		t.Fatalf("parse invite: %v", err)
	}
	if !inv.DirectPort {
		t.Fatalf("LAN-only host invite must have DirectPort=true")
	}
	if !host.DirectPort() {
		t.Fatalf("LAN-only host DirectPort() = false")
	}
	if inv.Symmetric {
		t.Fatalf("LAN-only host invite must not be symmetric")
	}
	// Client status: no reply code with a direct-port invite.
	client := startTestClient(t, clientConfig(host.InviteToken(), "Alice", "secret123", []int{freeLocalPort(t)}))
	st := waitClientState(t, client, tunnel.StateConnected, 6*time.Second)
	if st.NeedReplyCode || st.HintCode != "" {
		t.Fatalf("unexpected reply code state for direct invite: %+v", st)
	}
}
