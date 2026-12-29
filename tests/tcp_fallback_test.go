package tests

import (
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/netlog"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// startTCPProxy forwards every accepted TCP connection to target (bidirectional
// byte copy). UDP is NOT proxied, so a client using its address fails UDP hole
// punching and must succeed through the TCP fallback channel.
func startTCPProxy(t *testing.T, target string) (addr string, port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp proxy listen: %v", err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				up, err := net.DialTimeout("tcp4", target, 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				var cp sync.WaitGroup
				cp.Add(2)
				go func() {
					defer cp.Done()
					_, _ = io.Copy(up, c)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer cp.Done()
					_, _ = io.Copy(c, up)
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				cp.Wait()
			}(c)
		}
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			_ = ln.Close()
			wg.Wait()
		})
	}
	t.Cleanup(stop)
	a := ln.Addr().(*net.TCPAddr)
	return a.String(), a.Port, stop
}

// TestTCPFallbackChannel verifies the residual TCP channel: UDP is completely
// blocked (the invite points to a TCP-only proxy), yet the client connects via
// the TCP fallback (same Hello/Challenge/Proof/Accept handshake over framed
// TCP, then AEAD-framed stream + mux) and carries game traffic end-to-end.
func TestTCPFallbackChannel(t *testing.T) {
	echoPort, _ := startEchoServer(t)

	// Host with a known identity seed so the test can sign an invite matching it.
	hostPub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	users := oneUser(t, "Bob", "tcp-fallback-pass")
	hostLogs := &logCapture{}
	host, err := tunnel.StartHost(tunnel.HostConfig{
		Login:             "HostUser",
		UDPPort:           0,
		LANOnly:           true,
		IdentitySeed:      seed,
		Users:             users,
		AllowedPorts:      []int{echoPort},
		DialIP:            testGameIP,
		IdleTimeout:       8 * time.Second,
		AdvertiseLoopback: true,
		BindIP:            net.IPv4(127, 0, 0, 1),
		NoLANRelay:        true,
		Logf:              hostLogs.logf,
	})
	if err != nil {
		t.Fatalf("start host: %v", err)
	}
	defer host.Close()
	if !host.TCPFallbackEnabled() {
		t.Fatalf("host TCP fallback listener is not active")
	}
	// Invite must announce the TCP fallback flag.
	parsedInv, err := stun.ParseInvite(host.InviteToken())
	if err != nil || !parsedInv.TCPFallback {
		t.Fatalf("host invite must carry TCPFallback flag (err=%v inv=%+v)", err, parsedInv)
	}

	// TCP-only proxy in front of the host's TCP fallback listener.
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(host.UDPPort()))
	proxyAddr, proxyPort, _ := startTCPProxy(t, target)

	// Craft an invite that only points at the TCP proxy (UDP there is dead).
	inv := &stun.Invite{
		RoomID:      host.RoomID(),
		DirectPort:  true,
		TCPFallback: true,
		Endpoints:   []stun.Endpoint{{Kind: stun.EndpointManual, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: proxyPort}}},
	}
	copy(inv.IdentityPub[:], hostPub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}

	logs := &logCapture{}
	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:             token,
		Login:              "Bob",
		Password:           "tcp-fallback-pass",
		Ports:              []int{echoPort},
		NoLANRelay:         true,
		DisableTCPFallback: false,
		HandshakeTimeout:   8 * time.Second,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()
	_ = proxyAddr

	var st tunnel.ClientStatus
	deadline := time.Now().Add(8 * time.Second)
	for {
		st = client.Status()
		if st.State == tunnel.StateConnected || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.State != tunnel.StateConnected {
		t.Fatalf("client did not connect over TCP fallback within 8s: status=%+v\nclient logs:\n%s\nhost logs:\n%s", st, logs.String(), hostLogs.String())
	}
	if st.Transport != "TCP" {
		t.Fatalf("client transport = %q, want TCP (UDP had to fail); logs:\n%s", st.Transport, logs.String())
	}
	if !logs.contains("TCP-резерв: УСПЕХ") {
		t.Fatalf("logs missing TCP fallback success line:\n%s", logs.String())
	}

	// Host sees the player connected over the TCP transport.
	var sessions []tunnel.SessionInfo
	waitFor(t, 3*time.Second, "host session over TCP fallback", func() bool {
		sessions = host.Sessions()
		return len(sessions) == 1 && sessions[0].Login == "Bob"
	})

	// Roster updates flow over the TCP mux as well.
	waitFor(t, 4*time.Second, "client roster over TCP", func() bool {
		ms := client.Members()
		return len(ms) == 2 && ms[0].Host && ms[0].Login == "HostUser" && ms[1].Login == "Bob"
	})

	// Game traffic through the local relay -> TCP fallback mux -> echo -> back.
	payload := make([]byte, 256*1024)
	if err := crypto.FillRandom(payload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, localAddr(echoPort), payload, 15*time.Second)

	// Graceful close: host removes the session when the TCP connection closes.
	if err := client.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	waitFor(t, 3*time.Second, "host session removed after TCP close", func() bool {
		return len(host.Sessions()) == 0
	})
}

// TestCGNATInviteForcesImmediateReplyCode verifies that a CGNAT invite
// (DirectPort=false, CGNAT=true) forces the two-way code exchange: the client
// raises NeedReplyCode immediately (not after the 4 s one-way timeout).
func TestCGNATInviteForcesImmediateReplyCode(t *testing.T) {
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("silent endpoint: %v", err)
	}
	defer silent.Close()
	silentPort := silent.LocalAddr().(*net.UDPAddr).Port
	stun1, _ := startFakeSTUNPort(t, 41000)
	stun2, _ := startFakeSTUNPort(t, 41004)

	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: false, CGNAT: true, Symmetric: true,
		Port1: 41000, Port2: 41004, Delta: 4,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: silentPort}}},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}
	parsed, err := stun.ParseInvite(token)
	if err != nil || !parsed.CGNAT || parsed.DirectPort || !parsed.Symmetric {
		t.Fatalf("CGNAT flags not preserved in invite: %+v err=%v", parsed, err)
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
		HandshakeTimeout:   6 * time.Second,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	var st tunnel.ClientStatus
	shown := false
	for time.Since(start) < 3*time.Second {
		st = client.Status()
		if st.NeedReplyCode {
			shown = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !shown {
		t.Fatalf("CGNAT invite: NeedReplyCode not raised immediately (status=%+v, logs:\n%s)", st, logs.String())
	}
	if elapsed := time.Since(start); elapsed > 2500*time.Millisecond {
		t.Fatalf("CGNAT invite: reply code raised too late: %v", elapsed)
	}
	if st.HintCode == "" {
		t.Fatalf("CGNAT reply code is empty")
	}
	hint, err := stun.ParseClientHint(st.HintCode)
	if err != nil || hint.RoomID != room || !hint.Symmetric || hint.Port1 != 41000 || hint.Port2 != 41004 || hint.Delta != 4 {
		t.Fatalf("CGNAT reply code wrong: %+v err=%v", hint, err)
	}
	if !logs.contains("принудительный двусторонний обмен") {
		t.Fatalf("logs missing forced two-way exchange line:\n%s", logs.String())
	}
}

// TestSingleSocketDemuxClasses verifies the first-byte classification of the
// single UDP socket multiplexer.
func TestSingleSocketDemuxClasses(t *testing.T) {
	if stun.PktPunch != 0xFE || stun.PktPunchAck != 0xFD {
		t.Fatalf("punch constants changed: %#x %#x", stun.PktPunch, stun.PktPunchAck)
	}
	cases := map[byte]string{
		0x00: "STUN", 0x01: "STUN",
		0xFE: "PUNCH", 0xFD: "PUNCH",
		0x10: "HANDSHAKE", 0x11: "HANDSHAKE", 0x12: "HANDSHAKE", 0x13: "HANDSHAKE", 0x14: "HANDSHAKE",
		0x03: "SESSION", 0x04: "SESSION", 0x05: "SESSION", 0x06: "SESSION",
		0x02: "UNKNOWN", 0x07: "UNKNOWN", 0x77: "UNKNOWN", 0xFF: "UNKNOWN",
	}
	for b, want := range cases {
		if got := tunnel.ClassifyFirstByte(b); got != want {
			t.Fatalf("ClassifyFirstByte(%#x) = %q, want %q", b, got, want)
		}
	}
	// STUN request starts with 0x00; a Binding Success Response starts with 0x01.
	req := stun.BuildBindingRequest([12]byte{1, 2, 3})
	if req[0] != 0x00 || tunnel.PacketClass(req) != "STUN" || tunnel.PacketTypeName(req) != "STUN-запрос" {
		t.Fatalf("STUN request not classified as STUN: %x", req[:4])
	}
	if tunnel.PacketTypeName([]byte{0xFE, 1, 2}) != "PUNCH" || tunnel.PacketTypeName([]byte{0xFD}) != "PUNCH-ACK" {
		t.Fatalf("punch packet names wrong")
	}
	if tunnel.PacketTypeName([]byte{tunnel.PktHello}) != "HELLO" || tunnel.PacketTypeName([]byte{0x99}) != "UNKNOWN(0x99)" {
		t.Fatalf("handshake/unknown names wrong")
	}
}

// TestNetlogLoggerAndCGNAT covers the netlog package basics and the CGNAT
// classification used for the forced two-way exchange.
func TestNetlogLoggerAndCGNAT(t *testing.T) {
	dir := t.TempDir()
	l, err := netlog.New(dir)
	if err != nil {
		t.Fatalf("netlog.New: %v", err)
	}
	firstPath := l.Path()
	base := firstPath[len(dir)+1:]
	if !strings.HasPrefix(base, "net_") || !strings.HasSuffix(base, ".log") || len(base) != len("net_2006-01-02_15-04-05.log") {
		t.Fatalf("unexpected log file name: %s", base)
	}
	l.Printf("hello %d", 42)
	l.Section("проверка")
	l.Close()
	l.Printf("после закрытия не паникует")
	// Same-second second logger must get a distinct file name.
	l2, err := netlog.New(dir)
	if err != nil {
		t.Fatalf("second logger: %v", err)
	}
	if l2.Path() == firstPath {
		t.Fatalf("second logger reused the same path")
	}
	l2.Printf("второй лог")
	l2.Close()

	data, err := readFileString(firstPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	for _, want := range []string{"hello 42", "---- проверка ----", "RuNET сетевой диагностический лог", "[+"} {
		if !strings.Contains(data, want) {
			t.Fatalf("log missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(data, "после закрытия") || strings.Contains(data, "второй лог") {
		t.Fatalf("log content leaked between loggers")
	}
	// Nil logger must be safe.
	var nilLog *netlog.Logger
	nilLog.Printf("noop")
	nilLog.Section("noop")
	if err := nilLog.Close(); err != nil || nilLog.Path() != "" {
		t.Fatalf("nil logger misbehaved")
	}

	// CGNAT classification.
	ip := net.ParseIP
	if cgnat, reason := netlog.ClassifyCGNAT(ip("100.64.1.1"), ip("203.0.113.10")); !cgnat || !strings.Contains(reason, "CGNAT") {
		t.Fatalf("100.64/10 router IP must be CGNAT: %v %q", cgnat, reason)
	}
	if cgnat, _ := netlog.ClassifyCGNAT(ip("192.168.1.1"), ip("203.0.113.10")); !cgnat {
		t.Fatalf("private router IP must be CGNAT/double NAT")
	}
	if cgnat, reason := netlog.ClassifyCGNAT(ip("8.8.8.8"), ip("1.1.1.1")); !cgnat || !strings.Contains(reason, "не совпадает") {
		t.Fatalf("router/STUN IP mismatch must be CGNAT: %v %q", cgnat, reason)
	}
	if cgnat, reason := netlog.ClassifyCGNAT(ip("8.8.8.8"), ip("8.8.8.8")); cgnat {
		t.Fatalf("public matching IPs flagged as CGNAT: %q", reason)
	}
	if cgnat, _ := netlog.ClassifyCGNAT(nil, ip("8.8.8.8")); cgnat {
		t.Fatalf("public STUN IP flagged as CGNAT")
	}
	if cgnat, _ := netlog.ClassifyCGNAT(nil, ip("100.64.1.1")); !cgnat {
		t.Fatalf("CGNAT STUN IP not detected")
	}
	if cgnat, _ := netlog.ClassifyCGNAT(nil, nil); cgnat {
		t.Fatalf("nil IPs flagged as CGNAT")
	}
}

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}
