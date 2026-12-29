package tests

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"runet/internal/auth"
	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// testGameIP is the loopback address where test "game servers" listen. The
// real host dials 127.0.0.1; tests use 127.0.0.2 so the client-side relay can
// bind the same port number on 127.0.0.1 on a single PC.
var testGameIP = net.IPv4(127, 0, 0, 2)

// startEchoServer starts a local TCP echo server on 127.0.0.2:0 that echoes
// everything and propagates half-close (FIN) back to the sender.
func startEchoServer(t *testing.T) (port int, stop func()) {
	t.Helper()
	port, stop = startTCPEchoAt(t, 0)
	return port, stop
}

func startTCPEchoAt(t *testing.T, wantPort int) (port int, stop func()) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: testGameIP, Port: wantPort})
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	port = ln.Addr().(*net.TCPAddr).Port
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
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						if tc, ok := c.(*net.TCPConn); ok {
							_ = tc.CloseWrite()
						}
						return
					}
				}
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
	return port, stop
}

// startUDPEchoServer starts a UDP echo server on 127.0.0.2:0.
func startUDPEchoServer(t *testing.T) (port int, stop func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: testGameIP, Port: 0})
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	port = conn.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			_, _ = conn.WriteToUDP(data, from)
		}
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() { _ = conn.Close() })
	}
	t.Cleanup(stop)
	return port, stop
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// startTestHost runs a host in direct LAN mode on loopback (no internet/STUN
// needed) exposing the given TCP/UDP ports on the test game IP 127.0.0.2.
func startTestHost(t *testing.T, allowedPorts []int, users []crypto.UserRecord, opts ...func(*tunnel.HostConfig)) *tunnel.Host {
	t.Helper()
	_, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	cfg := tunnel.HostConfig{
		Login:             "HostUser",
		UDPPort:           0,
		LANOnly:           true,
		IdentitySeed:      seed,
		Users:             users,
		AllowedPorts:      allowedPorts,
		DialIP:            testGameIP,
		STUNTimeout:       150 * time.Millisecond,
		IdleTimeout:       8 * time.Second,
		AdvertiseLoopback: true,
		BindIP:            net.IPv4(127, 0, 0, 1),
		NoLANRelay:        true,
	}
	for _, o := range opts {
		o(&cfg)
	}
	host, err := tunnel.StartHost(cfg)
	if err != nil {
		t.Fatalf("start host: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })
	return host
}

func clientConfig(invite, login, password string, ports []int) tunnel.ClientConfig {
	return tunnel.ClientConfig{
		Invite:             invite,
		Login:              login,
		Password:           password,
		Ports:              ports,
		NoLANRelay:         true,
		LANOnly:            true,
		DisableTCPFallback: true,
		STUNTimeout:        150 * time.Millisecond,
		IdleTimeout:        8 * time.Second,
		HandshakeTimeout:   8 * time.Second,
	}
}

func startTestClient(t *testing.T, cfg tunnel.ClientConfig) *tunnel.Client {
	t.Helper()
	c, err := tunnel.StartClient(cfg)
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout after %v waiting for %s", timeout, what)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func waitClientState(t *testing.T, c *tunnel.Client, want tunnel.ClientState, timeout time.Duration) tunnel.ClientStatus {
	t.Helper()
	var st tunnel.ClientStatus
	waitFor(t, timeout, "client state "+want.String(), func() bool {
		st = c.Status()
		return st.State == want
	})
	return st
}

func oneUser(t *testing.T, login, password string) []crypto.UserRecord {
	t.Helper()
	users, err := auth.AddUser(nil, login, password, time.Now())
	if err != nil {
		t.Fatalf("add user: %v", err)
	}
	return users
}

func localAddr(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }

// echoRoundTrip sends payload through the client's local relay port, half-closes
// the write side and verifies the echoed bytes.
func echoRoundTrip(t *testing.T, addr string, payload []byte, timeout time.Duration) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local relay port %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	writeErr := make(chan error, 1)
	go func() {
		if _, err := conn.Write(payload); err != nil {
			writeErr <- err
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			writeErr <- tc.CloseWrite()
			return
		}
		writeErr <- nil
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echoed data: %v (got %d of %d bytes)", err, len(got), len(payload))
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("echo size mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatalf("echoed data corrupted: SHA-256 mismatch")
	}
}

// TestP2PTunnelEchoIntegrity is the core integration test: an authenticated
// P2P tunnel, automatic local port relay (127.0.0.1:<game port>) and 2 MiB of
// random data echoed through a real TCP server and back without corruption.
func TestP2PTunnelEchoIntegrity(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	users := oneUser(t, "Alice", "correct-horse-1")
	host := startTestHost(t, []int{echoPort}, users)

	invite := host.InviteToken()
	inv, err := stun.ParseInvite(invite)
	if err != nil {
		t.Fatalf("host generated an unparsable invite: %v", err)
	}
	if len(inv.Endpoints) == 0 {
		t.Fatalf("invite has no endpoints")
	}
	if got := host.Sessions(); len(got) != 0 {
		t.Fatalf("fresh host already has %d sessions", len(got))
	}

	client := startTestClient(t, clientConfig(invite, "Alice", "correct-horse-1", []int{echoPort}))
	st := waitClientState(t, client, tunnel.StateConnected, 6*time.Second)
	if st.RemoteAddr == "" {
		t.Fatalf("connected status has no remote address")
	}
	if st.HintCode != "" || st.STUNMapped != "" {
		t.Fatalf("LAN-only invite must not use STUN, got hint=%q mapped=%q", st.HintCode, st.STUNMapped)
	}

	// Host sees the authenticated player with the right login and address.
	var sessions []tunnel.SessionInfo
	waitFor(t, 3*time.Second, "host session list", func() bool {
		sessions = host.Sessions()
		return len(sessions) == 1
	})
	if sessions[0].Login != "Alice" || sessions[0].IP != "127.0.0.1" || sessions[0].Streams != 0 {
		t.Fatalf("unexpected host session: %+v", sessions[0])
	}

	// Member lists (host view and client roster view).
	hm := host.Members()
	if len(hm) != 2 || !hm[0].Host || hm[0].Login != "HostUser" || hm[1].Host || hm[1].Login != "Alice" {
		t.Fatalf("unexpected host members: %+v", hm)
	}
	waitFor(t, 4*time.Second, "client roster with host and player", func() bool {
		cm := client.Members()
		return len(cm) == 2 && cm[0].Host && cm[0].Login == "HostUser" && cm[1].Login == "Alice"
	})

	// PING/PONG RTT is measured on both ends.
	waitFor(t, 5*time.Second, "ping on host", func() bool {
		s := host.Sessions()
		return len(s) == 1 && s[0].PingMs > 0
	})
	waitFor(t, 5*time.Second, "ping on client", func() bool {
		return client.Status().PingMs > 0
	})

	// 2 MiB of random data: game -> 127.0.0.1:<port> relay -> tunnel -> 127.0.0.2:<port> echo -> back.
	payload := make([]byte, 2<<20)
	if err := crypto.FillRandom(payload); err != nil {
		t.Fatalf("random payload: %v", err)
	}
	start := time.Now()
	echoRoundTrip(t, localAddr(echoPort), payload, 30*time.Second)
	t.Logf("2 MiB echoed through relay+tunnel in %v", time.Since(start))

	// Wire byte counters (encrypted UDP traffic) must reflect the transfer.
	stAfter := client.Status()
	if stAfter.BytesSent < uint64(len(payload)) || stAfter.BytesRecv < uint64(len(payload)) {
		t.Fatalf("client byte counters too small: sent=%d recv=%d", stAfter.BytesSent, stAfter.BytesRecv)
	}
	s := host.Sessions()
	if len(s) != 1 || s[0].BytesRecv < uint64(len(payload)) || s[0].BytesSent < uint64(len(payload)) {
		t.Fatalf("host byte counters too small: %+v", s)
	}

	// After the TCP connection closed, the mux stream is gone but the session stays.
	waitFor(t, 3*time.Second, "stream cleanup", func() bool {
		ss := host.Sessions()
		return len(ss) == 1 && ss[0].Streams == 0
	})
	if cs := client.Status(); cs.State != tunnel.StateConnected {
		t.Fatalf("client left Connected state after a single stream: %v (%s)", cs.State, cs.Detail)
	}

	// A second transfer over the same session must also work.
	echoRoundTrip(t, localAddr(echoPort), []byte("second connection over the same P2P tunnel"), 10*time.Second)

	// Graceful disconnect is noticed by the host almost immediately (Bye).
	if err := client.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	if cs := client.Status(); cs.State != tunnel.StateIdle {
		t.Fatalf("client state after Close = %v, want Idle", cs.State)
	}
	waitFor(t, 2*time.Second, "host sees graceful disconnect", func() bool {
		return len(host.Sessions()) == 0
	})
	// The local relay listener must be released on disconnect.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echoPort})
	if err != nil {
		t.Fatalf("relay port %d was not released after Close: %v", echoPort, err)
	}
	_ = ln.Close()
}

// TestP2PTunnelConcurrentStreams verifies that several TCP connections are
// multiplexed over the single authenticated P2P session through the relay.
func TestP2PTunnelConcurrentStreams(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	host := startTestHost(t, []int{echoPort}, oneUser(t, "Bob", "builder-pass-2"))
	invite := host.InviteToken()
	client := startTestClient(t, clientConfig(invite, "Bob", "builder-pass-2", []int{echoPort}))
	waitClientState(t, client, tunnel.StateConnected, 6*time.Second)

	const streams = 4
	conns := make([]net.Conn, 0, streams)
	for i := 0; i < streams; i++ {
		conn, err := net.DialTimeout("tcp4", localAddr(echoPort), 3*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		conns = append(conns, conn)
	}
	waitFor(t, 4*time.Second, "4 concurrent streams", func() bool {
		s := host.Sessions()
		return len(s) == 1 && s[0].Streams == streams
	})

	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i, conn := range conns {
		wg.Add(1)
		go func(i int, conn net.Conn) {
			defer wg.Done()
			defer conn.Close()
			payload := make([]byte, 384*1024)
			if err := crypto.FillRandom(payload); err != nil {
				errs <- err
				return
			}
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			wch := make(chan error, 1)
			go func() {
				if _, err := conn.Write(payload); err != nil {
					wch <- err
					return
				}
				wch <- conn.(*net.TCPConn).CloseWrite()
			}()
			got, err := io.ReadAll(conn)
			if err != nil {
				errs <- fmt.Errorf("stream %d read: %w", i, err)
				return
			}
			if err := <-wch; err != nil {
				errs <- fmt.Errorf("stream %d write: %w", i, err)
				return
			}
			if sha256.Sum256(got) != sha256.Sum256(payload) {
				errs <- fmt.Errorf("stream %d data mismatch (%d vs %d bytes)", i, len(got), len(payload))
			}
		}(i, conn)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, 3*time.Second, "streams closed", func() bool {
		s := host.Sessions()
		return len(s) == 1 && s[0].Streams == 0
	})
}

// TestAuthRejectsBadCredentials covers wrong password and unknown login:
// both must fail with the same message, create no host session, and a later
// valid login must still succeed.
func TestAuthRejectsBadCredentials(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	users := oneUser(t, "Steve", "pickaxe-42")
	host := startTestHost(t, []int{echoPort}, users)
	invite := host.InviteToken()

	badPw := startTestClient(t, clientConfig(invite, "Steve", "wrong-password", []int{freeLocalPort(t)}))
	st := waitClientState(t, badPw, tunnel.StateFailed, 6*time.Second)
	if !strings.Contains(st.Detail, "Неверный логин или пароль") {
		t.Fatalf("wrong password detail = %q", st.Detail)
	}
	if len(host.Sessions()) != 0 {
		t.Fatalf("session created for wrong password")
	}
	_ = badPw.Close()

	unknown := startTestClient(t, clientConfig(invite, "Mallory", "pickaxe-42", []int{freeLocalPort(t)}))
	st = waitClientState(t, unknown, tunnel.StateFailed, 6*time.Second)
	if !strings.Contains(st.Detail, "Неверный логин или пароль") {
		t.Fatalf("unknown login detail = %q", st.Detail)
	}
	if len(host.Sessions()) != 0 {
		t.Fatalf("session created for unknown login")
	}
	_ = unknown.Close()

	good := startTestClient(t, clientConfig(invite, "Steve", "pickaxe-42", []int{freeLocalPort(t)}))
	waitClientState(t, good, tunnel.StateConnected, 6*time.Second)
	waitFor(t, 2*time.Second, "host session for valid login", func() bool {
		s := host.Sessions()
		return len(s) == 1 && s[0].Login == "Steve"
	})
}

// TestBruteForceLockout verifies that after 5 failed logins from one IP the
// host blocks that IP for 5 minutes, so even the correct password is ignored
// at the UDP layer until the block expires.
func TestBruteForceLockout(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	users := oneUser(t, "Steve", "pickaxe-42")
	host := startTestHost(t, []int{echoPort}, users)
	invite := host.InviteToken()

	for i := 1; i <= auth.DefaultMaxFailures; i++ {
		cfg := clientConfig(invite, "Steve", "bad-password", []int{freeLocalPort(t)})
		cfg.HandshakeTimeout = 4 * time.Second
		c, err := tunnel.StartClient(cfg)
		if err != nil {
			t.Fatalf("attempt %d: start client: %v", i, err)
		}
		st := waitClientState(t, c, tunnel.StateFailed, 6*time.Second)
		if !strings.Contains(st.Detail, "Неверный логин или пароль") {
			t.Fatalf("attempt %d: detail = %q, want bad credentials reject", i, st.Detail)
		}
		if len(host.Sessions()) != 0 {
			t.Fatalf("attempt %d: unauthorized session was created", i)
		}
		_ = c.Close()
	}

	// 6th attempt with the CORRECT password: blocked at the UDP layer.
	cfg := clientConfig(invite, "Steve", "pickaxe-42", []int{freeLocalPort(t)})
	cfg.HandshakeTimeout = 1200 * time.Millisecond
	blocked := startTestClient(t, cfg)
	waitFor(t, 2*time.Second, "blocked client starts punching", func() bool {
		st := blocked.Status()
		return st.State == tunnel.StatePunching || st.State == tunnel.StateAuthenticating
	})
	st := waitClientState(t, blocked, tunnel.StateFailed, 6*time.Second)
	if !strings.Contains(st.Detail, "не отвечает") {
		t.Fatalf("blocked client detail = %q, want timeout (host silently drops blocked IP)", st.Detail)
	}
	waitFor(t, 300*time.Millisecond, "no session for blocked IP", func() bool {
		return len(host.Sessions()) == 0
	})
}

// TestSessionLimitRejects21st verifies the 20-player cap: 20 authenticated
// players are served, the 21st gets Reject(room full), and once a player is
// kicked a new player can take the freed slot and pass traffic.
func TestSessionLimitRejects21st(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 21-client session limit test in -short mode")
	}
	echoPort, _ := startEchoServer(t)
	const total = 21
	users := make([]crypto.UserRecord, 0, total)
	for i := 1; i <= total; i++ {
		phc, err := crypto.HashPassword(fmt.Sprintf("secret-%02d", i))
		if err != nil {
			t.Fatalf("hash user %d: %v", i, err)
		}
		users = append(users, crypto.UserRecord{
			Username:     fmt.Sprintf("player%02d", i),
			PasswordHash: phc,
			CreatedAt:    time.Now().UTC(),
		})
	}
	host := startTestHost(t, []int{echoPort}, users)
	invite := host.InviteToken()

	clients := make([]*tunnel.Client, 0, 20)
	byLogin := make(map[string]*tunnel.Client)
	for i := 1; i <= 20; i++ {
		login := fmt.Sprintf("player%02d", i)
		cfg := clientConfig(invite, login, fmt.Sprintf("secret-%02d", i), []int{freeLocalPort(t)})
		cfg.HandshakeTimeout = 15 * time.Second
		c := startTestClient(t, cfg)
		clients = append(clients, c)
		byLogin[login] = c
		time.Sleep(25 * time.Millisecond) // stagger Argon2id work
	}
	waitFor(t, 25*time.Second, "20 connected players", func() bool {
		if len(host.Sessions()) != 20 {
			return false
		}
		for _, c := range clients {
			if c.Status().State != tunnel.StateConnected {
				return false
			}
		}
		return true
	})

	// 21st login: valid credentials, but the room is full.
	cfg21 := clientConfig(invite, "player21", "secret-21", []int{echoPort})
	cfg21.HandshakeTimeout = 8 * time.Second
	c21 := startTestClient(t, cfg21)
	st21 := waitClientState(t, c21, tunnel.StateFailed, 10*time.Second)
	if !strings.Contains(st21.Detail, "заполнена") || !strings.Contains(st21.Detail, "20") {
		t.Fatalf("21st client detail = %q, want room-full rejection", st21.Detail)
	}
	if got := host.Sessions(); len(got) != 20 {
		t.Fatalf("host sessions after 21st attempt = %d, want 20", len(got))
	}
	for _, s := range host.Sessions() {
		if s.Login == "player21" {
			t.Fatalf("21st player present in host session list")
		}
	}
	_ = c21.Close()

	// Kick one connected player: host frees the slot, the kicked client is told.
	live := host.Sessions()
	victimConv := live[0].Conv
	victimLogin := live[0].Login
	host.Kick(victimConv)
	waitFor(t, 2*time.Second, "host sessions after kick", func() bool {
		return len(host.Sessions()) == 19
	})
	victim := byLogin[victimLogin]
	var victimStatus tunnel.ClientStatus
	waitFor(t, 3*time.Second, "kicked client state", func() bool {
		victimStatus = victim.Status()
		return victimStatus.State == tunnel.StateFailed
	})
	if !strings.Contains(victimStatus.Detail, "кик") {
		t.Fatalf("kicked client detail = %q, want kick message", victimStatus.Detail)
	}

	// The 21st player can now connect into the freed slot.
	cfg21b := clientConfig(invite, "player21", "secret-21", []int{echoPort})
	cfg21b.HandshakeTimeout = 10 * time.Second
	c21b := startTestClient(t, cfg21b)
	waitClientState(t, c21b, tunnel.StateConnected, 10*time.Second)
	waitFor(t, 3*time.Second, "20 sessions after reconnect", func() bool {
		return len(host.Sessions()) == 20
	})

	// Traffic through the 21st player's relay works (2 MiB).
	payload := make([]byte, 256*1024)
	if err := crypto.FillRandom(payload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, localAddr(echoPort), payload, 15*time.Second)
}

// TestPortRelayTCPAndUDP verifies the universal port mapping: TCP streams and
// UDP datagrams sent to 127.0.0.1:<port> reach the host's service on the same
// port, while ports not in the host's allowed list stay unreachable.
func TestPortRelayTCPAndUDP(t *testing.T) {
	tcpPort, _ := startEchoServer(t)
	udpPort, _ := startUDPEchoServer(t)
	secretPort, _ := startEchoServer(t) // NOT exposed by the host
	secretUDPPort, _ := startUDPEchoServer(t)

	users := oneUser(t, "Alice", "relay-password-1")
	// Only tcpPort and udpPort are exposed by the host.
	host := startTestHost(t, []int{tcpPort, udpPort}, users)
	invite := host.InviteToken()

	// The client maps tcpPort, udpPort and also the secret ports (the host must reject those).
	client := startTestClient(t, clientConfig(invite, "Alice", "relay-password-1", []int{tcpPort, udpPort, secretPort, secretUDPPort}))
	waitClientState(t, client, tunnel.StateConnected, 6*time.Second)

	// TCP mapping.
	tcpPayload := make([]byte, 256*1024)
	if err := crypto.FillRandom(tcpPayload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, localAddr(tcpPort), tcpPayload, 15*time.Second)

	// UDP mapping: datagram boundaries and ordering are preserved.
	udpConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatalf("dial udp relay: %v", err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(6 * time.Second))
	sizes := []int{1, 17, 1200, 8192, 12000}
	for i, size := range sizes {
		data := make([]byte, size)
		if err := crypto.FillRandom(data); err != nil {
			t.Fatalf("random: %v", err)
		}
		data[0] = byte(i + 1)
		if _, err := udpConn.Write(data); err != nil {
			t.Fatalf("udp write %d: %v", i, err)
		}
		reply := make([]byte, 65535)
		n, err := udpConn.Read(reply)
		if err != nil {
			t.Fatalf("udp read %d: %v", i, err)
		}
		if !bytes.Equal(reply[:n], data) {
			t.Fatalf("udp echo %d mismatch: got %d bytes, want %d", i, n, len(data))
		}
	}

	// Multiple local apps talking to the same UDP port get separate flows.
	udpConn2, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatalf("dial udp relay 2: %v", err)
	}
	defer udpConn2.Close()
	_ = udpConn2.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := udpConn2.Write([]byte("second flow")); err != nil {
		t.Fatalf("udp2 write: %v", err)
	}
	reply := make([]byte, 128)
	n, err := udpConn2.Read(reply)
	if err != nil || string(reply[:n]) != "second flow" {
		t.Fatalf("second UDP flow echo failed: n=%d err=%v", n, err)
	}

	// Security: a port that the host has not exposed must not work over TCP.
	secretConn, err := net.DialTimeout("tcp4", localAddr(secretPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial secret relay port: %v", err)
	}
	_ = secretConn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	_, _ = secretConn.Write([]byte("should not be echoed"))
	buf := make([]byte, 64)
	n, rerr := secretConn.Read(buf)
	_ = secretConn.Close()
	if rerr == nil && n > 0 {
		t.Fatalf("host exposed a non-allowed TCP port: received %q", buf[:n])
	}

	// Security: a non-exposed UDP port must not answer either.
	secretUDP, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: secretUDPPort})
	if err != nil {
		t.Fatalf("dial secret udp port: %v", err)
	}
	defer secretUDP.Close()
	_ = secretUDP.SetDeadline(time.Now().Add(600 * time.Millisecond))
	if _, err := secretUDP.Write([]byte("secret udp")); err != nil {
		t.Fatalf("secret udp write: %v", err)
	}
	if n, err := secretUDP.Read(buf); err == nil {
		t.Fatalf("host relayed a non-allowed UDP port: received %q", buf[:n])
	}
}

// TestRosterAndKickUpdates verifies that clients see the full member list
// (host + all players) and that it is updated when someone is kicked or leaves.
func TestRosterAndKickUpdates(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	users := oneUser(t, "Alice", "roster-pass-1")
	users, err := auth.AddUser(users, "Bob", "roster-pass-2", time.Now())
	if err != nil {
		t.Fatalf("add Bob: %v", err)
	}
	host := startTestHost(t, []int{echoPort}, users)
	invite := host.InviteToken()

	alice := startTestClient(t, clientConfig(invite, "Alice", "roster-pass-1", []int{freeLocalPort(t)}))
	waitClientState(t, alice, tunnel.StateConnected, 6*time.Second)
	bob := startTestClient(t, clientConfig(invite, "Bob", "roster-pass-2", []int{freeLocalPort(t)}))
	waitClientState(t, bob, tunnel.StateConnected, 6*time.Second)

	checkRoster := func(c *tunnel.Client, want []string) func() bool {
		return func() bool {
			ms := c.Members()
			if len(ms) != len(want) || !ms[0].Host {
				return false
			}
			for i, m := range ms {
				if m.Login != want[i] {
					return false
				}
				if i > 0 && m.Host {
					return false
				}
			}
			return true
		}
	}
	waitFor(t, 4*time.Second, "roster with host, Alice, Bob", checkRoster(alice, []string{"HostUser", "Alice", "Bob"}))
	waitFor(t, 4*time.Second, "Bob sees host, Alice, Bob", checkRoster(bob, []string{"HostUser", "Alice", "Bob"}))

	// Pings from the host's point of view appear in the roster.
	waitFor(t, 5*time.Second, "roster pings populated", func() bool {
		for _, m := range bob.Members() {
			if !m.Host && m.PingMs <= 0 {
				return false
			}
		}
		return true
	})

	// Kick Alice: Bob's roster must drop her; Alice gets the kick message.
	var aliceConv uint32
	for _, s := range host.Sessions() {
		if s.Login == "Alice" {
			aliceConv = s.Conv
		}
	}
	if aliceConv == 0 {
		t.Fatalf("Alice session not found")
	}
	host.Kick(aliceConv)
	waitFor(t, 3*time.Second, "Alice kicked state", func() bool {
		st := alice.Status()
		return st.State == tunnel.StateFailed && strings.Contains(st.Detail, "кик")
	})
	waitFor(t, 4*time.Second, "Bob's roster after kick", checkRoster(bob, []string{"HostUser", "Bob"}))
	waitFor(t, 2*time.Second, "host roster after kick", func() bool {
		ms := host.Members()
		return len(ms) == 2 && ms[0].Host && ms[1].Login == "Bob"
	})

	// Bob leaves gracefully: host roster contains only the host.
	_ = bob.Close()
	waitFor(t, 3*time.Second, "host roster after Bob left", func() bool {
		ms := host.Members()
		return len(ms) == 1 && ms[0].Host && ms[0].Login == "HostUser"
	})
}

// TestLANAnnouncementRelay verifies the LAN discovery relay: a Minecraft
// "Open to LAN" announcement sent by the host side opens the announced port
// automatically on the client and reaches the host's service on that port.
func TestLANAnnouncementRelay(t *testing.T) {
	lanPort, _ := startEchoServer(t) // game server on an ephemeral (non-default) port
	otherPort := freeLocalPort(t)    // some other allowed port, NOT lanPort
	users := oneUser(t, "Alice", "lan-relay-pass-1")
	host := startTestHost(t, []int{otherPort}, users)
	invite := host.InviteToken()

	// Client keeps LAN relay enabled so it processes frameLAN announcements.
	cfg := clientConfig(invite, "Alice", "lan-relay-pass-1", []int{otherPort})
	cfg.NoLANRelay = false
	client := startTestClient(t, cfg)
	waitClientState(t, client, tunnel.StateConnected, 6*time.Second)

	if allowedByHost(host, lanPort) {
		t.Fatalf("test setup: announced port must not be allowed before the announcement")
	}

	announcement := []byte(fmt.Sprintf("[MOTD]Test LAN World[/MOTD][AD]%d[/AD]", lanPort))
	host.AnnounceLAN(announcement)

	// The announced port becomes reachable through the client's relay.
	waitFor(t, 5*time.Second, "host allows announced LAN port", func() bool {
		return allowedByHost(host, lanPort)
	})
	// Retry until the client's dynamic listener is ready, then echo data.
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp4", localAddr(lanPort), 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("dynamic LAN port %d never became reachable on the client: %v", lanPort, lastErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	echoRoundTrip(t, localAddr(lanPort), []byte("LAN-discovered game traffic"), 10*time.Second)
}

// TestLANMulticastCapture exercises the real multicast capture path: an
// announcement sent to 224.0.2.60:4445 is picked up by the host's discovery
// socket, forwarded over the tunnel, and the client opens the announced port.
// It is skipped in environments where multicast loopback is unavailable.
func TestLANMulticastCapture(t *testing.T) {
	lanPort, _ := startEchoServer(t)
	otherPort := freeLocalPort(t)
	users := oneUser(t, "Alice", "lan-multicast-pass-1")
	host := startTestHost(t, []int{otherPort}, users, func(c *tunnel.HostConfig) {
		c.NoLANRelay = false
	})
	invite := host.InviteToken()

	cfg := clientConfig(invite, "Alice", "lan-multicast-pass-1", []int{otherPort})
	cfg.NoLANRelay = false
	client := startTestClient(t, cfg)
	waitClientState(t, client, tunnel.StateConnected, 6*time.Second)

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("sender socket: %v", err)
	}
	defer sender.Close()
	announcement := []byte(fmt.Sprintf("[MOTD]Multicast LAN World[/MOTD][AD]%d[/AD]", lanPort))
	if _, err := sender.WriteToUDP(announcement, &net.UDPAddr{IP: net.IPv4(224, 0, 2, 60), Port: 4445}); err != nil {
		t.Skipf("multicast send unavailable: %v", err)
	}
	if !allowedByHost(host, lanPort) {
		// Wait briefly for the capture goroutine to notice the multicast packet.
		deadline := time.Now().Add(2 * time.Second)
		for !allowedByHost(host, lanPort) && time.Now().Before(deadline) {
			time.Sleep(30 * time.Millisecond)
		}
	}
	if !allowedByHost(host, lanPort) {
		t.Skip("multicast loopback delivery is unavailable in this environment")
	}
	// The client's dynamic listener for the announced port must become reachable.
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", localAddr(lanPort), 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("multicast-announced port %d never became reachable on the client: %v", lanPort, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	echoRoundTrip(t, localAddr(lanPort), []byte("multicast-discovered LAN game"), 10*time.Second)
}

// allowedByHost reports whether Host.AllowedPorts contains port.
func allowedByHost(h *tunnel.Host, port int) bool {
	for _, p := range h.AllowedPorts() {
		if p == port {
			return true
		}
	}
	return false
}

// TestClientConfigValidation checks immediate, user-facing errors.
func TestClientConfigValidation(t *testing.T) {
	host := startTestHost(t, []int{25565}, oneUser(t, "A", "password"))
	invite := host.InviteToken()

	if _, err := tunnel.StartClient(tunnel.ClientConfig{Invite: "garbage", Login: "A", Password: "x"}); err == nil {
		t.Fatalf("garbage invite accepted")
	}
	if _, err := tunnel.StartClient(tunnel.ClientConfig{Invite: invite, Login: "", Password: "x"}); err == nil {
		t.Fatalf("empty login accepted")
	}
	if _, err := tunnel.StartClient(tunnel.ClientConfig{Invite: invite, Login: "A", Password: ""}); err == nil {
		t.Fatalf("empty password accepted")
	}
	// A valid invite starts the client; cancelling it returns quickly.
	c, err := tunnel.StartClient(clientConfig(invite, "A", "password", nil))
	if err != nil {
		t.Fatalf("valid client failed to start: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}
