package tests

import (
	"net"
	"sync"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// TestClientCloseDuringReconnectAttemptDoesNotHang reproduces closing the app
// while the client is trying to reconnect to a host that is gone (internet-mode
// invite with TCP fallback enabled).
//
// Both transports lead nowhere: the UDP endpoint is silent, and the TCP
// fallback connects to a socket that accepts the connection but never answers
// the handshake. Before the fix, Client.Close() waited for the whole handshake
// timeout (20-120 s, depending on the mode) and sometimes forever, freezing the
// UI thread inside WM_CLOSE. Close must return promptly instead.
func TestClientCloseDuringReconnectAttemptDoesNotHang(t *testing.T) {
	// A TCP listener that accepts connections and stays silent (never sends a
	// Challenge), so the TCP fallback handshake blocks in readTCPPacket.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("silent tcp listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	silentUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		// The port is busy for UDP: pick a free TCP port that is also free for UDP.
		_ = ln.Close()
		for i := 0; i < 20; i++ {
			l2, err2 := net.Listen("tcp4", "127.0.0.1:0")
			if err2 != nil {
				t.Fatalf("tcp listen: %v", err2)
			}
			p2 := l2.Addr().(*net.TCPAddr).Port
			u2, err3 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p2})
			if err3 == nil {
				ln, silentUDP, port = l2, u2, p2
				err = nil
				break
			}
			_ = l2.Close()
		}
		if err != nil {
			t.Fatalf("no free port for UDP+TCP silent endpoint")
		}
	}
	defer ln.Close()
	defer silentUDP.Close()

	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			// Stay silent: the client will block in readTCPPacket waiting for
			// the Challenge (tcpHandshakeTimeout = 8 s).
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	fakeSTUN, _ := startFakeSTUNPort(t, 0)
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: false, CGNAT: true, TCPFallback: true,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}}},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}

	logs := &logCapture{}
	// Long handshake timeout like the real manual/auto attempts.
	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:             token,
		Login:              "Alice",
		Password:           "secret123",
		Ports:              []int{freeLocalPort(t)},
		NoLANRelay:         true,
		DisableTCPFallback: false,
		STUNServers:        []string{fakeSTUN.LocalAddr().String()},
		STUNTimeout:        600 * time.Millisecond,
		HandshakeTimeout:   30 * time.Second,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}

	// Wait until the TCP fallback has connected to the silent socket and is
	// stuck reading the Challenge.
	waitFor(t, 4*time.Second, "TCP fallback connection to the silent server", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(conns) > 0
	})
	time.Sleep(150 * time.Millisecond)

	start := time.Now()
	done := make(chan struct{})
	go func() {
		_ = client.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("Client.Close hung while a reconnect attempt was in progress (%v elapsed); logs:\n%s",
			time.Since(start), logs.String())
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Logf("Client.Close during handshake took %v", d)
	}
}

// TestClientCloseDuringAutoReconnectAttemptDoesNotHang is the same check with
// a short auto-reconnect-style timeout and a previously saved local port, so
// the bind-fallback path is exercised too.
func TestClientCloseDuringAutoReconnectAttemptDoesNotHang(t *testing.T) {
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("silent udp: %v", err)
	}
	defer silent.Close()
	port := silent.LocalAddr().(*net.UDPAddr).Port
	fakeSTUN, _ := startFakeSTUNPort(t, 0)
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: false, CGNAT: true, TCPFallback: true,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}}},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}
	logs := &logCapture{}
	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:             token,
		Login:              "Alice",
		Password:           "secret123",
		Ports:              []int{freeLocalPort(t)},
		NoLANRelay:         true,
		DisableTCPFallback: false,
		STUNServers:        []string{fakeSTUN.LocalAddr().String()},
		STUNTimeout:        600 * time.Millisecond,
		HandshakeTimeout:   10 * time.Second,
		PreferredLocalPort: 0,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	// Let it reach the punching/TCP fallback phase.
	waitFor(t, 4*time.Second, "TCP fallback attempts started", func() bool {
		return logs.contains("прямых TCP-целей")
	})
	time.Sleep(200 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		_ = client.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("Client.Close hung during reconnect attempt; logs:\n%s", logs.String())
	}
}
