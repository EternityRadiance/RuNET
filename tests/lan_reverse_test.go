package tests

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"runet/internal/crypto"
	"runet/internal/tunnel"
)

// listenMulticastForTest opens a LAN discovery listener (224.0.2.60:4445) used
// to check that the host re-broadcasts a player's announcement into its LAN.
func listenMulticastForTest(t *testing.T) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var soErr error
		if err := c.Control(func(fd uintptr) {
			soErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return soErr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:4445")
	if err != nil {
		t.Fatalf("multicast test listener: %v", err)
	}
	conn := pc.(*net.UDPConn)
	p4 := ipv4.NewPacketConn(conn)
	group := &net.UDPAddr{IP: net.IPv4(224, 0, 2, 60)}
	joined := 0
	ifaces, _ := net.Interfaces()
	for i := range ifaces {
		ifi := ifaces[i]
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		iface := ifi
		if err := p4.JoinGroup(&iface, group); err == nil {
			joined++
		}
	}
	if joined == 0 {
		_ = conn.Close()
		t.Fatalf("multicast test listener: no multicast-capable interface")
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestLANServerOnPlayerThreeUsers covers the reverse LAN relay with three
// participants (host + two players):
//
//   - client A (on its own PC) opens a game server "to LAN" and announces it on
//     224.0.2.60:4445; A's client captures it, exposes the port locally and
//     sends the announcement to the host;
//   - the host allows the port, starts its own local relay listener that is
//     bound to A's session, and forwards the announcement (with owner "Alice")
//     to client B and into the host's LAN;
//   - the HOST connects to the relay port on its PC and gets A's game service
//     (host -> host relay -> host opens stream on A's mux -> A dials its local
//     service);
//   - client B connects to its local relay port, which opens a targeted stream
//     (frameSYNTarget "Alice") via the host; the host verifies that Alice
//     announced this port, opens a stream to Alice's PC and relays bytes
//     between the two players' streams.
//
// Every participant uses a distinct loopback alias for its local relay
// listener (127.0.0.3 host, 127.0.0.5 Bob) because all three run on one PC in
// this test; in real use each PC binds 0.0.0.0 on its own machine.
func TestLANServerOnPlayerThreeUsers(t *testing.T) {
	lanPort, _ := startEchoServer(t) // the game server running on Alice's PC (127.0.0.2:lanPort)
	otherPort := freeLocalPort(t)    // allowed port that is NOT lanPort

	users := oneUser(t, "Alice", "lan-rev-pass-1")
	users = append(users, oneUser(t, "Bob", "lan-rev-pass-2")...)
	hostLogs := &logCapture{}
	host := startTestHost(t, []int{otherPort}, users, func(c *tunnel.HostConfig) {
		c.NoLANRelay = false
		c.RelayBindIP = net.IPv4(127, 0, 0, 3)
		c.Logf = hostLogs.logf
	})
	invite := host.InviteToken()

	// Alice: her PC hosts the announced game server; incoming streams from the
	// host must dial the game service on this PC (testGameIP = 127.0.0.2).
	cfgA := clientConfig(invite, "Alice", "lan-rev-pass-1", []int{otherPort})
	cfgA.NoLANRelay = false
	cfgA.DialIP = testGameIP
	cfgA.LANBindIP = net.IPv4(127, 0, 0, 4)
	clientA := startTestClient(t, cfgA)
	waitClientState(t, clientA, tunnel.StateConnected, 6*time.Second)

	// Bob: another player who must see and be able to join Alice's server.
	cfgB := clientConfig(invite, "Bob", "lan-rev-pass-2", []int{otherPort})
	cfgB.NoLANRelay = false
	cfgB.LANBindIP = net.IPv4(127, 0, 0, 5)
	clientB := startTestClient(t, cfgB)
	waitClientState(t, clientB, tunnel.StateConnected, 6*time.Second)

	waitFor(t, 3*time.Second, "host + Alice + Bob connected", func() bool {
		return len(host.Sessions()) == 2
	})
	if allowedByHost(host, lanPort) {
		t.Fatalf("test setup: announced port must not be allowed before the announcement")
	}

	// A listener that plays the role of the Minecraft client on the host's LAN:
	// it must receive the raw announcement re-broadcast by the host.
	lanListener := listenMulticastForTest(t)
	announcement := []byte(fmt.Sprintf("[MOTD]Alice LAN World[/MOTD][AD]%d[/AD]", lanPort))
	// Same call the client's LAN capture loop makes when it hears a local
	// Minecraft "Open to LAN" announcement on 224.0.2.60:4445.
	if !clientA.RelayLocalLAN(announcement) {
		t.Fatalf("client A did not relay its locally captured LAN announcement to the host")
	}

	// The host must re-broadcast the player's announcement into its own LAN so
	// the host's game can discover the server.
	_ = lanListener.SetReadDeadline(time.Now().Add(3 * time.Second))
	rebroadcast := false
	buf := make([]byte, 1500)
	for time.Now().Before(time.Now().Add(3 * time.Second)) {
		n, _, err := lanListener.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if bytes.Equal(buf[:n], announcement) {
			rebroadcast = true
			break
		}
	}
	if !rebroadcast {
		t.Fatalf("host did not re-broadcast Alice's LAN announcement into its LAN; host logs:\n%s", hostLogs.String())
	}

	// Host must allow the dynamically announced port...
	waitFor(t, 4*time.Second, "host allows the port announced by client A", func() bool {
		return allowedByHost(host, lanPort)
	})
	// ...and open its own relay listener for the player-hosted server.
	hostRelayAddr := net.JoinHostPort("127.0.0.3", fmt.Sprintf("%d", lanPort))
	waitDialable(t, hostRelayAddr, 5*time.Second, "host LAN relay for Alice's server")

	// 1) The HOST joins Alice's server through its local relay.
	hostPayload := make([]byte, 48*1024)
	if err := crypto.FillRandom(hostPayload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, hostRelayAddr, hostPayload, 10*time.Second)

	// 2) Bob's relay for Alice's server listens on 127.0.0.5:<lanPort> and
	// routes the connection through the host to Alice's PC.
	bobRelayAddr := net.JoinHostPort("127.0.0.5", fmt.Sprintf("%d", lanPort))
	waitDialable(t, bobRelayAddr, 5*time.Second, "Bob's relay for Alice's server")
	bobPayload := make([]byte, 64*1024)
	if err := crypto.FillRandom(bobPayload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, bobRelayAddr, bobPayload, 10*time.Second)

	// The host logs both relay stages.
	if !hostLogs.contains("LAN-сервер игрока \"Alice\" на порту") {
		t.Fatalf("host logs missing client LAN server line:\n%s", hostLogs.String())
	}
	if !hostLogs.contains("LAN-relay: Bob → Alice:") {
		t.Fatalf("host logs missing client-to-client relay line:\n%s", hostLogs.String())
	}

	// Loop protection: right after re-broadcasting the remote announcement,
	// Bob's capture loop must ignore its own echo instead of forwarding it back.
	if clientB.RelayLocalLAN(announcement) {
		t.Fatalf("client B forwarded the echo of the announcement it just re-broadcast (loop)")
	}
}

// waitDialable waits until addr accepts a TCP connection (listener ready).
func waitDialable(t *testing.T, addr string, timeout time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		conn, err := net.DialTimeout("tcp4", addr, 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s (%s): %v", what, addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
