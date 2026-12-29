package tests

import (
	"fmt"
	"net"
	"testing"
	"time"

	"runet/internal/tunnel"
)

// TestLANAnnouncementClientToHostAndOtherPlayers covers the bidirectional LAN
// relay: a game server started on a connected player's PC (client A) announces
// itself on the local network; the announcement must reach the host (the port
// becomes allowed there) and every other player (client B opens the announced
// port and relays game traffic to the host's server). The origin player is
// skipped by the host, and client B ignores the echo of the announcement it
// has just re-broadcast itself (loop protection).
func TestLANAnnouncementClientToHostAndOtherPlayers(t *testing.T) {
	lanPort, _ := startEchoServer(t) // game server on the host, ephemeral port
	otherPort := freeLocalPort(t)    // allowed port that is NOT lanPort

	users := oneUser(t, "Alice", "lan-bidi-pass-1")
	users = append(users, oneUser(t, "Bob", "lan-bidi-pass-2")...)
	host := startTestHost(t, []int{otherPort}, users, func(c *tunnel.HostConfig) {
		c.NoLANRelay = false
	})
	invite := host.InviteToken()

	// Alice: the player whose local game server will announce itself.
	cfgA := clientConfig(invite, "Alice", "lan-bidi-pass-1", []int{otherPort})
	cfgA.NoLANRelay = false
	clientA := startTestClient(t, cfgA)
	waitClientState(t, clientA, tunnel.StateConnected, 6*time.Second)

	// Bob: another player who must see Alice's server in "Local network".
	cfgB := clientConfig(invite, "Bob", "lan-bidi-pass-2", []int{otherPort})
	cfgB.NoLANRelay = false
	clientB := startTestClient(t, cfgB)
	waitClientState(t, clientB, tunnel.StateConnected, 6*time.Second)

	waitFor(t, 3*time.Second, "both players connected to the host", func() bool {
		return len(host.Sessions()) == 2
	})
	if allowedByHost(host, lanPort) {
		t.Fatalf("test setup: announced port must not be allowed before the announcement")
	}

	announcement := []byte(fmt.Sprintf("[MOTD]Alice LAN World[/MOTD][AD]%d[/AD]", lanPort))
	// Same call the client's LAN capture loop makes when it hears a local
	// Minecraft "Open to LAN" announcement on 224.0.2.60:4445.
	if !clientA.RelayLocalLAN(announcement) {
		t.Fatalf("client A did not relay its locally captured LAN announcement to the host")
	}

	// Host must allow the dynamically announced port...
	waitFor(t, 4*time.Second, "host allows the port announced by client A", func() bool {
		return allowedByHost(host, lanPort)
	})

	// ...and client B must open the port locally and relay traffic to the
	// game server running on the host.
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp4", localAddr(lanPort), 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("client B did not open port %d announced by client A: %v", lanPort, lastErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	echoRoundTrip(t, localAddr(lanPort), []byte("LAN from Alice via host to Bob"), 10*time.Second)

	// Loop protection: right after re-broadcasting the remote announcement,
	// client B's capture loop must ignore its own echo instead of forwarding
	// it back to the host.
	if clientB.RelayLocalLAN(announcement) {
		t.Fatalf("client B forwarded the echo of the announcement it just re-broadcast (loop)")
	}
}

// TestLANRelayDisabledHonoursNoLANRelay verifies that NoLANRelay disables both
// directions: a client with LAN relay disabled does not forward local
// announcements, and the host ignores frameLAN from clients when its relay is
// off.
func TestLANRelayDisabledHonoursNoLANRelay(t *testing.T) {
	lanPort, _ := startEchoServer(t)
	otherPort := freeLocalPort(t)
	users := oneUser(t, "Alice", "lan-off-pass-1")
	users = append(users, oneUser(t, "Bob", "lan-off-pass-2")...)
	host := startTestHost(t, []int{otherPort}, users) // NoLANRelay: true by default
	invite := host.InviteToken()

	cfgA := clientConfig(invite, "Alice", "lan-off-pass-1", []int{otherPort})
	cfgA.NoLANRelay = true
	clientA := startTestClient(t, cfgA)
	waitClientState(t, clientA, tunnel.StateConnected, 6*time.Second)
	cfgB := clientConfig(invite, "Bob", "lan-off-pass-2", []int{otherPort})
	cfgB.NoLANRelay = false
	clientB := startTestClient(t, cfgB)
	waitClientState(t, clientB, tunnel.StateConnected, 6*time.Second)
	waitFor(t, 3*time.Second, "both players connected", func() bool { return len(host.Sessions()) == 2 })

	announcement := []byte(fmt.Sprintf("[MOTD]Disabled LAN[/MOTD][AD]%d[/AD]", lanPort))
	if clientA.RelayLocalLAN(announcement) {
		t.Fatalf("client with NoLANRelay=true relayed a local LAN announcement")
	}
	// Even a client with LAN enabled cannot make the host with NoLANRelay=true
	// forward the announcement or allow the port.
	_ = clientB.RelayLocalLAN(announcement)
	time.Sleep(400 * time.Millisecond)
	if allowedByHost(host, lanPort) {
		t.Fatalf("host with NoLANRelay=true allowed an announced LAN port")
	}
	if conn, err := net.DialTimeout("tcp4", localAddr(lanPort), 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("client B opened an announced port although the host LAN relay is disabled")
	}
}
