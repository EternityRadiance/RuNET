package tests

import (
	"fmt"
	"net"
	"testing"
	"time"

	"runet/internal/tunnel"
)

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
	cfgB.LANBindIP = net.IPv4(127, 0, 0, 5)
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
