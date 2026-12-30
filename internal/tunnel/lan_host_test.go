package tunnel

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

func newLANTestHost(login, ip string) (*Host, *hostSession, *[]string) {
	var logs []string
	hs := &hostSession{conv: 1, login: login, ip: ip, addr: net.JoinHostPort(ip, "59417")}
	h := &Host{
		cfg:       HostConfig{NoLANRelay: false},
		logf:      func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
		sessions:  map[uint32]*hostSession{1: hs},
		lanSeen:   make(map[string]lanSeenEntry),
		lanOwners: make(map[uint16]string),
		lanRelays: make(map[uint16]*hostLANRelay),
		allowed:   make(map[uint16]bool),
	}
	return h, hs, &logs
}

// TestHandleLANCaptureAttributesPlayerPacket verifies that a LAN announcement
// whose source address belongs to a connected player is attributed to that
// player (not to the host) and that no host relay is opened because the packet
// is already on the host's LAN.
func TestHandleLANCaptureAttributesPlayerPacket(t *testing.T) {
	h, _, logs := newLANTestHost("Alice", "203.0.113.10")
	data := []byte("[MOTD]Alice LAN[/MOTD][AD]45678[/AD]")
	h.handleLANCapture(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 50000}, data)

	if got := h.lanOwners[45678]; got != "Alice" {
		t.Fatalf("lanOwners[45678] = %q, want Alice", got)
	}
	if e, ok := h.lanSeen[string(data)]; !ok || !e.client {
		t.Fatalf("lanSeen entry = %+v (ok=%v), want client=true", e, ok)
	}
	if len(h.lanRelays) != 0 {
		t.Fatalf("host relay was opened for a player on the host's LAN: %v", h.lanRelays)
	}
	if !h.isPortAllowed(45678) {
		t.Fatalf("port 45678 was not allowed")
	}
	if len(*logs) == 0 || !strings.Contains(strings.Join(*logs, "\n"), `LAN-сервер игрока "Alice" на порту 45678`) {
		t.Fatalf("missing player LAN log, got %v", *logs)
	}
}

// TestHandleLANCaptureUnknownSourceIsHostOwned verifies that a packet from an
// address that is not a connected player (the host itself or another device on
// the host's LAN) is forwarded as a host-owned server.
func TestHandleLANCaptureUnknownSourceIsHostOwned(t *testing.T) {
	h, _, _ := newLANTestHost("Alice", "203.0.113.10")
	// No connected sessions: AnnounceLAN must only reach real muxes, so keep
	// the fake host session-free for this host-originated path.
	h.sessions = map[uint32]*hostSession{}
	data := []byte("[MOTD]Host LAN[/MOTD][AD]45679[/AD]")
	h.handleLANCapture(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 50), Port: 50000}, data)

	if e, ok := h.lanSeen[string(data)]; !ok || e.client {
		t.Fatalf("lanSeen entry = %+v (ok=%v), want host-attributed (client=false)", e, ok)
	}
	if _, ok := h.lanOwners[45679]; ok {
		t.Fatalf("host-originated announcement set a client owner: %q", h.lanOwners[45679])
	}
	if len(h.lanRelays) != 0 {
		t.Fatalf("host relay should not be opened for host-owned announcements: %v", h.lanRelays)
	}
}

// TestClientFrameCorrectsHostCaptureRace covers the race where the host's LAN
// capture sees a player's multicast before the player's frameLAN arrives: the
// player frame must still claim ownership, but must not re-broadcast the
// announcement or open a conflicting host relay.
func TestClientFrameCorrectsHostCaptureRace(t *testing.T) {
	h, alice, logs := newLANTestHost("Alice", "203.0.113.10")
	h.sessions = map[uint32]*hostSession{} // no mux forwarding in this unit test
	data := []byte("[MOTD]Race LAN[/MOTD][AD]45680[/AD]")
	h.AnnounceLAN(data) // host capture arrived first (source not yet matched)
	if e := h.lanSeen[string(data)]; e.client {
		t.Fatalf("setup: announcement unexpectedly attributed to a client")
	}
	h.processClientLAN(alice, data, true) // player's frameLAN arrives next

	if got := h.lanOwners[45680]; got != "Alice" {
		t.Fatalf("lanOwners[45680] = %q, want Alice after correction", got)
	}
	if e := h.lanSeen[string(data)]; !e.client {
		t.Fatalf("lanSeen entry not corrected to client=true: %+v", e)
	}
	if len(h.lanRelays) != 0 {
		t.Fatalf("correction must not open a host relay: %v", h.lanRelays)
	}
	joined := strings.Join(*logs, "\n")
	if !strings.Contains(joined, "сервер уже виден в LAN хоста") {
		t.Fatalf("correction path not logged as direct LAN server:\n%s", joined)
	}
	// A duplicate frame from another player within the dedupe window must not
	// steal ownership.
	bob := &hostSession{conv: 2, login: "Bob", ip: "203.0.113.11", addr: "203.0.113.11:59418"}
	h.processClientLAN(bob, data, true)
	if got := h.lanOwners[45680]; got != "Alice" {
		t.Fatalf("duplicate announcement changed owner to %q", got)
	}
}
