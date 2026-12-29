package tests

import (
	"net"
	"strings"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// TestInviteLANOnlyFlagRoundTrip verifies the InviteFlagLANOnly bit: the host
// marks LAN-mode invites, and the flag survives signing/parsing (old invites
// without the flag keep parsing as LANOnly=false).
func TestInviteLANOnlyFlagRoundTrip(t *testing.T) {
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	ep := []stun.Endpoint{{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(192, 168, 0, 104), Port: 61387}}}

	lanInv := &stun.Invite{RoomID: room, DirectPort: true, TCPFallback: true, LANOnly: true, Endpoints: ep}
	copy(lanInv.IdentityPub[:], pub)
	tok, err := lanInv.Sign(seed)
	if err != nil {
		t.Fatalf("sign LAN invite: %v", err)
	}
	parsed, err := stun.ParseInvite(tok)
	if err != nil {
		t.Fatalf("parse LAN invite: %v", err)
	}
	if !parsed.LANOnly || !parsed.DirectPort || !parsed.TCPFallback || parsed.CGNAT || parsed.Symmetric {
		t.Fatalf("LAN-only invite flags wrong: %+v", parsed)
	}

	netInv := &stun.Invite{RoomID: room, DirectPort: false, CGNAT: true, TCPFallback: true, Endpoints: ep}
	copy(netInv.IdentityPub[:], pub)
	tok2, err := netInv.Sign(seed)
	if err != nil {
		t.Fatalf("sign net invite: %v", err)
	}
	parsed2, err := stun.ParseInvite(tok2)
	if err != nil {
		t.Fatalf("parse net invite: %v", err)
	}
	if parsed2.LANOnly || !parsed2.CGNAT || parsed2.DirectPort || !parsed2.TCPFallback {
		t.Fatalf("internet invite flags wrong: %+v", parsed2)
	}

	// The LAN-mode host in startTestHost must mark its invite as LAN-only.
	host := startTestHost(t, []int{freeLocalPort(t)}, oneUser(t, "Alice", "secret123"))
	hostInv, err := stun.ParseInvite(host.InviteToken())
	if err != nil {
		t.Fatalf("parse host invite: %v", err)
	}
	if !hostInv.LANOnly || !host.LANOnly() {
		t.Fatalf("host in LAN mode must set the LANOnly invite flag (parsed=%+v)", hostInv)
	}
}

// TestLANOnlyInviteWrongNetworkFailsFast reproduces the cross-network mistake:
// the host created the room in local LAN mode, the player is on another
// network. The invite contains only LAN addresses, none of which belong to the
// player's current subnets. Instead of hanging for the whole two-minute
// handshake timeout with a generic "сеть не отвечает", the client must fail
// within a few seconds with a clear, actionable message and skip TCP fallback.
func TestLANOnlyInviteWrongNetworkFailsFast(t *testing.T) {
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	// 203.0.113.0/24 (TEST-NET-3) is not a subnet of any real local interface.
	inv := &stun.Invite{
		RoomID: room, DirectPort: true, TCPFallback: true, LANOnly: true,
		Endpoints: []stun.Endpoint{
			{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 45888}},
			{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 8), Port: 45888}},
		},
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
		DisableTCPFallback: false,
		HandshakeTimeout:   10 * time.Second,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	var st tunnel.ClientStatus
	deadline := time.Now().Add(6 * time.Second)
	for {
		st = client.Status()
		if st.State == tunnel.StateFailed || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	elapsed := time.Since(start)
	if st.State != tunnel.StateFailed {
		t.Fatalf("client did not fail fast on a foreign LAN-only invite (state=%v after %v); logs:\n%s", st.State, elapsed, logs.String())
	}
	if elapsed > 5*time.Second {
		t.Fatalf("LAN-only foreign invite failure took %v, want <= 5s", elapsed)
	}
	if !strings.Contains(st.Detail, "другой сети") || !strings.Contains(st.Detail, "Локальный режим") {
		t.Fatalf("detail is not actionable: %q", st.Detail)
	}
	for _, want := range []string{
		"Анализ приглашения: в приглашении только локальные адреса (2)",
		"LAN-адреса приглашения: 203.0.113.7:45888, 203.0.113.8:45888",
		"активные подсети этого ПК:",
		"ВНИМАНИЕ: ни один LAN-адрес из приглашения не принадлежит подсетям этого ПК",
		"LAN-приглашение не из этой сети: TCP-резерв не запускаем",
		"ОТКАЗ (быстро",
	} {
		if !logs.contains(want) {
			t.Fatalf("logs missing %q:\n%s", want, logs.String())
		}
	}
	if logs.contains("TCP-резерв (Simultaneous Open): прямых TCP-целей") {
		t.Fatalf("TCP fallback must not be started for a foreign LAN-only invite:\n%s", logs.String())
	}
}

// TestLANOnlyInviteSameSubnetTimeoutMessage verifies the timeout text when the
// LAN-only invite does match a local subnet (e.g. same LAN, but packets are
// blocked): the message explains the LAN-only invite nature and suggests the
// right fix instead of a generic network error.
func TestLANOnlyInviteSameSubnetTimeoutMessage(t *testing.T) {
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	// Loopback always belongs to a local subnet; nobody answers on this port.
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("dead socket: %v", err)
	}
	deadPort := dead.LocalAddr().(*net.UDPAddr).Port
	_ = dead.Close()

	inv := &stun.Invite{
		RoomID: room, DirectPort: true, LANOnly: true,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: deadPort}}},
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
		DisableTCPFallback: true,
		HandshakeTimeout:   1500 * time.Millisecond,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	deadline := time.Now().Add(5 * time.Second)
	var st tunnel.ClientStatus
	for {
		st = client.Status()
		if st.State == tunnel.StateFailed || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st.State != tunnel.StateFailed {
		t.Fatalf("client did not fail after LAN-only timeout (state=%v); logs:\n%s", st.State, logs.String())
	}
	if !strings.Contains(st.Detail, "приглашение создано в локальном режиме (LAN)") || !strings.Contains(st.Detail, "0 входящих UDP-пакетов") {
		t.Fatalf("timeout detail lacks LAN-only explanation: %q", st.Detail)
	}
	if !logs.contains("совпадение по подсети: 127.0.0.1") {
		t.Fatalf("logs missing subnet match line:\n%s", logs.String())
	}
}
