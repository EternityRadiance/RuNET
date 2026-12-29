package tests

import (
	"crypto/rand"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// TestConfigPersistentLinksRoundTrip verifies that the saved host room and the
// saved client connection survive config.dat encryption/reopen, that repeated
// logins replace the previous reply code case-insensitively, and that invalid
// values are normalized.
func TestConfigPersistentLinksRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.dat")
	store, err := crypto.OpenConfigStore(path)
	if err != nil {
		t.Fatalf("open config store: %v", err)
	}
	const hint = "MCP2C1.AAAA"
	const newer = "MCP2C1.NEWER"
	const invite = "MCP2P1.saved.invite"
	room := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	err = store.Update(func(c *crypto.AppConfig) error {
		c.HostLink = crypto.HostLink{
			AutoStart: true,
			RoomID:    room,
			Port:      45678,
			Admitted: []crypto.AdmittedLink{
				{Login: "Alice", ReplyCode: hint},
				{Login: "alice", ReplyCode: newer}, // replaces Alice's previous code
				{Login: "Bob", ReplyCode: "MCP2C1.B"},
				{Login: "Empty", ReplyCode: "   "}, // dropped
			},
		}
		c.ClientLink = crypto.ClientLink{AutoReconnect: true, Invite: invite, ReplyCode: hint, LocalPort: 54321}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}
	snap := store.Snapshot()
	if !snap.HostLink.AutoStart || len(snap.HostLink.RoomID) != 8 || snap.HostLink.Port != 45678 {
		t.Fatalf("host link not saved: %+v", snap.HostLink)
	}
	if len(snap.HostLink.Admitted) != 2 {
		t.Fatalf("admitted hints not deduped: %+v", snap.HostLink.Admitted)
	}
	if !strings.EqualFold(snap.HostLink.Admitted[0].Login, "Alice") || snap.HostLink.Admitted[0].ReplyCode != newer {
		t.Fatalf("previous reply code was not replaced: %+v", snap.HostLink.Admitted)
	}
	if snap.HostLink.Admitted[1].Login != "Bob" || snap.HostLink.Admitted[1].ReplyCode != "MCP2C1.B" {
		t.Fatalf("second admitted hint wrong: %+v", snap.HostLink.Admitted)
	}
	if cl := snap.ClientLink; !cl.AutoReconnect || cl.Invite != invite || cl.ReplyCode != hint || cl.LocalPort != 54321 {
		t.Fatalf("client link not saved: %+v", cl)
	}

	// Reopen from disk: everything must survive encryption/decryption.
	store2, err := crypto.OpenConfigStore(path)
	if err != nil {
		t.Fatalf("reopen config store: %v", err)
	}
	snap2 := store2.Snapshot()
	if !snap2.HostLink.AutoStart || len(snap2.HostLink.RoomID) != 8 || snap2.HostLink.Port != 45678 ||
		len(snap2.HostLink.Admitted) != 2 || snap2.HostLink.Admitted[0].ReplyCode != newer {
		t.Fatalf("host link lost after reopen: %+v", snap2.HostLink)
	}
	if snap2.ClientLink != snap.ClientLink {
		t.Fatalf("client link lost after reopen: %+v", snap2.ClientLink)
	}

	// Invalid values are normalized on save.
	if err := store2.Update(func(c *crypto.AppConfig) error {
		c.HostLink.RoomID = []byte{1, 2, 3}
		c.HostLink.Port = 70000
		c.ClientLink.LocalPort = -5
		c.ClientLink.Invite = "  MCP2P1.x  "
		return nil
	}); err != nil {
		t.Fatalf("update invalid: %v", err)
	}
	snap3 := store2.Snapshot()
	if snap3.HostLink.RoomID != nil || snap3.HostLink.Port != 0 || snap3.ClientLink.LocalPort != 0 || snap3.ClientLink.Invite != "MCP2P1.x" {
		t.Fatalf("normalization failed: host=%+v client=%+v", snap3.HostLink, snap3.ClientLink)
	}
}

// TestClientReusesPreferredLocalPort verifies the reconnect port behaviour:
// the client binds the saved local UDP port when it is free and falls back to
// another port (with a diagnostic line) when it is occupied.
func TestClientReusesPreferredLocalPort(t *testing.T) {
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: true,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointManual, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}}},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}
	tmp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("probe port: %v", err)
	}
	want := tmp.LocalAddr().(*net.UDPAddr).Port
	_ = tmp.Close()

	logs := &logCapture{}
	c1, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite: token, Login: "Alice", Password: "secret123",
		Ports: []int{freeLocalPort(t)}, NoLANRelay: true, DisableTCPFallback: true, LANOnly: true,
		HandshakeTimeout: 300 * time.Millisecond, PreferredLocalPort: want, Logf: logs.logf,
	})
	if err != nil {
		t.Fatalf("start client 1: %v", err)
	}
	if got := c1.LocalPort(); got != want {
		t.Fatalf("client bound port %d, want saved port %d", got, want)
	}
	_ = c1.Close()

	// Occupy the saved port: the next client must fall back to a free port.
	occ, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: want})
	if err != nil {
		t.Fatalf("occupy port %d: %v", want, err)
	}
	defer occ.Close()
	logs2 := &logCapture{}
	c2, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite: token, Login: "Alice", Password: "secret123",
		Ports: []int{freeLocalPort(t)}, NoLANRelay: true, DisableTCPFallback: true, LANOnly: true,
		HandshakeTimeout: 300 * time.Millisecond, PreferredLocalPort: want, Logf: logs2.logf,
	})
	if err != nil {
		t.Fatalf("start client 2: %v", err)
	}
	defer c2.Close()
	if got := c2.LocalPort(); got == want || got == 0 {
		t.Fatalf("client 2 port = %d, want fallback (saved %d occupied)", got, want)
	}
	waitFor(t, 2*time.Second, "port fallback log line", func() bool {
		return logs2.contains("занять не удалось")
	})
}

// TestHostPersistentRoomAndAutoReconnect covers the persistent connection
// feature end to end in a CGNAT-like setup (the invite points only at a silent
// decoy, so every connection requires the reply-code punch):
//
//  1. The host remembers the reply code that led to the first successful
//     connection (login "Alice").
//  2. The player's client disconnects and reconnects with the SAME saved local
//     UDP port and the old invite, WITHOUT a new reply code: the host keeps
//     punching the saved address and the client reconnects automatically.
//  3. The host is restarted with the saved room ID, UDP port and admitted
//     reply codes; the player still reconnects with the old invite (same room)
//     and the saved local port, again without a new reply code.
func TestHostPersistentRoomAndAutoReconnect(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	hostPub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	var wantRoom [stun.RoomIDSize]byte
	if _, err := rand.Read(wantRoom[:]); err != nil {
		t.Fatalf("room id: %v", err)
	}
	users := oneUser(t, "Alice", "secret123")
	hostLogs := &logCapture{}
	baseCfg := func() tunnel.HostConfig {
		return tunnel.HostConfig{
			Login: "HostUser", UDPPort: 0, LANOnly: true, IdentitySeed: seed, Users: users,
			AllowedPorts: []int{echoPort}, DialIP: testGameIP, IdleTimeout: 8 * time.Second,
			AdvertiseLoopback: false, BindIP: net.IPv4(127, 0, 0, 1), NoLANRelay: true, Logf: hostLogs.logf,
		}
	}
	cfg1 := baseCfg()
	cfg1.RoomID = append([]byte(nil), wantRoom[:]...)
	host1, err := tunnel.StartHost(cfg1)
	if err != nil {
		t.Fatalf("start host 1: %v", err)
	}
	defer host1.Close()
	if host1.RoomID() != wantRoom {
		t.Fatalf("host room = %x, want %x", host1.RoomID(), wantRoom)
	}
	hostPort := host1.UDPPort()

	// Silent decoy + crafted CGNAT invite (forces the reply-code flow).
	decoy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("decoy listen: %v", err)
	}
	defer decoy.Close()
	inv := &stun.Invite{
		RoomID: wantRoom, DirectPort: false, CGNAT: true, TCPFallback: false,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: decoy.LocalAddr().(*net.UDPAddr)}},
	}
	copy(inv.IdentityPub[:], hostPub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}

	clientLogs := &logCapture{}
	startClient := func(preferredPort int, timeout time.Duration) *tunnel.Client {
		t.Helper()
		stunSrv := startLoopbackSTUN(t)
		c, err := tunnel.StartClient(tunnel.ClientConfig{
			Invite: token, Login: "Alice", Password: "secret123", Ports: []int{echoPort},
			NoLANRelay: true, DisableTCPFallback: true,
			STUNServers:        []string{stunSrv.LocalAddr().String()},
			STUNTimeout:        600 * time.Millisecond,
			HandshakeTimeout:   timeout,
			PreferredLocalPort: preferredPort,
			Logf:               clientLogs.logf,
		})
		if err != nil {
			t.Fatalf("start client: %v", err)
		}
		return c
	}
	waitConnected := func(c *tunnel.Client, what string, timeout time.Duration) {
		t.Helper()
		var st tunnel.ClientStatus
		deadline := time.Now().Add(timeout)
		for {
			st = c.Status()
			if st.State == tunnel.StateConnected || st.State == tunnel.StateFailed || time.Now().After(deadline) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if st.State != tunnel.StateConnected || st.Transport != "UDP" {
			t.Fatalf("%s: not connected over UDP: %+v\nclient logs:\n%s\nhost logs:\n%s",
				what, st, clientLogs.String(), hostLogs.String())
		}
	}
	waitAlice := func(h *tunnel.Host, what string) {
		t.Helper()
		waitFor(t, 3*time.Second, what, func() bool {
			ss := h.Sessions()
			return len(ss) == 1 && ss[0].Login == "Alice"
		})
	}

	// 1. First connection requires the reply code pasted on the host.
	client1 := startClient(0, 8*time.Second)
	hintCode := ""
	waitFor(t, 3*time.Second, "forced reply code", func() bool {
		st := client1.Status()
		if st.NeedReplyCode && st.HintCode != "" {
			hintCode = st.HintCode
			return true
		}
		return false
	})
	if err := host1.AddPunchHint(hintCode); err != nil {
		t.Fatalf("AddPunchHint: %v", err)
	}
	waitConnected(client1, "initial connection", 6*time.Second)
	waitAlice(host1, "host session for Alice")
	var admitted []tunnel.AdmittedHint
	waitFor(t, 2*time.Second, "host associates reply code with Alice", func() bool {
		admitted = host1.AdmittedHints()
		return len(admitted) == 1 && admitted[0].Login == "Alice" && admitted[0].Code == hintCode
	})
	savedPort := client1.LocalPort()
	if savedPort == 0 {
		t.Fatalf("client LocalPort() = 0")
	}
	if err := client1.Close(); err != nil {
		t.Fatalf("close client 1: %v", err)
	}
	waitFor(t, 3*time.Second, "host removes client 1", func() bool { return len(host1.Sessions()) == 0 })

	// 2. Reconnect WITHOUT a new reply code, reusing the saved local port and
	// the old invite: the host auto-punches the saved hint address.
	client2 := startClient(savedPort, 6*time.Second)
	if got := client2.LocalPort(); got != savedPort {
		t.Fatalf("client 2 bound port %d, want saved %d", got, savedPort)
	}
	waitConnected(client2, "automatic reconnect after drop", 6*time.Second)
	waitAlice(host1, "host session for reconnected Alice")
	payload := make([]byte, 16*1024)
	if err := crypto.FillRandom(payload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, localAddr(echoPort), payload, 8*time.Second)
	if err := client2.Close(); err != nil {
		t.Fatalf("close client 2: %v", err)
	}
	waitFor(t, 3*time.Second, "host removes client 2", func() bool { return len(host1.Sessions()) == 0 })

	// 3. Restart the host with the saved room ID, UDP port and admitted hints.
	if err := host1.Close(); err != nil {
		t.Fatalf("close host 1: %v", err)
	}
	cfg2 := baseCfg()
	cfg2.RoomID = append([]byte(nil), wantRoom[:]...)
	cfg2.PreferredPort = hostPort
	cfg2.AdmittedHints = admitted
	host2, err := tunnel.StartHost(cfg2)
	if err != nil {
		t.Fatalf("start host 2: %v", err)
	}
	defer host2.Close()
	if host2.RoomID() != wantRoom {
		t.Fatalf("restored room = %x, want %x", host2.RoomID(), wantRoom)
	}
	if host2.UDPPort() != hostPort {
		t.Fatalf("restored UDP port = %d, want %d", host2.UDPPort(), hostPort)
	}
	if got := host2.AdmittedHints(); len(got) != 1 || got[0].Login != "Alice" || got[0].Code != hintCode {
		t.Fatalf("restored admitted hints = %+v", got)
	}
	if !hostLogs.contains("Загружено сохранённых ответных кодов: 1 (Alice)") {
		t.Fatalf("host logs missing restored-hints line:\n%s", hostLogs.String())
	}

	// The old invite (same room, same host identity) plus the saved local port
	// are enough: no new reply code, no new invite.
	client3 := startClient(savedPort, 6*time.Second)
	if got := client3.LocalPort(); got != savedPort {
		t.Fatalf("client 3 bound port %d, want saved %d", got, savedPort)
	}
	waitConnected(client3, "automatic reconnect after host restart", 6*time.Second)
	waitAlice(host2, "host 2 session for Alice")
	echoRoundTrip(t, localAddr(echoPort), payload, 8*time.Second)

	// The restored invite of host 2 keeps the same room ID, so the room stays
	// recognizable across restarts.
	parsed, err := stun.ParseInvite(host2.InviteToken())
	if err != nil || parsed.RoomID != wantRoom {
		t.Fatalf("restored host invite room mismatch: %+v err=%v", parsed, err)
	}
}
