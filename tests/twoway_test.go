package tests

import (
	"bytes"
	"net"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// startLoopbackSTUN starts a STUN responder that reports the sender's real
// loopback IP and source port (0x0101 Binding Success Response), so the client's
// reply code contains a reachable 127.0.0.1:port address.
func startLoopbackSTUN(t *testing.T) *net.UDPConn {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("loopback stun listen: %v", err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			var txid [12]byte
			copy(txid[:], buf[8:20])
			resp := stunMessage(0x0101, txid, xorMappedAttr(from.IP.To4(), from.Port, txid))
			_, _ = srv.WriteToUDP(resp, from)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// TestTwoWayPunchConnectBehindCGNAT is an end-to-end check of the forced
// two-way code exchange used behind CGNAT: the host's invite points only at a
// silent decoy (so one-way punching can never work), the client shows its reply
// code immediately (invite flag CGNAT + DirectPort=false), the host admits the
// code via AddPunchHint and punches the client's real STUN mapping, the client
// learns the host's real source address from the incoming PUNCH-ACK, sends its
// HELLO there and the encrypted tunnel + game port relay come up.
func TestTwoWayPunchConnectBehindCGNAT(t *testing.T) {
	echoPort, _ := startEchoServer(t)
	hostPub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	hostLogs := &logCapture{}
	host, err := tunnel.StartHost(tunnel.HostConfig{
		Login:             "HostUser",
		UDPPort:           0,
		LANOnly:           true,
		IdentitySeed:      seed,
		Users:             oneUser(t, "Alice", "secret123"),
		AllowedPorts:      []int{echoPort},
		DialIP:            testGameIP,
		IdleTimeout:       8 * time.Second,
		AdvertiseLoopback: false,
		BindIP:            net.IPv4(127, 0, 0, 1),
		NoLANRelay:        true,
		Logf:              hostLogs.logf,
	})
	if err != nil {
		t.Fatalf("start host: %v", err)
	}
	defer host.Close()

	// Silent decoy: the invite endpoint receives packets but never answers.
	decoy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("decoy listen: %v", err)
	}
	defer decoy.Close()

	inv := &stun.Invite{
		RoomID:      host.RoomID(),
		DirectPort:  false,
		CGNAT:       true,
		TCPFallback: false,
		Endpoints:   []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: decoy.LocalAddr().(*net.UDPAddr)}},
	}
	copy(inv.IdentityPub[:], hostPub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}

	stunSrv := startLoopbackSTUN(t)
	clientLogs := &logCapture{}
	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:             token,
		Login:              "Alice",
		Password:           "secret123",
		Ports:              []int{echoPort},
		NoLANRelay:         true,
		DisableTCPFallback: true,
		STUNServers:        []string{stunSrv.LocalAddr().String()},
		STUNTimeout:        600 * time.Millisecond,
		HandshakeTimeout:   10 * time.Second,
		Logf:               clientLogs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	// CGNAT invite: reply code must appear immediately with a parseable hint.
	var hintCode string
	waitFor(t, 3*time.Second, "forced reply code", func() bool {
		st := client.Status()
		if st.NeedReplyCode && st.HintCode != "" {
			hintCode = st.HintCode
			return true
		}
		return false
	})
	hint, err := stun.ParseClientHint(hintCode)
	if err != nil || hint.RoomID != host.RoomID() || !hint.Addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("bad reply code %q: %+v err=%v", hintCode, hint, err)
	}

	// Host admits the player's reply code: PUNCH-ACK series starts.
	if err := host.AddPunchHint(hintCode); err != nil {
		t.Fatalf("AddPunchHint: %v", err)
	}

	// The client learns the host's real source and connects over UDP.
	var st tunnel.ClientStatus
	deadline := time.Now().Add(7 * time.Second)
	for {
		st = client.Status()
		if st.State == tunnel.StateConnected || st.State == tunnel.StateFailed || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.State != tunnel.StateConnected || st.Transport != "UDP" {
		t.Fatalf("two-way punch did not connect: status=%+v\nclient logs:\n%s\nhost logs:\n%s",
			st, clientLogs.String(), hostLogs.String())
	}
	if !clientLogs.contains("Изучен реальный адрес хоста") {
		t.Fatalf("client logs missing learned-source line:\n%s", clientLogs.String())
	}
	if !hostLogs.contains("Впуск:") {
		t.Fatalf("host logs missing admit lines:\n%s", hostLogs.String())
	}

	// Host sees Alice and the game port relay works end-to-end.
	var sessions []tunnel.SessionInfo
	waitFor(t, 3*time.Second, "host session for Alice", func() bool {
		sessions = host.Sessions()
		return len(sessions) == 1 && sessions[0].Login == "Alice"
	})
	payload := make([]byte, 64*1024)
	if err := crypto.FillRandom(payload); err != nil {
		t.Fatalf("random: %v", err)
	}
	echoRoundTrip(t, localAddr(echoPort), payload, 10*time.Second)
}

// TestClientLearnsHostPunchSource verifies the client half of two-way punching
// behind CGNAT: the host's real external mapping (the source address of its
// PUNCH-ACK packets) differs from the STUN endpoint written in the invite. The
// client must send PUNCH+HELLO to the learned source address, otherwise the
// host would never see its HELLO and could not answer with Challenge.
func TestClientLearnsHostPunchSource(t *testing.T) {
	// Invite endpoint: a silent decoy that only records the client's packets.
	decoy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("decoy listen: %v", err)
	}
	defer decoy.Close()
	// The host's real punch source: a different local port than the decoy.
	hostReal, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("host real listen: %v", err)
	}
	defer hostReal.Close()

	fakeSTUN, _ := startFakeSTUNPort(t, 42000)

	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: false, CGNAT: true, Symmetric: true,
		Port1: 42000, Port2: 42004, Delta: 4,
		Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: decoy.LocalAddr().(*net.UDPAddr)}},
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
		STUNServers:        []string{fakeSTUN.LocalAddr().String()},
		STUNTimeout:        600 * time.Millisecond,
		HandshakeTimeout:   6 * time.Second,
		Logf:               logs.logf,
	})
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	// Wait for the client's first PUNCH on the decoy endpoint and remember the
	// client's single UDP socket address.
	if err := decoy.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatalf("decoy deadline: %v", err)
	}
	buf := make([]byte, 512)
	var clientAddr *net.UDPAddr
	for clientAddr == nil {
		n, from, err := decoy.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("decoy did not receive client PUNCH: %v; logs:\n%s", err, logs.String())
		}
		if n > 0 && buf[0] == stun.PktPunch {
			clientAddr = from
		}
	}

	// The host has admitted the reply code and punches from its real mapping.
	nonce, _ := stun.NewPunchNonce()
	if _, err := hostReal.WriteToUDP(stun.BuildPunch(stun.PktPunchAck, room, nonce), clientAddr); err != nil {
		t.Fatalf("send PUNCH-ACK from real host source: %v", err)
	}

	// The client must send its HELLO to the learned source (hostReal) from the
	// same single UDP socket.
	if err := hostReal.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("hostReal deadline: %v", err)
	}
	gotHello := false
	for !gotHello {
		n, from, err := hostReal.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("client did not send HELLO to the learned host source: %v; logs:\n%s", err, logs.String())
		}
		if n >= 14 && buf[0] == tunnel.PktHello && bytes.Equal(buf[6:14], room[:]) {
			if from.Port != clientAddr.Port {
				t.Fatalf("HELLO came from port %d, want the single client socket port %d", from.Port, clientAddr.Port)
			}
			gotHello = true
		}
	}
	waitFor(t, time.Second, "learned host source log line", func() bool {
		return logs.contains("Изучен реальный адрес хоста")
	})
}
