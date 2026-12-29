package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
)

func TestAnalyzeNATClassification(t *testing.T) {
	ip := net.IPv4(198, 51, 100, 20)
	mk := func(port int) *net.UDPAddr { return &net.UDPAddr{IP: ip, Port: port} }
	sm := func(port int) stun.ServerMapping {
		return stun.ServerMapping{Server: "fake", Mapped: mk(port)}
	}

	// Equal external ports -> Cone NAT.
	cone := stun.AnalyzeNAT([]stun.ServerMapping{sm(40000), sm(40000), sm(40000)})
	if cone.Kind != stun.NATCone || cone.Symmetric() || cone.Port1 != 40000 || cone.Port2 != 40000 || cone.Delta != 0 {
		t.Fatalf("cone analysis wrong: %+v", cone)
	}
	// Different ports -> Symmetric NAT with delta = Port2 - Port1.
	sym := stun.AnalyzeNAT([]stun.ServerMapping{sm(40000), sm(40007)})
	if sym.Kind != stun.NATSymmetric || !sym.Symmetric() || sym.Port1 != 40000 || sym.Port2 != 40007 || sym.Delta != 7 {
		t.Fatalf("symmetric analysis wrong: %+v", sym)
	}
	// Negative delta when the second port is lower.
	neg := stun.AnalyzeNAT([]stun.ServerMapping{sm(40100), sm(40094)})
	if neg.Kind != stun.NATSymmetric || neg.Delta != -6 || neg.Port2 != 40094 {
		t.Fatalf("negative delta analysis wrong: %+v", neg)
	}
	// The first differing pair defines Port2/Delta even with 3 servers.
	mix := stun.AnalyzeNAT([]stun.ServerMapping{sm(40000), sm(40000), sm(40003)})
	if mix.Kind != stun.NATSymmetric || mix.Port1 != 40000 || mix.Port2 != 40003 || mix.Delta != 3 {
		t.Fatalf("3-server mixed analysis wrong: %+v", mix)
	}
	// Three different ports: first two define the delta.
	three := stun.AnalyzeNAT([]stun.ServerMapping{sm(40000), sm(40005), sm(40020)})
	if three.Kind != stun.NATSymmetric || three.Port1 != 40000 || three.Port2 != 40005 || three.Delta != 5 {
		t.Fatalf("3-server distinct analysis wrong: %+v", three)
	}
	// Missing answers are skipped; one mapping is not enough to classify.
	if one := stun.AnalyzeNAT([]stun.ServerMapping{{Server: "dead"}, sm(41000), {Server: "dead2"}}); one.Kind != stun.NATUnknown || one.Port1 != 41000 || len(one.Results) != 1 {
		t.Fatalf("single mapping analysis wrong: %+v", one)
	}
	if none := stun.AnalyzeNAT(nil); none.Kind != stun.NATUnknown || none.Symmetric() {
		t.Fatalf("empty analysis wrong: %+v", none)
	}
	// Two servers on different IPs but the same port are still classified by ports.
	diffIP := stun.AnalyzeNAT([]stun.ServerMapping{
		{Mapped: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 40000}},
		{Mapped: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 2), Port: 40000}},
	})
	if diffIP.Kind != stun.NATCone {
		t.Fatalf("same port on two IPs should be cone by port comparison: %+v", diffIP)
	}
}

func TestSprayPortsRange(t *testing.T) {
	if got := stun.PredictNextPort(40002, 2); got != 40004 {
		t.Fatalf("PredictNextPort(40002,2) = %d", got)
	}
	if got := stun.PredictNextPort(100, 0); got != 101 {
		t.Fatalf("PredictNextPort(100,0) = %d", got)
	}
	if got := stun.PredictNextPort(100, -7); got != 93 {
		t.Fatalf("PredictNextPort(100,-7) = %d", got)
	}

	// delta = 2: predicted = 40004, range 40004 ± 15 stepping by 2 -> 39990..40018.
	ports := stun.SprayPorts(40002, 2, 15)
	if len(ports) != 15 {
		t.Fatalf("delta=2 spray returned %d ports: %v", len(ports), ports)
	}
	if ports[0] != 39990 || ports[len(ports)-1] != 40018 {
		t.Fatalf("delta=2 spray bounds wrong: first=%d last=%d", ports[0], ports[len(ports)-1])
	}
	foundPredicted := false
	for i, p := range ports {
		if p == 40004 {
			foundPredicted = true
		}
		if p < 40004-15 || p > 40004+15 {
			t.Fatalf("port %d outside predicted ± 15", p)
		}
		if p%2 != 40004%2 {
			t.Fatalf("port %d does not respect delta step 2", p)
		}
		if i > 0 && ports[i-1] >= p {
			t.Fatalf("ports not strictly sorted: %v", ports)
		}
	}
	if !foundPredicted {
		t.Fatalf("predicted port 40004 missing from spray: %v", ports)
	}
	// Default radius (0 -> 15).
	if def := stun.SprayPorts(40002, 2, 0); len(def) != len(ports) || def[0] != ports[0] || def[len(def)-1] != ports[len(ports)-1] {
		t.Fatalf("default radius differs: %v vs %v", def, ports)
	}

	// delta = 0: step 1 around port2+1 -> 31 ports.
	zero := stun.SprayPorts(50000, 0, 15)
	if len(zero) != 31 || zero[0] != 49986 || zero[len(zero)-1] != 50016 {
		t.Fatalf("delta=0 spray wrong: len=%d first=%d last=%d", len(zero), zero[0], zero[len(zero)-1])
	}

	// Negative delta: next mapping is below port2, step = |delta| = 3.
	neg := stun.SprayPorts(40000, -3, 15)
	if len(neg) != 11 || neg[0] != 39982 || neg[len(neg)-1] != 40012 {
		t.Fatalf("negative delta spray wrong: len=%d ports=%v", len(neg), neg)
	}
	for i, p := range neg {
		if p < 39997-15 || p > 39997+15 || (39997-p)%3 != 0 {
			t.Fatalf("negative spray port %d violates range/step", p)
		}
		if i > 0 && neg[i-1] >= p {
			t.Fatalf("negative spray not sorted: %v", neg)
		}
	}

	// Boundaries: never return ports outside 1..65535.
	for _, p := range stun.SprayPorts(65530, 5, 15) {
		if p < 1 || p > 65535 {
			t.Fatalf("spray port out of range: %d", p)
		}
	}
	high := stun.SprayPorts(65530, 5, 15)
	if high[len(high)-1] != 65535 {
		t.Fatalf("upper boundary not clamped: %v", high)
	}
	low := stun.SprayPorts(5, -5, 15) // predicted = 0
	if len(low) == 0 {
		t.Fatalf("low boundary spray empty")
	}
	for _, p := range low {
		if p < 1 || p > 65535 {
			t.Fatalf("low boundary port out of range: %d", p)
		}
	}
}

// startFakeSTUNPort starts a STUN responder that always reports the given
// mapped port (0 = echo the client's source port). It returns the server
// socket; stop closes it.
func startFakeSTUNPort(t *testing.T, mappedPort int) (*net.UDPConn, func()) {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("fake stun listen: %v", err)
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
			port := mappedPort
			if port == 0 {
				port = from.Port
			}
			resp := stunMessage(0x0101, txid, xorMappedAttr(net.IPv4(198, 51, 100, 77), port, txid))
			_, _ = srv.WriteToUDP(resp, from)
		}
	}()
	var once sync.Once
	stop := func() { once.Do(func() { _ = srv.Close() }) }
	t.Cleanup(stop)
	return srv, stop
}

func TestQueryMultiClassifiesConeAndSymmetric(t *testing.T) {
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("client socket: %v", err)
	}
	defer client.Close()

	// Symmetric: two servers report different external ports.
	sym1, _ := startFakeSTUNPort(t, 41000)
	sym2, _ := startFakeSTUNPort(t, 41004)
	info, err := stun.QueryMulti(client, []string{sym1.LocalAddr().String(), sym2.LocalAddr().String()}, 800*time.Millisecond)
	if err != nil {
		t.Fatalf("QueryMulti symmetric: %v", err)
	}
	if info.Kind != stun.NATSymmetric || info.Port1 != 41000 || info.Port2 != 41004 || info.Delta != 4 || len(info.Results) != 2 {
		t.Fatalf("symmetric detection wrong: %+v", info)
	}
	if info.Mapped() == nil || !info.Mapped().IP.Equal(net.IPv4(198, 51, 100, 77)) {
		t.Fatalf("mapped address wrong: %v", info.Mapped())
	}

	// Cone: both servers report the same external port.
	cone1, _ := startFakeSTUNPort(t, 42000)
	cone2, _ := startFakeSTUNPort(t, 42000)
	info, err = stun.QueryMulti(client, []string{cone1.LocalAddr().String(), cone2.LocalAddr().String()}, 800*time.Millisecond)
	if err != nil {
		t.Fatalf("QueryMulti cone: %v", err)
	}
	if info.Kind != stun.NATCone || info.Port1 != 42000 || info.Port2 != 42000 || info.Delta != 0 {
		t.Fatalf("cone detection wrong: %+v", info)
	}

	// One answering server + one silent server -> unknown, single mapping.
	live, _ := startFakeSTUNPort(t, 43000)
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("silent socket: %v", err)
	}
	defer silent.Close()
	info, err = stun.QueryMulti(client, []string{silent.LocalAddr().String(), live.LocalAddr().String()}, 250*time.Millisecond)
	if err != nil {
		t.Fatalf("QueryMulti one-answer: %v", err)
	}
	if info.Kind != stun.NATUnknown || info.Port1 != 43000 || len(info.Results) != 1 || info.Symmetric() {
		t.Fatalf("single-answer detection wrong: %+v", info)
	}

	// No server answers at all -> error, socket deadline cleared.
	silent2, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer silent2.Close()
	if _, err := stun.QueryMulti(client, []string{silent.LocalAddr().String(), silent2.LocalAddr().String()}, 200*time.Millisecond); err == nil {
		t.Fatalf("QueryMulti with no answers succeeded")
	}
	// After a timeout the socket must be usable again.
	if info, err := stun.QueryMulti(client, []string{cone1.LocalAddr().String(), cone2.LocalAddr().String()}, 500*time.Millisecond); err != nil || info.Kind != stun.NATCone {
		t.Fatalf("socket unusable after timeout: %v %+v", err, info)
	}
	if _, err := stun.QueryMulti(nil, nil, time.Second); err == nil {
		t.Fatalf("nil socket accepted")
	}
}

// TestKeepAliveHoldsSocket verifies that KeepAlive periodically sends STUN
// Binding Requests from the very same UDP socket (same source port) and stops
// cleanly.
func TestKeepAliveHoldsSocket(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("keepalive server: %v", err)
	}
	defer srv.Close()

	type received struct {
		from *net.UDPAddr
		pkt  []byte
	}
	var mu sync.Mutex
	var got []received
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			mu.Lock()
			got = append(got, received{from: from, pkt: cp})
			mu.Unlock()
		}
	}()
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(got)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("client socket: %v", err)
	}
	defer conn.Close()
	localPort := conn.LocalAddr().(*net.UDPAddr).Port

	ka := stun.NewKeepAlive(conn, []string{srv.LocalAddr().String()}, 40*time.Millisecond)
	ka.Start()
	ka.Start() // second Start must be a no-op

	// Wait for at least 3 requests (initial + 2 periodic).
	deadline := time.Now().Add(1500 * time.Millisecond)
	for count() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	caught := count()
	if caught < 3 {
		t.Fatalf("keep-alive sent only %d requests in time", caught)
	}
	if sent := ka.Sent(); sent < 3 {
		t.Fatalf("KeepAlive.Sent() = %d, want >= 3", sent)
	}

	mu.Lock()
	snapshot := append([]received(nil), got...)
	mu.Unlock()
	seenTx := make(map[[12]byte]bool)
	for i, r := range snapshot {
		// Every request must originate from the very same UDP socket.
		if r.from.Port != localPort || !r.from.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("request %d came from %v, want port %d (same socket)", i, r.from, localPort)
		}
		if len(r.pkt) != 20 {
			t.Fatalf("request %d has length %d, want 20", i, len(r.pkt))
		}
		if binary.BigEndian.Uint16(r.pkt[0:2]) != 0x0001 || binary.BigEndian.Uint32(r.pkt[4:8]) != 0x2112A442 {
			t.Fatalf("request %d is not a STUN Binding Request: %x", i, r.pkt)
		}
		var tx [12]byte
		copy(tx[:], r.pkt[8:20])
		if seenTx[tx] {
			t.Fatalf("request %d reuses transaction id %x", i, tx)
		}
		seenTx[tx] = true
	}

	// Stop must halt the periodic sending.
	ka.Stop()
	ka.Stop() // idempotent
	afterStop := count()
	time.Sleep(160 * time.Millisecond)
	if final := count(); final > afterStop+1 {
		t.Fatalf("keep-alive kept sending after Stop: before=%d after=%d", afterStop, final)
	}

	// A keep-alive that was never started must Stop without blocking.
	ka2 := stun.NewKeepAlive(conn, []string{srv.LocalAddr().String()}, time.Second)
	ka2.Stop()
	if ka2.Sent() != 0 {
		t.Fatalf("unstarted keep-alive reported %d sent", ka2.Sent())
	}
}

func TestInviteV2CarriesNATInfo(t *testing.T) {
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, _ := stun.NewRoomID()
	inv := &stun.Invite{
		RoomID: room, DirectPort: true, Symmetric: true, Port1: 40000, Port2: 40007, Delta: 7,
		Endpoints: []stun.Endpoint{
			{Kind: stun.EndpointUPnP, Addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 47811}},
			{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 40000}},
			{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 40007}},
			{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 47811}},
		},
	}
	copy(inv.IdentityPub[:], pub)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(token) > 230 {
		t.Fatalf("v2 invite token too long: %d", len(token))
	}
	got, err := stun.ParseInvite(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !got.DirectPort || !got.Symmetric || got.Port1 != 40000 || got.Port2 != 40007 || got.Delta != 7 {
		t.Fatalf("NAT fields not preserved: %+v", got)
	}
	if len(got.Endpoints) != 4 || got.Endpoints[0].Kind != stun.EndpointUPnP || got.Endpoints[1].Kind != stun.EndpointSTUN || got.Endpoints[1].Addr.Port != 40000 || got.Endpoints[2].Addr.Port != 40007 {
		t.Fatalf("endpoints not preserved: %+v", got.Endpoints)
	}
	// Negative delta round-trips through the signed payload.
	inv.Delta = -11
	inv.Port2 = 39989
	tokenNeg, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign negative delta: %v", err)
	}
	gotNeg, err := stun.ParseInvite(tokenNeg)
	if err != nil || gotNeg.Delta != -11 || gotNeg.Port2 != 39989 {
		t.Fatalf("negative delta not preserved: %+v err=%v", gotNeg, err)
	}

	// Tampering with the NAT flags/ports region must break the signature.
	parts := bytes.Split([]byte(token), []byte("."))
	payload, _ := base64.RawURLEncoding.DecodeString(string(parts[1]))
	payload[41] ^= stun.InviteFlagSymmetric
	forged := "MCP2P1." + base64.RawURLEncoding.EncodeToString(payload) + "." + string(parts[2])
	if _, err := stun.ParseInvite(forged); err == nil {
		t.Fatalf("token with tampered NAT flags accepted")
	}

	// Legacy version 1 payload (no NAT fields) is still accepted.
	v1 := make([]byte, 0, 49)
	v1 = append(v1, 1)
	v1 = append(v1, room[:]...)
	v1 = append(v1, pub...)
	v1 = append(v1, 1) // one endpoint
	v1 = append(v1, byte(stun.EndpointSTUN), 0x0d, 0x96, 1, 2, 3, 4)
	msg := append([]byte("mc-p2p/invite/v1\x00"), v1...)
	sig, err := crypto.SignEd25519(seed, msg)
	if err != nil {
		t.Fatalf("sign v1: %v", err)
	}
	oldToken := "MCP2P1." + base64.RawURLEncoding.EncodeToString(v1) + "." + base64.RawURLEncoding.EncodeToString(sig)
	oldInv, err := stun.ParseInvite(oldToken)
	if err != nil {
		t.Fatalf("parse v1 invite: %v", err)
	}
	if oldInv.RoomID != room || len(oldInv.Endpoints) != 1 || oldInv.Endpoints[0].Addr.Port != 3478 || oldInv.DirectPort || oldInv.Symmetric {
		t.Fatalf("v1 invite parsed wrong: %+v", oldInv)
	}
}

func TestClientHintV2AndV1Compat(t *testing.T) {
	room, _ := stun.NewRoomID()
	nonce, _ := stun.NewPunchNonce()
	h := &stun.ClientHint{
		RoomID: room, Nonce: nonce,
		Addr:      &net.UDPAddr{IP: net.IPv4(100, 64, 1, 2), Port: 61111},
		Symmetric: true, Port1: 41000, Port2: 41006, Delta: 6,
	}
	code, err := h.Encode()
	if err != nil {
		t.Fatalf("encode hint: %v", err)
	}
	if len(code) > 48 {
		t.Fatalf("hint code too long: %d", len(code))
	}
	got, err := stun.ParseClientHint(code)
	if err != nil {
		t.Fatalf("parse hint: %v", err)
	}
	if got.RoomID != room || got.Nonce != nonce || got.Addr.Port != 61111 || !got.Addr.IP.Equal(net.IPv4(100, 64, 1, 2)) {
		t.Fatalf("hint base fields mismatch: %+v", got)
	}
	if !got.Symmetric || got.Port1 != 41000 || got.Port2 != 41006 || got.Delta != 6 {
		t.Fatalf("hint NAT fields mismatch: %+v", got)
	}
	// Negative delta.
	h.Delta = -6
	h.Port2 = 40994
	codeNeg, _ := h.Encode()
	gotNeg, err := stun.ParseClientHint(codeNeg)
	if err != nil || gotNeg.Delta != -6 || gotNeg.Port2 != 40994 {
		t.Fatalf("negative hint delta lost: %+v err=%v", gotNeg, err)
	}

	// Legacy v1 hint (23 bytes, no NAT fields).
	v1 := make([]byte, 0, 23)
	v1 = append(v1, 1)
	v1 = append(v1, room[:]...)
	v1 = append(v1, nonce[:]...)
	v1 = binary.BigEndian.AppendUint16(v1, 50000)
	v1 = append(v1, 192, 168, 1, 50)
	oldCode := "MCP2C1." + base64.RawURLEncoding.EncodeToString(v1)
	oldHint, err := stun.ParseClientHint(oldCode)
	if err != nil {
		t.Fatalf("parse v1 hint: %v", err)
	}
	if oldHint.RoomID != room || oldHint.Addr.Port != 50000 || !oldHint.Addr.IP.Equal(net.IPv4(192, 168, 1, 50)) || oldHint.Symmetric {
		t.Fatalf("v1 hint parsed wrong: %+v", oldHint)
	}

	badCodes := []string{
		"", "MCP2C1.", "MCP2C1.!!!",
		"MCP2C1." + base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), v1...), 0)), // v1 with trailing byte
		"MCP2C1." + base64.RawURLEncoding.EncodeToString(append([]byte{3}, v1[1:]...)),          // unknown version
	}
	for _, bad := range badCodes {
		if _, err := stun.ParseClientHint(bad); err == nil {
			t.Fatalf("malformed hint accepted: %q", bad)
		}
	}
}
