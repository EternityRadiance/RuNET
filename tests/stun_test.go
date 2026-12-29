package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"runet/internal/crypto"
	"runet/internal/stun"
)

func stunAttr(typ uint16, val []byte) []byte {
	b := make([]byte, 4, 4+len(val)+3)
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)))
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func xorMappedAttr(ip net.IP, port int, txid [12]byte) []byte {
	ip16 := ip.To16()
	if ip4 := ip.To4(); ip4 != nil {
		val := make([]byte, 8)
		val[1] = 0x01
		binary.BigEndian.PutUint16(val[2:4], uint16(port)^uint16(0x2112A442>>16))
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], 0x2112A442)
		for i := 0; i < 4; i++ {
			val[4+i] = ip4[i] ^ cookie[i]
		}
		return stunAttr(0x0020, val)
	}
	val := make([]byte, 20)
	val[1] = 0x02
	binary.BigEndian.PutUint16(val[2:4], uint16(port)^uint16(0x2112A442>>16))
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], 0x2112A442)
	copy(mask[4:], txid[:])
	for i := 0; i < 16; i++ {
		val[4+i] = ip16[i] ^ mask[i]
	}
	return stunAttr(0x0020, val)
}

func stunMessage(msgType uint16, txid [12]byte, attrs ...[]byte) []byte {
	body := bytes.Join(attrs, nil)
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:2], msgType)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(hdr[4:8], 0x2112A442)
	copy(hdr[8:20], txid[:])
	return append(hdr, body...)
}

func TestSTUNMessageEncodingAndParsing(t *testing.T) {
	txid := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req := stun.BuildBindingRequest(txid)
	if len(req) != 20 || binary.BigEndian.Uint16(req[0:2]) != 0x0001 ||
		binary.BigEndian.Uint32(req[4:8]) != 0x2112A442 || !bytes.Equal(req[8:], txid[:]) {
		t.Fatalf("malformed binding request: %x", req)
	}

	// XOR-MAPPED-ADDRESS, IPv4, with an unrelated SOFTWARE attribute before it.
	ip := net.IPv4(203, 113, 77, 9)
	resp := stunMessage(0x0101, txid,
		stunAttr(0x8022, []byte("mc-p2p-test")),
		xorMappedAttr(ip, 54321, txid),
		stunAttr(0x0003, []byte{0, 0, 0, 0}), // CHANGE-REQUEST echo, unknown/ignored
	)
	got, err := stun.ParseBindingResponse(resp, txid)
	if err != nil {
		t.Fatalf("parse XOR-MAPPED-ADDRESS: %v", err)
	}
	if !got.IP.Equal(ip) || got.Port != 54321 {
		t.Fatalf("got %v, want %v:54321", got, ip)
	}

	// XORMAPPED takes precedence over MAPPED-ADDRESS.
	plain := make([]byte, 8)
	plain[1] = 0x01
	binary.BigEndian.PutUint16(plain[2:4], 1111)
	copy(plain[4:8], net.IPv4(10, 0, 0, 5).To4())
	resp2 := stunMessage(0x0101, txid, stunAttr(0x0001, plain), xorMappedAttr(ip, 54321, txid))
	got, err = stun.ParseBindingResponse(resp2, txid)
	if err != nil || !got.IP.Equal(ip) || got.Port != 54321 {
		t.Fatalf("XOR-MAPPED-ADDRESS precedence broken: got=%v err=%v", got, err)
	}

	// Legacy MAPPED-ADDRESS fallback.
	got, err = stun.ParseBindingResponse(stunMessage(0x0101, txid, stunAttr(0x0001, plain)), txid)
	if err != nil || !got.IP.Equal(net.IPv4(10, 0, 0, 5)) || got.Port != 1111 {
		t.Fatalf("MAPPED-ADDRESS fallback broken: got=%v err=%v", got, err)
	}

	// IPv6 XOR-MAPPED-ADDRESS.
	ip6 := net.ParseIP("2001:db8::1234")
	got, err = stun.ParseBindingResponse(stunMessage(0x0101, txid, xorMappedAttr(ip6, 4242, txid)), txid)
	if err != nil || !got.IP.Equal(ip6) || got.Port != 4242 {
		t.Fatalf("IPv6 XOR-MAPPED-ADDRESS broken: got=%v err=%v", got, err)
	}

	// Wrong transaction ID must be distinguishable so the client can ignore stale packets.
	if _, err := stun.ParseBindingResponse(resp, [12]byte{9, 9, 9}); !errors.Is(err, stun.ErrTxIDMismatch) {
		t.Fatalf("wrong txid: got %v, want ErrTxIDMismatch", err)
	}
	// Error response.
	if _, err := stun.ParseBindingResponse(stunMessage(0x0111, txid), txid); err == nil {
		t.Fatalf("error response accepted")
	}
	// Malformed responses must fail cleanly.
	badPackets := [][]byte{
		nil,
		req[:19],
		func() []byte { b := append([]byte(nil), resp...); b[4] = 0; return b }(),
		func() []byte { b := append([]byte(nil), resp...); b[0] = 0x02; return b }(),
		func() []byte { b := append([]byte(nil), resp...); b[2], b[3] = 0xff, 0xff; return b }(),
		stunMessage(0x0101, txid), // no mapped address attribute
		stunMessage(0x0101, txid, stunAttr(0x0020, []byte{0, 1, 0, 0})),
		stunMessage(0x0101, txid, stunAttr(0x0020, []byte{0, 9, 0, 0, 0, 0, 0, 0})),
	}
	for i, b := range badPackets {
		if _, err := stun.ParseBindingResponse(b, txid); err == nil {
			t.Fatalf("malformed packet #%d accepted", i)
		}
	}
}

func startFakeSTUNServer(t *testing.T, misdirectFirst bool) (*net.UDPConn, func()) {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("fake stun listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			var txid [12]byte
			copy(txid[:], buf[8:20])
			if misdirectFirst {
				// Reply first with the wrong transaction ID: client must ignore it.
				bad := txid
				bad[0] ^= 0xff
				_, _ = srv.WriteToUDP(stunMessage(0x0101, bad, xorMappedAttr(from.IP, from.Port, bad)), from)
				time.Sleep(10 * time.Millisecond)
			}
			_, _ = srv.WriteToUDP(stunMessage(0x0101, txid, xorMappedAttr(from.IP, from.Port, txid)), from)
		}
	}()
	return srv, func() { _ = srv.Close(); <-done }
}

func TestSTUNQueryOverRealSocket(t *testing.T) {
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("client socket: %v", err)
	}
	defer client.Close()
	srv, stop := startFakeSTUNServer(t, true)
	defer stop()

	res, err := stun.Query(client, []string{srv.LocalAddr().String()}, time.Second)
	if err != nil {
		t.Fatalf("stun query: %v", err)
	}
	want := client.LocalAddr().(*net.UDPAddr)
	if res.Mapped.Port != want.Port || !res.Mapped.IP.Equal(want.IP) {
		t.Fatalf("mapped=%v, want %v", res.Mapped, want)
	}
	if res.Server != srv.LocalAddr().String() || res.RTT <= 0 {
		t.Fatalf("unexpected result metadata: %+v", res)
	}

	// A server that never answers must time out; all-failed must return an error.
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("dead listener: %v", err)
	}
	deadAddr := dead.LocalAddr().String()
	_ = dead.Close()
	if _, err := stun.Query(client, []string{"127.0.0.1:1"}, 150*time.Millisecond); err == nil {
		t.Fatalf("query to an unreachable server succeeded")
	}
	deaf, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("deaf socket: %v", err)
	}
	defer deaf.Close()
	if _, err := stun.Query(client, []string{deadAddr, deaf.LocalAddr().String()}, 150*time.Millisecond); err == nil {
		t.Fatalf("query with no responding servers succeeded")
	}
	// After failed queries the socket deadline must be cleared and the socket usable.
	if err := client.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("deadline reset: %v", err)
	}
	if _, err := stun.Query(nil, nil, 0); err == nil {
		t.Fatalf("nil socket accepted")
	}
}

func testInvite(t *testing.T) (*stun.Invite, []byte) {
	t.Helper()
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	room, err := stun.NewRoomID()
	if err != nil {
		t.Fatalf("room: %v", err)
	}
	inv := &stun.Invite{RoomID: room, Endpoints: []stun.Endpoint{
		{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 47811}},
		{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 47811}},
		{Kind: stun.EndpointManual, Addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 3), Port: 50000}},
	}}
	copy(inv.IdentityPub[:], pub)
	return inv, seed
}

func TestInviteTokenRoundTripAndTamper(t *testing.T) {
	inv, seed := testInvite(t)
	token, err := inv.Sign(seed)
	if err != nil {
		t.Fatalf("sign invite: %v", err)
	}
	if !strings.HasPrefix(token, stun.InvitePrefix) {
		t.Fatalf("token missing prefix: %s", token)
	}
	if len(token) > 220 {
		t.Fatalf("invite token is not compact: %d chars", len(token))
	}
	got, err := stun.ParseInvite("  " + token + "\n")
	if err != nil {
		t.Fatalf("parse invite: %v", err)
	}
	if got.RoomID != inv.RoomID || got.IdentityPub != inv.IdentityPub || len(got.Endpoints) != 3 {
		t.Fatalf("invite fields mismatch")
	}
	for i, ep := range inv.Endpoints {
		g := got.Endpoints[i]
		if g.Kind != ep.Kind || g.Addr.Port != ep.Addr.Port || !g.Addr.IP.Equal(ep.Addr.IP) {
			t.Fatalf("endpoint %d mismatch: got %+v want %+v", i, g, ep)
		}
	}

	// Flip a character in the payload and in the signature: both must fail.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected token structure")
	}
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	if _, err := stun.ParseInvite(parts[0] + "." + flip(parts[1], 5) + "." + parts[2]); !errors.Is(err, stun.ErrInvalidInvite) {
		t.Fatalf("tampered payload accepted or wrong error: %v", err)
	}
	if _, err := stun.ParseInvite(parts[0] + "." + parts[1] + "." + flip(parts[2], 5)); !errors.Is(err, stun.ErrInvalidInvite) {
		t.Fatalf("tampered signature accepted or wrong error: %v", err)
	}
	// Signature from a different identity must fail.
	_, otherSeed, _ := crypto.GenerateIdentity(nil)
	payload, err := decodeInvitePayload(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	otherSig, _ := crypto.SignEd25519(otherSeed, append([]byte("mc-p2p/invite/v1\x00"), payload...))
	forged := stun.InvitePrefix + parts[1] + "." + b64(otherSig)
	if _, err := stun.ParseInvite(forged); !errors.Is(err, stun.ErrInvalidInvite) {
		t.Fatalf("invite signed by another key accepted: %v", err)
	}

	malformed := []string{
		"",
		"garbage",
		"MCP2P1.",
		"MCP2P1.abc",
		"MCP2P0." + parts[1] + "." + parts[2],
		"MCP2P1.!!!." + parts[2],
		"MCP2P1." + parts[1] + ".!!!",
		token + ".extra",
		token[:len(token)-3],
	}
	for _, m := range malformed {
		if _, err := stun.ParseInvite(m); !errors.Is(err, stun.ErrInvalidInvite) {
			t.Fatalf("malformed invite accepted or wrong error (%q): %v", m, err)
		}
	}

	// Construction errors.
	if _, err := (&stun.Invite{RoomID: inv.RoomID}).Sign(seed); err == nil {
		t.Fatalf("invite without endpoints signed")
	}
	if _, err := inv.Sign(seed[:16]); err == nil {
		t.Fatalf("invite signed with short seed")
	}
	if _, err := (&stun.Invite{RoomID: inv.RoomID, Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4zero, Port: 1}}}}).Sign(seed); err == nil {
		t.Fatalf("invite with 0.0.0.0 endpoint signed")
	}
	if _, err := (&stun.Invite{RoomID: inv.RoomID, Endpoints: []stun.Endpoint{{Kind: stun.EndpointSTUN, Addr: &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 70000}}}}).Sign(seed); err == nil {
		t.Fatalf("invite with bad port signed")
	}
	if _, err := (&stun.Invite{RoomID: inv.RoomID, Endpoints: []stun.Endpoint{{Kind: 99, Addr: &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1}}}}).Sign(seed); err == nil {
		t.Fatalf("invite with bad endpoint kind signed")
	}
	many := &stun.Invite{RoomID: inv.RoomID}
	for i := 0; i < 9; i++ {
		many.Endpoints = append(many.Endpoints, stun.Endpoint{Kind: stun.EndpointLAN, Addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, byte(i+1)), Port: 25565}})
	}
	if _, err := many.Sign(seed); err == nil {
		t.Fatalf("invite with 9 endpoints signed")
	}
}

func decodeInvitePayload(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func base64RawURLEncode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestClientHintRoundTripAndMalformed(t *testing.T) {
	room, _ := stun.NewRoomID()
	nonce, _ := stun.NewPunchNonce()
	h := &stun.ClientHint{RoomID: room, Nonce: nonce, Addr: &net.UDPAddr{IP: net.IPv4(100, 64, 1, 2), Port: 61111}}
	code, err := h.Encode()
	if err != nil {
		t.Fatalf("encode hint: %v", err)
	}
	if !strings.HasPrefix(code, stun.ClientHintPrefix) || len(code) > 48 {
		t.Fatalf("unexpected hint code %q (%d chars)", code, len(code))
	}
	got, err := stun.ParseClientHint(code)
	if err != nil {
		t.Fatalf("parse hint: %v", err)
	}
	if got.RoomID != room || got.Nonce != nonce || got.Addr.Port != 61111 || !got.Addr.IP.Equal(net.IPv4(100, 64, 1, 2)) {
		t.Fatalf("hint roundtrip mismatch: %+v", got)
	}
	for _, bad := range []string{"", "MCP2C0." + code[len(stun.ClientHintPrefix):], code + "A", "MCP2C1.!!!", "MCP2C1." + base64RawURLEncode(make([]byte, 23))} {
		if _, err := stun.ParseClientHint(bad); !errors.Is(err, stun.ErrInvalidClientHint) {
			t.Fatalf("malformed hint accepted or wrong error (%q): %v", bad, err)
		}
	}
	if _, err := (&stun.ClientHint{RoomID: room, Addr: &net.UDPAddr{IP: net.IPv4zero, Port: 5}}).Encode(); err == nil {
		t.Fatalf("hint with unspecified address encoded")
	}
	if _, err := (&stun.ClientHint{}).Encode(); err == nil {
		t.Fatalf("nil-address hint encoded")
	}
}

func TestPunchPackets(t *testing.T) {
	room, _ := stun.NewRoomID()
	nonce, _ := stun.NewPunchNonce()
	for _, typ := range []byte{stun.PktPunch, stun.PktPunchAck} {
		pkt := stun.BuildPunch(typ, room, nonce)
		if len(pkt) != 17 {
			t.Fatalf("punch packet size %d, want 17", len(pkt))
		}
		gt, gr, gn, ok := stun.ParsePunch(pkt)
		if !ok || gt != typ || gr != room || gn != nonce {
			t.Fatalf("punch roundtrip failed: typ=%d ok=%v", gt, ok)
		}
		pkt[0] = 0x10 // handshake range, must not parse as punch
		if _, _, _, ok := stun.ParsePunch(pkt); ok {
			t.Fatalf("non-punch type accepted")
		}
	}
	if _, _, _, ok := stun.ParsePunch(make([]byte, 16)); ok {
		t.Fatalf("short punch packet accepted")
	}
	if _, _, _, ok := stun.ParsePunch(make([]byte, 18)); ok {
		t.Fatalf("long punch packet accepted")
	}
	if !stun.ConstantTimeEqual(room[:], room[:]) || stun.ConstantTimeEqual(room[:], nonce[:]) {
		t.Fatalf("ConstantTimeEqual broken")
	}
}

func TestLocalEndpoints(t *testing.T) {
	// Loopback is intentionally excluded from LAN candidates.
	for _, ep := range stun.LocalEndpoints(47811) {
		if ep.Kind != stun.EndpointLAN || ep.Addr.Port != 47811 || ep.Addr.IP.To4() == nil {
			t.Fatalf("bad local endpoint %+v", ep)
		}
		if ep.Addr.IP.IsLoopback() || ep.Addr.IP.IsLinkLocalUnicast() || ep.Addr.IP.IsUnspecified() {
			t.Fatalf("unusable local endpoint advertised: %v", ep.Addr)
		}
	}
}
