package tests

import (
	"encoding/binary"
	"strings"
	"testing"

	"runet/internal/crypto"
	"runet/internal/tunnel"
)

func TestHelloPacket(t *testing.T) {
	clientPriv, err := crypto.GenerateX25519Key(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	h := &tunnel.Hello{
		Conv:        0x01020304,
		RoomID:      [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		ClientNonce: [8]byte{8, 7, 6, 5, 4, 3, 2, 1},
		Username:    "Steve_01",
	}
	copy(h.ClientPub[:], clientPriv.PublicKey().Bytes())
	raw, err := h.Marshal()
	if err != nil {
		t.Fatalf("marshal hello: %v", err)
	}
	if len(raw) != 55+len(h.Username) || raw[0] != tunnel.PktHello || raw[1] != tunnel.ProtoVersion {
		t.Fatalf("unexpected hello layout: len=%d", len(raw))
	}
	if binary.BigEndian.Uint32(raw[2:6]) != h.Conv {
		t.Fatalf("conv not encoded big-endian")
	}
	got, err := tunnel.ParseHello(raw)
	if err != nil {
		t.Fatalf("parse hello: %v", err)
	}
	if *got != *h {
		t.Fatalf("hello roundtrip mismatch: got=%+v want=%+v", got, h)
	}

	// Marshal validation.
	for _, name := range []string{"", strings.Repeat("a", 33), "\xff\xfe"} {
		bad := *h
		bad.Username = name
		if _, err := bad.Marshal(); err == nil {
			t.Fatalf("invalid username %q marshaled", name)
		}
	}

	// Parse validation: type, version, length bounds, ulen, encoding.
	if _, err := tunnel.ParseHello(raw[:len(raw)-1]); err == nil {
		t.Fatalf("truncated hello accepted")
	}
	if _, err := tunnel.ParseHello(append(append([]byte(nil), raw...), 'x')); err == nil {
		t.Fatalf("hello with trailing byte accepted")
	}
	if _, err := tunnel.ParseHello(raw[:54]); err == nil {
		t.Fatalf("hello without username length accepted")
	}
	for _, mutate := range []func(b []byte){
		func(b []byte) { b[0] = 0x11 },
		func(b []byte) { b[1] = 2 },
		func(b []byte) { b[54] = 0 },
		func(b []byte) { b[54] = 33 },
		func(b []byte) { b[54] = 5 },
		func(b []byte) { b[len(b)-1] = 0xff; b[len(b)-2] = 0xfe },
	} {
		bad := append([]byte(nil), raw...)
		mutate(bad)
		if _, err := tunnel.ParseHello(bad); err == nil {
			t.Fatalf("malformed hello accepted: %x", bad)
		}
	}
}

func TestChallengeProofAcceptReject(t *testing.T) {
	hostPub, hostSeed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	_, otherSeed, _ := crypto.GenerateIdentity(nil)
	clientPriv, _ := crypto.GenerateX25519Key(nil)
	hostPriv, _ := crypto.GenerateX25519Key(nil)

	hello := &tunnel.Hello{Conv: 77, RoomID: [8]byte{9, 9, 9}, Username: "Alex"}
	copy(hello.ClientPub[:], clientPriv.PublicKey().Bytes())
	helloRaw, err := hello.Marshal()
	if err != nil {
		t.Fatalf("hello: %v", err)
	}

	ch := &tunnel.Challenge{
		Conv:        77,
		ServerNonce: [8]byte{1, 1, 1, 1, 1, 1, 1, 1},
		HandshakeID: [8]byte{2, 2, 2, 2, 2, 2, 2, 2},
		Argon:       crypto.DefaultArgon2Params,
	}
	copy(ch.HostPub[:], hostPriv.PublicKey().Bytes())
	copy(ch.Salt[:], []byte("0123456789abcdef"))
	if err := ch.Sign(hostSeed, helloRaw); err != nil {
		t.Fatalf("sign challenge: %v", err)
	}
	chRaw := ch.Marshal()
	if len(chRaw) != 140 || chRaw[0] != tunnel.PktChallenge {
		t.Fatalf("unexpected challenge size %d", len(chRaw))
	}
	if !tunnel.VerifyChallenge(hostPub, helloRaw, chRaw) {
		t.Fatalf("valid challenge signature rejected")
	}
	if tunnel.VerifyChallenge(hostPub, append(append([]byte(nil), helloRaw...), 0), chRaw) {
		t.Fatalf("signature valid for different Hello")
	}
	tampered := append([]byte(nil), chRaw...)
	tampered[100] ^= 0x01
	if tunnel.VerifyChallenge(hostPub, helloRaw, tampered) {
		t.Fatalf("tampered challenge accepted")
	}
	if tunnel.VerifyChallenge(hostPub, helloRaw, chRaw[:139]) {
		t.Fatalf("short challenge accepted")
	}
	if tunnel.VerifyChallenge([]byte("short"), helloRaw, chRaw) {
		t.Fatalf("bad identity key accepted")
	}
	if err := ch.Sign(hostSeed[:8], helloRaw); err == nil {
		t.Fatalf("challenge signed with short seed")
	}

	parsed, err := tunnel.UnmarshalChallenge(chRaw)
	if err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	if parsed.Conv != ch.Conv || parsed.HostPub != ch.HostPub || parsed.ServerNonce != ch.ServerNonce ||
		parsed.HandshakeID != ch.HandshakeID || parsed.Salt != ch.Salt || parsed.Sig != ch.Sig ||
		parsed.Argon != ch.Argon {
		t.Fatalf("challenge roundtrip mismatch: %+v vs %+v", parsed, ch)
	}
	// Malformed challenges, including abusive Argon2 parameters.
	for _, mutate := range []func(b []byte){
		func(b []byte) { b[0] = 0x12 },
		func(b []byte) { b[1] = 9 },
		func(b []byte) { b[70] = 0 },
		func(b []byte) { binary.BigEndian.PutUint32(b[71:75], 1024) },
		func(b []byte) { binary.BigEndian.PutUint32(b[71:75], 1<<30) },
		func(b []byte) { b[75] = 0 },
		func(b []byte) { b[75] = 200 },
	} {
		bad := append([]byte(nil), chRaw...)
		mutate(bad)
		if _, err := tunnel.UnmarshalChallenge(bad); err == nil {
			t.Fatalf("malformed challenge accepted")
		}
	}
	if _, err := tunnel.UnmarshalChallenge(chRaw[:139]); err == nil {
		t.Fatalf("short challenge accepted")
	}
	if _, err := tunnel.UnmarshalChallenge(append(append([]byte(nil), chRaw...), 0)); err == nil {
		t.Fatalf("long challenge accepted")
	}

	// Key agreement + challenge-response + confirmation on both sides.
	sharedHost, err := crypto.X25519Shared(hostPriv, hello.ClientPub[:])
	if err != nil {
		t.Fatalf("host ecdh: %v", err)
	}
	sharedClient, err := crypto.X25519Shared(clientPriv, ch.HostPub[:])
	if err != nil {
		t.Fatalf("client ecdh: %v", err)
	}
	salt := ch.Salt[:]
	keyHost := crypto.DeriveArgon2id("correct-password", salt, ch.Argon)
	keyClient := crypto.DeriveArgon2id("correct-password", salt, parsed.Argon)
	th := tunnel.TranscriptHash(helloRaw, chRaw)

	keysHost, err := tunnel.DeriveHandshakeKeys(sharedHost, keyHost, hello.ClientNonce[:], ch.ServerNonce[:])
	if err != nil {
		t.Fatalf("host keys: %v", err)
	}
	keysClient, err := tunnel.DeriveHandshakeKeys(sharedClient, keyClient, hello.ClientNonce[:], parsed.ServerNonce[:])
	if err != nil {
		t.Fatalf("client keys: %v", err)
	}
	if *keysHost != *keysClient {
		t.Fatalf("client and host derived different handshake keys")
	}
	if keysHost.C2SKey == keysHost.S2CKey || keysHost.ProofKey == keysHost.ConfirmKey ||
		keysHost.C2SKey == keysHost.ProofKey || keysHost.S2CKey == keysHost.ConfirmKey {
		t.Fatalf("derived keys are not domain-separated")
	}
	cp := tunnel.ComputeClientProof(keysClient, th)
	cpHost := tunnel.ComputeClientProof(keysHost, th)
	hp := tunnel.ComputeHostProof(keysHost, th, cpHost)
	if !tunnel.ProofsEqual(cp, cpHost) {
		t.Fatalf("client proof mismatch between sides")
	}
	if !tunnel.ProofsEqual(hp, tunnel.ComputeHostProof(keysClient, th, cp)) {
		t.Fatalf("host proof mismatch between sides")
	}
	// A wrong password yields different keys and a proof the host rejects.
	wrongKey := crypto.DeriveArgon2id("wrong-password", salt, ch.Argon)
	keysWrong, _ := tunnel.DeriveHandshakeKeys(sharedClient, wrongKey, hello.ClientNonce[:], ch.ServerNonce[:])
	if tunnel.ProofsEqual(tunnel.ComputeClientProof(keysWrong, th), cpHost) {
		t.Fatalf("proof for wrong password verified")
	}
	// Different transcript (e.g. MITM-modified Hello) yields a different proof.
	th2 := tunnel.TranscriptHash(append(append([]byte(nil), helloRaw...), 0), chRaw)
	if tunnel.ProofsEqual(tunnel.ComputeClientProof(keysHost, th2), cpHost) {
		t.Fatalf("proof does not bind the transcript")
	}
	// Bad key material sizes are rejected.
	if _, err := tunnel.DeriveHandshakeKeys(sharedHost[:16], keyHost, hello.ClientNonce[:], ch.ServerNonce[:]); err == nil {
		t.Fatalf("short shared secret accepted")
	}
	if _, err := tunnel.DeriveHandshakeKeys(sharedHost, keyHost[:16], hello.ClientNonce[:], ch.ServerNonce[:]); err == nil {
		t.Fatalf("short password key accepted")
	}
	if _, err := tunnel.DeriveHandshakeKeys(sharedHost, keyHost, hello.ClientNonce[:4], ch.ServerNonce[:]); err == nil {
		t.Fatalf("short nonce accepted")
	}

	// Proof / Accept / Reject wire formats.
	pf := &tunnel.Proof{Conv: 77, HandshakeID: ch.HandshakeID, Proof: cp}
	pfRaw := pf.Marshal()
	if len(pfRaw) != 46 || pfRaw[0] != tunnel.PktProof {
		t.Fatalf("bad proof encoding")
	}
	gotPf, err := tunnel.ParseProof(pfRaw)
	if err != nil || *gotPf != *pf {
		t.Fatalf("proof roundtrip failed: %v", err)
	}
	acc := &tunnel.Accept{Conv: 77, HandshakeID: ch.HandshakeID, HostProof: hp}
	accRaw := acc.Marshal()
	if len(accRaw) != 46 || accRaw[0] != tunnel.PktAccept {
		t.Fatalf("bad accept encoding")
	}
	gotAcc, err := tunnel.ParseAccept(accRaw)
	if err != nil || *gotAcc != *acc {
		t.Fatalf("accept roundtrip failed: %v", err)
	}
	rej := &tunnel.Reject{Conv: 77, HandshakeID: ch.HandshakeID, Reason: tunnel.RejectRoomFull}
	rejRaw := rej.Marshal()
	if len(rejRaw) != 15 || rejRaw[0] != tunnel.PktReject {
		t.Fatalf("bad reject encoding")
	}
	gotRej, err := tunnel.ParseReject(rejRaw)
	if err != nil || *gotRej != *rej {
		t.Fatalf("reject roundtrip failed: %v", err)
	}
	for i := 0; i < 10; i++ {
		if tunnel.RejectReasonText(byte(i)) == "" {
			t.Fatalf("empty reject text for reason %d", i)
		}
	}
	for _, sample := range [][]byte{pfRaw, accRaw, rejRaw} {
		for _, cut := range []int{0, 1, len(sample) - 1} {
			bad := sample[:cut]
			if _, err := tunnel.ParseProof(bad); err == nil && sample[0] == tunnel.PktProof {
				t.Fatalf("bad proof length accepted")
			}
			if _, err := tunnel.ParseAccept(bad); err == nil && sample[0] == tunnel.PktAccept {
				t.Fatalf("bad accept length accepted")
			}
			if _, err := tunnel.ParseReject(bad); err == nil && sample[0] == tunnel.PktReject {
				t.Fatalf("bad reject length accepted")
			}
		}
	}
	badVersion := append([]byte(nil), accRaw...)
	badVersion[1] = 7
	if _, err := tunnel.ParseAccept(badVersion); err == nil {
		t.Fatalf("accept with wrong version accepted")
	}
	// Signing with a different identity yields a signature that fails verification.
	ch2 := *ch
	if err := ch2.Sign(otherSeed, helloRaw); err != nil {
		t.Fatalf("sign with other identity: %v", err)
	}
	if tunnel.VerifyChallenge(hostPub, helloRaw, ch2.Marshal()) {
		t.Fatalf("challenge signed by another identity verified")
	}
}
