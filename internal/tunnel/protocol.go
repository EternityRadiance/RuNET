package tunnel

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"

	"runet/internal/crypto"
)

// Wire packet types. 0x01/0x02 are punch packets (internal/stun), 0x03..0x06
// are authenticated session packets, 0x10..0x14 are the handshake.
const (
	ProtoVersion = 1

	PktData      byte = 0x03
	PktKeepAlive byte = 0x04
	PktBye       byte = 0x05
	PktKick      byte = 0x06

	PktHello     byte = 0x10
	PktChallenge byte = 0x11
	PktProof     byte = 0x12
	PktAccept    byte = 0x13
	PktReject    byte = 0x14
)

// Reject reasons carried in Reject packets.
const (
	RejectBadCredentials byte = 1
	RejectRoomFull       byte = 2
	RejectLocked         byte = 3
	RejectRoomMismatch   byte = 4
	RejectProtocol       byte = 5
)

const (
	sessionHeaderLen = 1 + 4 + 8 // type + conv + counter

	helloFixedLen   = 1 + 1 + 4 + 8 + 32 + 8 + 1 // 55
	maxUsernameWire = 32
	helloMinLen     = helloFixedLen + 1
	helloMaxLen     = helloFixedLen + maxUsernameWire

	challengeCoreLen = 1 + 1 + 4 + 32 + 8 + 8 + 16 + 1 + 4 + 1 // 76
	challengeSigLen  = 64
	challengeLen     = challengeCoreLen + challengeSigLen // 140

	proofLen  = 1 + 1 + 4 + 8 + 32 // 46
	acceptLen = 1 + 1 + 4 + 8 + 32 // 46
	rejectLen = 1 + 1 + 4 + 8 + 1  // 15
)

// ErrMalformed is wrapped by every packet parser failure.
var ErrMalformed = errors.New("tunnel: malformed packet")

const (
	challengeSignContext = "mc-p2p/v1 challenge\x00"
	labelProof           = "mc-p2p/v1 proof"
	labelConfirm         = "mc-p2p/v1 confirm"
	labelC2S             = "mc-p2p/v1 c2s"
	labelS2C             = "mc-p2p/v1 s2c"
	labelClientProof     = "mc-p2p/v1 client-proof\x00"
	labelHostOK          = "mc-p2p/v1 host-ok\x00"
)

// RejectReasonText returns a user-facing (Russian) description of a reject.
func RejectReasonText(reason byte) string {
	switch reason {
	case RejectBadCredentials:
		return "Неверный логин или пароль"
	case RejectRoomFull:
		return "Комната заполнена: достигнут лимит 20 игроков"
	case RejectLocked:
		return "Слишком много неудачных попыток входа, попробуйте позже"
	case RejectRoomMismatch:
		return "Код подключения устарел или не соответствует этой комнате"
	default:
		return "Хост отклонил подключение"
	}
}

// Hello is the first handshake packet (client -> host).
type Hello struct {
	Conv        uint32
	RoomID      [8]byte
	ClientPub   [32]byte
	ClientNonce [8]byte
	Username    string
}

// Marshal encodes Hello.
func (h *Hello) Marshal() ([]byte, error) {
	if len(h.Username) == 0 || len(h.Username) > maxUsernameWire || !utf8.ValidString(h.Username) {
		return nil, errors.New("tunnel: invalid username length")
	}
	b := make([]byte, helloFixedLen+len(h.Username))
	b[0] = PktHello
	b[1] = ProtoVersion
	binary.BigEndian.PutUint32(b[2:6], h.Conv)
	copy(b[6:14], h.RoomID[:])
	copy(b[14:46], h.ClientPub[:])
	copy(b[46:54], h.ClientNonce[:])
	b[54] = byte(len(h.Username))
	copy(b[55:], h.Username)
	return b, nil
}

// ParseHello decodes a Hello packet.
func ParseHello(b []byte) (*Hello, error) {
	if len(b) < helloMinLen || len(b) > helloMaxLen || b[0] != PktHello || b[1] != ProtoVersion {
		return nil, fmt.Errorf("%w: hello", ErrMalformed)
	}
	ulen := int(b[54])
	if ulen < 1 || ulen > maxUsernameWire || len(b) != helloFixedLen+ulen {
		return nil, fmt.Errorf("%w: hello username length", ErrMalformed)
	}
	if !utf8.Valid(b[55:]) {
		return nil, fmt.Errorf("%w: hello username encoding", ErrMalformed)
	}
	h := &Hello{Conv: binary.BigEndian.Uint32(b[2:6]), Username: string(b[55:])}
	copy(h.RoomID[:], b[6:14])
	copy(h.ClientPub[:], b[14:46])
	copy(h.ClientNonce[:], b[46:54])
	return h, nil
}

// Challenge is the host's signed response to Hello. It carries the host's
// ephemeral X25519 key, nonces, the per-user Argon2id salt/params and an
// Ed25519 signature by the room identity from the invite token.
type Challenge struct {
	Conv        uint32
	HostPub     [32]byte
	ServerNonce [8]byte
	HandshakeID [8]byte
	Salt        [16]byte
	Argon       crypto.Argon2Params
	Sig         [64]byte
}

func (c *Challenge) core() []byte {
	b := make([]byte, challengeCoreLen)
	b[0] = PktChallenge
	b[1] = ProtoVersion
	binary.BigEndian.PutUint32(b[2:6], c.Conv)
	copy(b[6:38], c.HostPub[:])
	copy(b[38:46], c.ServerNonce[:])
	copy(b[46:54], c.HandshakeID[:])
	copy(b[54:70], c.Salt[:])
	b[70] = byte(c.Argon.Time)
	binary.BigEndian.PutUint32(b[71:75], c.Argon.Memory)
	b[75] = c.Argon.Threads
	return b
}

// Sign fills c.Sig using the host's Ed25519 identity seed. The signature
// covers the exact Hello bytes plus the Challenge core.
func (c *Challenge) Sign(identitySeed, helloRaw []byte) error {
	core := c.core()
	msg := make([]byte, 0, len(challengeSignContext)+len(helloRaw)+len(core))
	msg = append(msg, challengeSignContext...)
	msg = append(msg, helloRaw...)
	msg = append(msg, core...)
	sig, err := crypto.SignEd25519(identitySeed, msg)
	if err != nil {
		return err
	}
	copy(c.Sig[:], sig)
	return nil
}

// Marshal encodes Challenge including its signature.
func (c *Challenge) Marshal() []byte {
	b := make([]byte, challengeLen)
	copy(b, c.core())
	copy(b[challengeCoreLen:], c.Sig[:])
	return b
}

// UnmarshalChallenge decodes a Challenge without verifying its signature.
func UnmarshalChallenge(b []byte) (*Challenge, error) {
	if len(b) != challengeLen || b[0] != PktChallenge || b[1] != ProtoVersion {
		return nil, fmt.Errorf("%w: challenge", ErrMalformed)
	}
	c := &Challenge{
		Conv:  binary.BigEndian.Uint32(b[2:6]),
		Argon: crypto.Argon2Params{Time: uint32(b[70]), Memory: binary.BigEndian.Uint32(b[71:75]), Threads: b[75], KeyLen: 32},
	}
	copy(c.HostPub[:], b[6:38])
	copy(c.ServerNonce[:], b[38:46])
	copy(c.HandshakeID[:], b[46:54])
	copy(c.Salt[:], b[54:70])
	copy(c.Sig[:], b[challengeCoreLen:])
	if err := c.Argon.Validate(); err != nil {
		return nil, fmt.Errorf("%w: challenge argon2 params: %v", ErrMalformed, err)
	}
	return c, nil
}

// VerifyChallenge verifies the host identity signature over helloRaw + the
// raw Challenge packet.
func VerifyChallenge(identityPub, helloRaw, raw []byte) bool {
	if len(raw) != challengeLen {
		return false
	}
	msg := make([]byte, 0, len(challengeSignContext)+len(helloRaw)+challengeCoreLen)
	msg = append(msg, challengeSignContext...)
	msg = append(msg, helloRaw...)
	msg = append(msg, raw[:challengeCoreLen]...)
	return crypto.VerifyEd25519(identityPub, msg, raw[challengeCoreLen:])
}

// Proof is the client's challenge response.
type Proof struct {
	Conv        uint32
	HandshakeID [8]byte
	Proof       [32]byte
}

// Marshal encodes Proof (46 bytes).
func (p *Proof) Marshal() []byte {
	b := make([]byte, proofLen)
	b[0] = PktProof
	b[1] = ProtoVersion
	binary.BigEndian.PutUint32(b[2:6], p.Conv)
	copy(b[6:14], p.HandshakeID[:])
	copy(b[14:46], p.Proof[:])
	return b
}

// ParseProof decodes a Proof packet.
func ParseProof(b []byte) (*Proof, error) {
	if len(b) != proofLen || b[0] != PktProof || b[1] != ProtoVersion {
		return nil, fmt.Errorf("%w: proof", ErrMalformed)
	}
	p := &Proof{Conv: binary.BigEndian.Uint32(b[2:6])}
	copy(p.HandshakeID[:], b[6:14])
	copy(p.Proof[:], b[14:46])
	return p, nil
}

// Accept is the host's final handshake confirmation.
type Accept struct {
	Conv        uint32
	HandshakeID [8]byte
	HostProof   [32]byte
}

// Marshal encodes Accept (46 bytes).
func (a *Accept) Marshal() []byte {
	b := make([]byte, acceptLen)
	b[0] = PktAccept
	b[1] = ProtoVersion
	binary.BigEndian.PutUint32(b[2:6], a.Conv)
	copy(b[6:14], a.HandshakeID[:])
	copy(b[14:46], a.HostProof[:])
	return b
}

// ParseAccept decodes an Accept packet.
func ParseAccept(b []byte) (*Accept, error) {
	if len(b) != acceptLen || b[0] != PktAccept || b[1] != ProtoVersion {
		return nil, fmt.Errorf("%w: accept", ErrMalformed)
	}
	a := &Accept{Conv: binary.BigEndian.Uint32(b[2:6])}
	copy(a.HandshakeID[:], b[6:14])
	copy(a.HostProof[:], b[14:46])
	return a, nil
}

// Reject is sent by the host when authentication or admission fails.
type Reject struct {
	Conv        uint32
	HandshakeID [8]byte
	Reason      byte
}

// Marshal encodes Reject (15 bytes).
func (r *Reject) Marshal() []byte {
	b := make([]byte, rejectLen)
	b[0] = PktReject
	b[1] = ProtoVersion
	binary.BigEndian.PutUint32(b[2:6], r.Conv)
	copy(b[6:14], r.HandshakeID[:])
	b[14] = r.Reason
	return b
}

// ParseReject decodes a Reject packet.
func ParseReject(b []byte) (*Reject, error) {
	if len(b) != rejectLen || b[0] != PktReject || b[1] != ProtoVersion {
		return nil, fmt.Errorf("%w: reject", ErrMalformed)
	}
	r := &Reject{Conv: binary.BigEndian.Uint32(b[2:6]), Reason: b[14]}
	copy(r.HandshakeID[:], b[6:14])
	return r, nil
}

// HandshakeKeys are the four keys derived after ECDH + password mixing.
type HandshakeKeys struct {
	ProofKey   [32]byte
	ConfirmKey [32]byte
	C2SKey     [32]byte // client -> host ChaCha20-Poly1305 key
	S2CKey     [32]byte // host -> client ChaCha20-Poly1305 key
}

// DeriveHandshakeKeys mixes the X25519 shared secret and the Argon2id
// password key with both nonces using HKDF-SHA256.
func DeriveHandshakeKeys(shared, passwordKey, clientNonce, serverNonce []byte) (*HandshakeKeys, error) {
	if len(shared) != 32 || len(passwordKey) != 32 || len(clientNonce) != 8 || len(serverNonce) != 8 {
		return nil, errors.New("tunnel: bad key material sizes")
	}
	ikm := make([]byte, 0, 64)
	ikm = append(ikm, shared...)
	ikm = append(ikm, passwordKey...)
	salt := make([]byte, 0, 16)
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)
	defer crypto.ZeroBytes(ikm)

	k := &HandshakeKeys{}
	labels := []struct {
		label string
		dst   *[32]byte
	}{
		{labelProof, &k.ProofKey},
		{labelConfirm, &k.ConfirmKey},
		{labelC2S, &k.C2SKey},
		{labelS2C, &k.S2CKey},
	}
	for _, l := range labels {
		dk, err := crypto.DeriveKey(ikm, salt, l.label, 32)
		if err != nil {
			return nil, err
		}
		copy(l.dst[:], dk)
		crypto.ZeroBytes(dk)
	}
	return k, nil
}

// TranscriptHash hashes the exact Hello and Challenge bytes.
func TranscriptHash(helloRaw, challengeRaw []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("mc-p2p/v1 transcript\x00"))
	h.Write(helloRaw)
	h.Write(challengeRaw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ComputeClientProof computes HMAC(ProofKey, label || transcriptHash).
func ComputeClientProof(k *HandshakeKeys, th [32]byte) [32]byte {
	buf := make([]byte, 0, len(labelClientProof)+len(th))
	buf = append(buf, labelClientProof...)
	buf = append(buf, th[:]...)
	var out [32]byte
	copy(out[:], crypto.HMACSHA256(k.ProofKey[:], buf))
	return out
}

// ComputeHostProof computes HMAC(ConfirmKey, label || transcriptHash || clientProof).
func ComputeHostProof(k *HandshakeKeys, th, clientProof [32]byte) [32]byte {
	buf := make([]byte, 0, len(labelHostOK)+len(th)+len(clientProof))
	buf = append(buf, labelHostOK...)
	buf = append(buf, th[:]...)
	buf = append(buf, clientProof[:]...)
	var out [32]byte
	copy(out[:], crypto.HMACSHA256(k.ConfirmKey[:], buf))
	return out
}

// ProofsEqual compares two proofs / confirmations in constant time.
func ProofsEqual(a, b [32]byte) bool {
	return hmac.Equal(a[:], b[:])
}
