package stun

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// Invite token format ("хэш-приглашение сети"):
//
//	MCP2P1.<base64url(payload)>.<base64url(ed25519 signature)>
//
// Payload version 2 (binary, compact so the token fits in one chat message):
//
//	[0]       version = 2
//	[1:9]     room ID (8 random bytes)
//	[9:41]    host Ed25519 identity / session public key (32 bytes)
//	[41]      flags: bit0 = Symmetric NAT, bit1 = DirectPort (UPnP/NAT-PMP/LAN)
//	[42:44]   port1: first external UDP port observed by STUN (uint16)
//	[44:46]   port2: external port of another STUN server (uint16, symmetric)
//	[46:48]   delta = port2 - port1 (int16, big-endian two's complement)
//	[48]      endpoint count (1..8)
//	[49:...]  endpoints, 7 bytes each: kind(1) port(2) IPv4(4)
//
// Version 1 payloads (without NAT flags/ports) are still accepted for
// compatibility. The signature covers "mc-p2p/invite/v1\x00" + payload and is
// verified before any field is used.
const (
	InvitePrefix  = "MCP2P1."
	inviteContext = "mc-p2p/invite/v1\x00"
	inviteVersion = 2

	inviteHeaderSizeV1 = 1 + RoomIDSize + 32 + 1                 // 42
	inviteHeaderSizeV2 = 1 + RoomIDSize + 32 + 1 + 2 + 2 + 2 + 1 // 49
	inviteEndpointLen  = 1 + 2 + 4                               // 7
	maxInviteEndpoints = 8

	InviteFlagSymmetric  byte = 1 << 0
	InviteFlagDirectPort byte = 1 << 1
	InviteFlagCGNAT      byte = 1 << 2 // router WAN IP differs from STUN / private: forced two-way exchange
	InviteFlagTCP        byte = 1 << 3 // host has a TCP fallback listener (simultaneous open)
	InviteFlagLANOnly    byte = 1 << 4 // host created the room in local LAN mode (no STUN/UPnP): works only in one LAN

	// ClientHintPrefix starts the player's "Ответный код" (reply code). It is
	// not a credential: it tells the host which public UDP address (and, for
	// symmetric NAT, which predicted port range) to punch towards.
	ClientHintPrefix             = "MCP2C1."
	clientHintSizeV1             = 1 + RoomIDSize + PunchNonceSz + 2 + 4                 // 23
	clientHintSizeV2             = 1 + RoomIDSize + PunchNonceSz + 2 + 4 + 1 + 2 + 2 + 2 // 30
	clientHintFlagSymmetric byte = 1 << 0
)

// ErrInvalidInvite is wrapped by every ParseInvite failure.
var ErrInvalidInvite = errors.New("stun: invalid invite code")

// ErrInvalidClientHint is wrapped by every ParseClientHint failure.
var ErrInvalidClientHint = errors.New("stun: invalid player code")

// EndpointKind describes how an endpoint candidate was obtained.
type EndpointKind uint8

const (
	EndpointSTUN   EndpointKind = 1 // public mapping discovered via STUN
	EndpointLAN    EndpointKind = 2 // direct local network address
	EndpointManual EndpointKind = 3 // entered by the user
	EndpointUPnP   EndpointKind = 4 // port forwarded automatically via UPnP/NAT-PMP
	EndpointTCP    EndpointKind = 5 // TCP fallback endpoint (simultaneous open)
)

func (k EndpointKind) String() string {
	switch k {
	case EndpointSTUN:
		return "STUN"
	case EndpointLAN:
		return "LAN"
	case EndpointManual:
		return "manual"
	case EndpointUPnP:
		return "UPnP"
	case EndpointTCP:
		return "TCP"
	default:
		return "unknown"
	}
}

// Endpoint is one UDP candidate address of the host.
type Endpoint struct {
	Kind EndpointKind
	Addr *net.UDPAddr
}

func (e Endpoint) String() string {
	if e.Addr == nil {
		return "<nil>"
	}
	return e.Addr.String()
}

func validEndpointAddr(addr *net.UDPAddr) error {
	if addr == nil {
		return errors.New("nil address")
	}
	ip4 := addr.IP.To4()
	if ip4 == nil {
		return errors.New("only IPv4 endpoints are supported")
	}
	if addr.Port <= 0 || addr.Port > 65535 {
		return errors.New("port out of range")
	}
	if ip4.IsUnspecified() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast) {
		return errors.New("unusable IPv4 address")
	}
	return nil
}

// NewRoomID returns 8 cryptographically random bytes identifying a host room.
func NewRoomID() ([RoomIDSize]byte, error) {
	var id [RoomIDSize]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return id, fmt.Errorf("stun: room id: %w", err)
	}
	return id, nil
}

// NewPunchNonce returns 8 random bytes for punch packets / reply codes.
func NewPunchNonce() ([PunchNonceSz]byte, error) {
	var n [PunchNonceSz]byte
	if _, err := io.ReadFull(rand.Reader, n[:]); err != nil {
		return n, fmt.Errorf("stun: punch nonce: %w", err)
	}
	return n, nil
}

// Invite is the decoded invitation of a host.
type Invite struct {
	RoomID      [RoomIDSize]byte
	IdentityPub [32]byte
	Endpoints   []Endpoint
	// DirectPort is true when the host is directly reachable without a reply
	// code: an incoming connection was opened on the router via UPnP/NAT-PMP
	// (or the room is in direct LAN mode).
	DirectPort bool
	// Symmetric reports an endpoint-dependent (symmetric) NAT on the host.
	Symmetric bool
	// CGNAT is set when the router WAN address is private/CGNAT or differs
	// from the STUN-observed address: UPnP cannot help, two-way code exchange
	// (forced reply code) is required.
	CGNAT bool
	// TCPFallback is set when the host listens on TCP for a simultaneous-open
	// fallback channel on the same port number as its UDP socket.
	TCPFallback bool
	// LANOnly is set when the host created the room in local mode ("Локальный
	// режим (LAN тест без STUN)"): the invite only contains local LAN addresses
	// and works only while both PCs are in the same local network.
	LANOnly bool
	// Port1/Port2/Delta describe the external ports observed by different STUN
	// servers; for symmetric NAT the next port is predicted as Port2+Delta.
	Port1 uint16
	Port2 uint16
	Delta int16
}

func (inv *Invite) payload() ([]byte, error) {
	if inv == nil {
		return nil, errors.New("nil invite")
	}
	if len(inv.Endpoints) == 0 {
		return nil, errors.New("invite has no endpoints")
	}
	if len(inv.Endpoints) > maxInviteEndpoints {
		return nil, fmt.Errorf("too many endpoints (%d)", len(inv.Endpoints))
	}
	buf := make([]byte, inviteHeaderSizeV2, inviteHeaderSizeV2+len(inv.Endpoints)*inviteEndpointLen)
	buf[0] = inviteVersion
	copy(buf[1:9], inv.RoomID[:])
	copy(buf[9:41], inv.IdentityPub[:])
	var flags byte
	if inv.Symmetric {
		flags |= InviteFlagSymmetric
	}
	if inv.DirectPort {
		flags |= InviteFlagDirectPort
	}
	if inv.CGNAT {
		flags |= InviteFlagCGNAT
	}
	if inv.TCPFallback {
		flags |= InviteFlagTCP
	}
	if inv.LANOnly {
		flags |= InviteFlagLANOnly
	}
	buf[41] = flags
	binary.BigEndian.PutUint16(buf[42:44], inv.Port1)
	binary.BigEndian.PutUint16(buf[44:46], inv.Port2)
	binary.BigEndian.PutUint16(buf[46:48], uint16(inv.Delta))
	buf[48] = byte(len(inv.Endpoints))
	for _, ep := range inv.Endpoints {
		if ep.Kind < EndpointSTUN || ep.Kind > EndpointTCP {
			return nil, fmt.Errorf("bad endpoint kind %d", ep.Kind)
		}
		if err := validEndpointAddr(ep.Addr); err != nil {
			return nil, fmt.Errorf("endpoint %v: %w", ep.Addr, err)
		}
		ip4 := ep.Addr.IP.To4()
		buf = append(buf, byte(ep.Kind))
		buf = binary.BigEndian.AppendUint16(buf, uint16(ep.Addr.Port))
		buf = append(buf, ip4...)
	}
	return buf, nil
}

// Sign encodes and signs the invite with the host's Ed25519 seed.
func (inv *Invite) Sign(identitySeed []byte) (string, error) {
	payload, err := inv.payload()
	if err != nil {
		return "", fmt.Errorf("invite: %w", err)
	}
	sig := signInvite(identitySeed, payload)
	if sig == nil {
		return "", errors.New("invite: cannot sign (bad identity seed)")
	}
	enc := base64.RawURLEncoding
	return InvitePrefix + enc.EncodeToString(payload) + "." + enc.EncodeToString(sig), nil
}

func signInvite(identitySeed, payload []byte) []byte {
	if len(identitySeed) != 32 {
		return nil
	}
	msg := append([]byte(inviteContext), payload...)
	sig, err := ed25519Sign(identitySeed, msg)
	if err != nil {
		return nil
	}
	return sig
}

// ParseInvite decodes and verifies an invite token (version 1 or 2). Every
// failure wraps ErrInvalidInvite. Signature verification is performed before
// the endpoint/NAT fields are used.
func ParseInvite(token string) (*Invite, error) {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, InvitePrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInvalidInvite, InvitePrefix)
	}
	parts := strings.Split(token[len(InvitePrefix):], ".")
	if len(parts) != 2 {
		return nil, fmt.Errorf("%w: malformed token", ErrInvalidInvite)
	}
	enc := base64.RawURLEncoding
	payload, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: bad payload encoding", ErrInvalidInvite)
	}
	sig, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: bad signature encoding", ErrInvalidInvite)
	}
	if len(payload) < inviteHeaderSizeV1+inviteEndpointLen || len(payload) > inviteHeaderSizeV2+maxInviteEndpoints*inviteEndpointLen {
		return nil, fmt.Errorf("%w: bad payload length", ErrInvalidInvite)
	}
	version := payload[0]
	if version != 1 && version != inviteVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidInvite, version)
	}
	var pub [32]byte
	copy(pub[:], payload[9:41])
	msg := append([]byte(inviteContext), payload...)
	if !ed25519Verify(pub[:], msg, sig) {
		return nil, fmt.Errorf("%w: signature verification failed", ErrInvalidInvite)
	}

	headerSize := inviteHeaderSizeV2
	flags := byte(0)
	var port1, port2 uint16
	var delta int16
	countOff := 48
	inv := &Invite{IdentityPub: pub}
	copy(inv.RoomID[:], payload[1:9])
	switch version {
	case 1:
		headerSize = inviteHeaderSizeV1
		countOff = 41
	case inviteVersion:
		flags = payload[41]
		port1 = binary.BigEndian.Uint16(payload[42:44])
		port2 = binary.BigEndian.Uint16(payload[44:46])
		delta = int16(binary.BigEndian.Uint16(payload[46:48]))
		inv.Symmetric = flags&InviteFlagSymmetric != 0
		inv.DirectPort = flags&InviteFlagDirectPort != 0
		inv.CGNAT = flags&InviteFlagCGNAT != 0
		inv.TCPFallback = flags&InviteFlagTCP != 0
		inv.LANOnly = flags&InviteFlagLANOnly != 0
		inv.Port1, inv.Port2, inv.Delta = port1, port2, delta
	}
	count := int(payload[countOff])
	if count < 1 || count > maxInviteEndpoints {
		return nil, fmt.Errorf("%w: bad endpoint count", ErrInvalidInvite)
	}
	if len(payload) != headerSize+count*inviteEndpointLen {
		return nil, fmt.Errorf("%w: endpoint table size mismatch", ErrInvalidInvite)
	}
	off := headerSize
	for i := 0; i < count; i++ {
		rec := payload[off : off+inviteEndpointLen]
		off += inviteEndpointLen
		kind := EndpointKind(rec[0])
		if kind < EndpointSTUN || kind > EndpointTCP {
			return nil, fmt.Errorf("%w: bad endpoint kind", ErrInvalidInvite)
		}
		port := int(binary.BigEndian.Uint16(rec[1:3]))
		ip := net.IPv4(rec[3], rec[4], rec[5], rec[6])
		addr := &net.UDPAddr{IP: ip, Port: port}
		if err := validEndpointAddr(addr); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInvite, err)
		}
		inv.Endpoints = append(inv.Endpoints, Endpoint{Kind: kind, Addr: addr})
	}
	return inv, nil
}

// ClientHint is the reply code ("Ответный код") a player sends to a host that
// sits behind a NAT without UPnP: the player's STUN-mapped UDP address, punch
// nonce and NAT information for port spraying.
type ClientHint struct {
	RoomID [RoomIDSize]byte
	Nonce  [PunchNonceSz]byte
	Addr   *net.UDPAddr
	// Symmetric/Port1/Port2/Delta describe the player's NAT as seen by STUN.
	Symmetric bool
	Port1     uint16
	Port2     uint16
	Delta     int16
}

// Encode renders the hint as "MCP2C1.<base64url>" (payload version 2).
func (h *ClientHint) Encode() (string, error) {
	if h == nil {
		return "", errors.New("nil client hint")
	}
	if err := validEndpointAddr(h.Addr); err != nil {
		return "", fmt.Errorf("client hint: %w", err)
	}
	buf := make([]byte, 0, clientHintSizeV2)
	buf = append(buf, 2)
	buf = append(buf, h.RoomID[:]...)
	buf = append(buf, h.Nonce[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(h.Addr.Port))
	buf = append(buf, h.Addr.IP.To4()...)
	var flags byte
	if h.Symmetric {
		flags |= clientHintFlagSymmetric
	}
	buf = append(buf, flags)
	buf = binary.BigEndian.AppendUint16(buf, h.Port1)
	buf = binary.BigEndian.AppendUint16(buf, h.Port2)
	buf = binary.BigEndian.AppendUint16(buf, uint16(h.Delta))
	return ClientHintPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// ParseClientHint decodes a reply code (payload version 1 or 2).
func ParseClientHint(code string) (*ClientHint, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, ClientHintPrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInvalidClientHint, ClientHintPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(code[len(ClientHintPrefix):])
	if err != nil || len(raw) < clientHintSizeV1 {
		return nil, fmt.Errorf("%w: malformed player code", ErrInvalidClientHint)
	}
	h := &ClientHint{}
	switch raw[0] {
	case 1:
		if len(raw) != clientHintSizeV1 {
			return nil, fmt.Errorf("%w: malformed player code", ErrInvalidClientHint)
		}
	case 2:
		if len(raw) != clientHintSizeV2 {
			return nil, fmt.Errorf("%w: malformed player code", ErrInvalidClientHint)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported player code version", ErrInvalidClientHint)
	}
	copy(h.RoomID[:], raw[1:9])
	copy(h.Nonce[:], raw[9:17])
	port := int(binary.BigEndian.Uint16(raw[17:19]))
	h.Addr = &net.UDPAddr{IP: net.IPv4(raw[19], raw[20], raw[21], raw[22]), Port: port}
	if err := validEndpointAddr(h.Addr); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientHint, err)
	}
	if raw[0] == 2 {
		h.Symmetric = raw[23]&clientHintFlagSymmetric != 0
		h.Port1 = binary.BigEndian.Uint16(raw[24:26])
		h.Port2 = binary.BigEndian.Uint16(raw[26:28])
		h.Delta = int16(binary.BigEndian.Uint16(raw[28:30]))
	}
	return h, nil
}

// ConstantTimeEqual compares two room IDs / nonces in constant time.
func ConstantTimeEqual(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
