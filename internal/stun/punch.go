package stun

// Packet types exchanged over the raw UDP socket before a KCP session exists.
// These live in the same first-byte space as the tunnel handshake packets,
// which are all >= 0x10 (see internal/tunnel).
//
// First-byte UDP demultiplexing on the single tunnel socket:
//
//	0x00 / 0x01 : STUN Binding Request / Response
//	0xFE / 0xFD : PUNCH / PUNCH-ACK (hole punching)
//	0x03..0x06  : encrypted KCP session packets (data, keep-alive, bye, kick)
//	0x10..0x14  : handshake (Hello, Challenge, Proof, Accept, Reject)
const (
	PktPunch    byte = 0xFE // "I am here, please open your NAT towards me"
	PktPunchAck byte = 0xFD // "I am here too, keep punching"
)

const (
	RoomIDSize   = 8
	PunchNonceSz = 8
	punchPktSize = 1 + RoomIDSize + PunchNonceSz
)

// BuildPunch builds a fixed 17-byte punch packet.
func BuildPunch(pktType byte, room [RoomIDSize]byte, nonce [PunchNonceSz]byte) []byte {
	b := make([]byte, punchPktSize)
	b[0] = pktType
	copy(b[1:9], room[:])
	copy(b[9:17], nonce[:])
	return b
}

// ParsePunch parses a punch packet. It accepts only PktPunch and PktPunchAck
// with the exact expected size.
func ParsePunch(b []byte) (pktType byte, room [RoomIDSize]byte, nonce [PunchNonceSz]byte, ok bool) {
	if len(b) != punchPktSize {
		return 0, room, nonce, false
	}
	if b[0] != PktPunch && b[0] != PktPunchAck {
		return 0, room, nonce, false
	}
	copy(room[:], b[1:9])
	copy(nonce[:], b[9:17])
	return b[0], room, nonce, true
}
