package tunnel

import (
	"encoding/hex"
	"fmt"

	"runet/internal/stun"
)

// ClassifyFirstByte returns the packet class for the single-socket UDP
// demultiplexer:
//
//	0x00 / 0x01 : STUN Binding Request / Response
//	0xFE / 0xFD : PUNCH / PUNCH-ACK (hole punching)
//	0x10..0x14  : handshake (Hello, Challenge, Proof, Accept, Reject)
//	0x03..0x06  : encrypted session packets over KCP (data, keep-alive, bye, kick)
//	anything else: UNKNOWN (dropped and logged)
func ClassifyFirstByte(b byte) string {
	switch {
	case b == 0x00 || b == 0x01:
		return "STUN"
	case b == stun.PktPunch || b == stun.PktPunchAck:
		return "PUNCH"
	case b >= 0x10 && b <= 0x14:
		return "HANDSHAKE"
	case b >= 0x03 && b <= 0x06:
		return "SESSION"
	default:
		return "UNKNOWN"
	}
}

// PacketTypeName returns a human-readable name for a UDP packet.
func PacketTypeName(pkt []byte) string {
	if len(pkt) == 0 {
		return "empty"
	}
	switch pkt[0] {
	case 0x00:
		return "STUN-запрос"
	case 0x01:
		return "STUN-ответ"
	case stun.PktPunch:
		return "PUNCH"
	case stun.PktPunchAck:
		return "PUNCH-ACK"
	case PktData:
		return "SESSION-DATA"
	case PktKeepAlive:
		return "SESSION-KEEPALIVE"
	case PktBye:
		return "SESSION-BYE"
	case PktKick:
		return "SESSION-KICK"
	case PktHello:
		return "HELLO"
	case PktChallenge:
		return "CHALLENGE"
	case PktProof:
		return "PROOF"
	case PktAccept:
		return "ACCEPT"
	case PktReject:
		return "REJECT"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", pkt[0])
	}
}

// PacketHeaderHex returns up to max leading bytes of pkt as lowercase hex.
func PacketHeaderHex(pkt []byte, max int) string {
	if max <= 0 || len(pkt) == 0 {
		return ""
	}
	if len(pkt) < max {
		max = len(pkt)
	}
	return hex.EncodeToString(pkt[:max])
}

// PacketClass returns the demultiplexer class of a raw datagram.
func PacketClass(pkt []byte) string {
	if len(pkt) == 0 {
		return "UNKNOWN"
	}
	return ClassifyFirstByte(pkt[0])
}
