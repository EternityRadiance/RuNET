// Package stun implements a minimal RFC 5389 STUN binding client that works
// over an existing UDP socket, plus the signaling primitives used for direct
// P2P connection setup: signed invite tokens, player punch hints and UDP
// hole-punching packets. Only Russian public STUN servers are used by default.
package stun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	magicCookie    uint32 = 0x2112A442
	bindingRequest uint16 = 0x0001
	bindingSuccess uint16 = 0x0101
	bindingError   uint16 = 0x0111

	attrMappedAddress    uint16 = 0x0001
	attrXORReplies       uint16 = 0x0003
	attrXORMappedAddress uint16 = 0x0020

	headerSize = 20
)

// DefaultServers is the list of Russian public STUN servers. All of them
// listen on the standard STUN port 3478.
var DefaultServers = []string{
	"stun.yandex.ru:3478",
	"stun.sipnet.ru:3478",
	"stun.mail.ru:3478",
}

// DefaultTimeout is the per-server STUN timeout.
const DefaultTimeout = 3 * time.Second

// Result is a successful STUN binding discovery.
type Result struct {
	Mapped *net.UDPAddr // public IP:port of the socket as seen by the STUN server
	Server string       // STUN server that answered
	RTT    time.Duration
}

// Query discovers the external UDP address of conn by querying the given STUN
// servers in order. conn is the very socket that will later carry P2P traffic,
// so the returned mapping is the one a peer must send to. Query sets and then
// clears the socket deadline, therefore it must not run concurrently with
// other reads on conn.
func Query(conn *net.UDPConn, servers []string, timeout time.Duration) (Result, error) {
	if conn == nil {
		return Result{}, errors.New("stun: nil UDP socket")
	}
	if len(servers) == 0 {
		servers = DefaultServers
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	var failures []string
	for _, srv := range servers {
		mapped, rtt, err := queryOne(conn, srv, timeout, nil)
		if err == nil {
			return Result{Mapped: mapped, Server: srv, RTT: rtt}, nil
		}
		failures = append(failures, srv+": "+err.Error())
	}
	return Result{}, fmt.Errorf("stun: all servers failed: %s", strings.Join(failures, "; "))
}

func normalizeServer(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), "3478")
}

func queryOne(conn *net.UDPConn, server string, timeout time.Duration, txid *[12]byte) (*net.UDPAddr, time.Duration, error) {
	srvAddr, err := net.ResolveUDPAddr("udp4", normalizeServer(server))
	if err != nil {
		return nil, 0, fmt.Errorf("resolve: %w", err)
	}
	if srvAddr.IP.To4() == nil {
		return nil, 0, errors.New("server has no IPv4 address")
	}
	var id [12]byte
	if txid != nil {
		id = *txid
	} else {
		rnd, err := randomTxID()
		if err != nil {
			return nil, 0, err
		}
		id = rnd
	}
	req := BuildBindingRequest(id)
	start := time.Now()
	if err := conn.SetDeadline(start.Add(timeout)); err != nil {
		return nil, 0, fmt.Errorf("set deadline: %w", err)
	}
	defer conn.SetDeadline(time.Time{}) //nolint:errcheck
	if _, err := conn.WriteToUDP(req, srvAddr); err != nil {
		return nil, 0, fmt.Errorf("send: %w", err)
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return nil, 0, errors.New("timeout")
			}
			return nil, 0, fmt.Errorf("receive: %w", err)
		}
		// Ignore stray packets that are not from the server we asked.
		if !from.IP.Equal(srvAddr.IP) {
			continue
		}
		mapped, err := ParseBindingResponse(buf[:n], id)
		if err != nil {
			if errors.Is(err, ErrTxIDMismatch) {
				continue
			}
			return nil, 0, err
		}
		return mapped, time.Since(start), nil
	}
}

// ErrTxIDMismatch signals a STUN packet belonging to another transaction.
var ErrTxIDMismatch = errors.New("stun: transaction id mismatch")

// NewBindingRequest creates a Binding Request with a fresh random transaction
// ID. It is used on event-driven sockets where responses are routed by txid.
func NewBindingRequest() ([12]byte, []byte, error) {
	id, err := randomTxID()
	if err != nil {
		return id, nil, err
	}
	return id, BuildBindingRequest(id), nil
}

// IsResponsePacket reports whether pkt looks like a STUN Binding response
// (success or error) with the RFC 5389 magic cookie.
func IsResponsePacket(pkt []byte) bool {
	if len(pkt) < headerSize {
		return false
	}
	t := binary.BigEndian.Uint16(pkt[0:2])
	return (t == bindingSuccess || t == bindingError) && binary.BigEndian.Uint32(pkt[4:8]) == magicCookie
}

// ResponseTxID extracts the transaction ID of a binding response.
func ResponseTxID(pkt []byte) ([12]byte, bool) {
	var id [12]byte
	if !IsResponsePacket(pkt) {
		return id, false
	}
	copy(id[:], pkt[8:20])
	return id, true
}

// ParseResponseFor parses a binding response using the transaction ID embedded
// in the packet header.
func ParseResponseFor(pkt []byte) (*net.UDPAddr, error) {
	id, ok := ResponseTxID(pkt)
	if !ok {
		return nil, errors.New("stun: not a binding response")
	}
	return ParseBindingResponse(pkt, id)
}

// BuildBindingRequest builds an RFC 5389 Binding Request with the given
// 96-bit transaction ID.
func BuildBindingRequest(txid [12]byte) []byte {
	pkt := make([]byte, headerSize)
	binary.BigEndian.PutUint16(pkt[0:2], bindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], magicCookie)
	copy(pkt[8:20], txid[:])
	return pkt
}

// ParseBindingResponse validates a STUN Binding Success Response and extracts
// the reflexive transport address (XOR-MAPPED-ADDRESS, falling back to
// MAPPED-ADDRESS for very old servers).
func ParseBindingResponse(pkt []byte, txid [12]byte) (*net.UDPAddr, error) {
	if len(pkt) < headerSize {
		return nil, errors.New("stun: short packet")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if binary.BigEndian.Uint32(pkt[4:8]) != magicCookie {
		return nil, errors.New("stun: bad magic cookie")
	}
	if len(pkt) < headerSize+msgLen {
		return nil, errors.New("stun: truncated message")
	}
	if !bytes.Equal(pkt[8:20], txid[:]) {
		return nil, ErrTxIDMismatch
	}
	if msgType == bindingError {
		return nil, errors.New("stun: server returned an error response")
	}
	if msgType != bindingSuccess {
		return nil, fmt.Errorf("stun: unexpected message type 0x%04x", msgType)
	}

	body := pkt[headerSize : headerSize+msgLen]
	var xorAddr, plainAddr *net.UDPAddr
	for off := 0; off+4 <= len(body); {
		attrType := binary.BigEndian.Uint16(body[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+attrLen > len(body) {
			return nil, errors.New("stun: truncated attribute")
		}
		val := body[off : off+attrLen]
		switch attrType {
		case attrXORMappedAddress:
			if xorAddr == nil {
				a, err := parseXORMapped(val, txid)
				if err != nil {
					return nil, err
				}
				xorAddr = a
			}
		case attrMappedAddress:
			if plainAddr == nil {
				a, err := parseMapped(val)
				if err != nil {
					return nil, err
				}
				plainAddr = a
			}
		}
		off += (attrLen + 3) &^ 3 // attributes are padded to 4-byte boundaries
	}
	if xorAddr != nil {
		return xorAddr, nil
	}
	if plainAddr != nil {
		return plainAddr, nil
	}
	return nil, errors.New("stun: no mapped address attribute")
}

func parseXORMapped(val []byte, txid [12]byte) (*net.UDPAddr, error) {
	if len(val) < 4 {
		return nil, errors.New("stun: short XOR-MAPPED-ADDRESS")
	}
	family := val[1]
	port := int(binary.BigEndian.Uint16(val[2:4]) ^ uint16(magicCookie>>16))
	switch family {
	case 0x01:
		if len(val) < 8 {
			return nil, errors.New("stun: short IPv4 XOR-MAPPED-ADDRESS")
		}
		ip := make(net.IP, 4)
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], magicCookie)
		for i := 0; i < 4; i++ {
			ip[i] = val[4+i] ^ cookie[i]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	case 0x02:
		if len(val) < 20 {
			return nil, errors.New("stun: short IPv6 XOR-MAPPED-ADDRESS")
		}
		ip := make(net.IP, 16)
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], magicCookie)
		copy(mask[4:], txid[:])
		for i := 0; i < 16; i++ {
			ip[i] = val[4+i] ^ mask[i]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	default:
		return nil, fmt.Errorf("stun: unknown address family 0x%02x", family)
	}
}

func parseMapped(val []byte) (*net.UDPAddr, error) {
	if len(val) < 8 {
		return nil, errors.New("stun: short MAPPED-ADDRESS")
	}
	port := int(binary.BigEndian.Uint16(val[2:4]))
	switch val[1] {
	case 0x01:
		ip := make(net.IP, 4)
		copy(ip, val[4:8])
		return &net.UDPAddr{IP: ip, Port: port}, nil
	case 0x02:
		if len(val) < 20 {
			return nil, errors.New("stun: short IPv6 MAPPED-ADDRESS")
		}
		ip := make(net.IP, 16)
		copy(ip, val[4:20])
		return &net.UDPAddr{IP: ip, Port: port}, nil
	default:
		return nil, fmt.Errorf("stun: unknown address family 0x%02x", val[1])
	}
}

// LocalIPv4s returns the non-loopback IPv4 addresses of this machine (LAN
// candidates for direct connections).
func LocalIPv4s() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []net.IP
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() ||
			ip4.IsLinkLocalUnicast() || ip4.Equal(net.IPv4bcast) {
			continue
		}
		key := ip4.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ip4)
	}
	return out
}

// LocalEndpoints builds direct LAN candidate endpoints for a UDP port.
func LocalEndpoints(port int) []Endpoint {
	var eps []Endpoint
	for _, ip := range LocalIPv4s() {
		eps = append(eps, Endpoint{Kind: EndpointLAN, Addr: &net.UDPAddr{IP: ip, Port: port}})
	}
	return eps
}
