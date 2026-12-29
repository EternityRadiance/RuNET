package stun

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"time"
)

// NATKind classifies the NAT behaviour of a socket based on mappings observed
// towards several STUN servers.
type NATKind int

const (
	// NATUnknown means not enough servers answered to classify the NAT.
	NATUnknown NATKind = iota
	// NATCone means every server observed the same external UDP port
	// (endpoint-independent mapping, predictable port).
	NATCone
	// NATSymmetric means different servers observed different external ports
	// (endpoint-dependent mapping); the next mapping is predicted from Delta.
	NATSymmetric
)

func (k NATKind) String() string {
	switch k {
	case NATCone:
		return "cone"
	case NATSymmetric:
		return "symmetric"
	default:
		return "unknown"
	}
}

// ServerMapping is the result of one STUN server query.
type ServerMapping struct {
	Server string
	Mapped *net.UDPAddr
	RTT    time.Duration
	Err    error
}

// NATInfo is the result of a multi-server STUN discovery from one socket.
type NATInfo struct {
	Kind     NATKind
	Results  []ServerMapping // only answered servers, in server-list order
	Attempts []ServerMapping // every queried server (unanswered ones carry Err)
	Port1    int             // first observed external port
	Port2    int             // first external port that differs from Port1 (symmetric)
	Delta    int             // Port2 - Port1 (0 for cone/unknown)
}

// SprayRadius is the symmetric-NAT port spraying radius: predictedPort ± 50.
const SprayRadius = 50

// IsCGNAT reports whether ip is in the carrier-grade NAT range 100.64.0.0/10.
func IsCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

// IsPublicIPv4 reports whether ip is a globally routable unicast IPv4 address
// (not private, not CGNAT, not loopback/link-local/multicast/broadcast).
func IsPublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsPrivate() || v4.IsLoopback() || v4.IsUnspecified() || v4.IsMulticast() ||
		v4.IsLinkLocalUnicast() || v4.Equal(net.IPv4bcast) {
		return false
	}
	return !IsCGNAT(v4)
}

// Symmetric reports whether the peer has endpoint-dependent (symmetric) NAT.
func (n NATInfo) Symmetric() bool { return n.Kind == NATSymmetric }

// Mapped returns the first observed external mapping, or nil.
func (n NATInfo) Mapped() *net.UDPAddr {
	for _, r := range n.Results {
		if r.Mapped != nil {
			return r.Mapped
		}
	}
	return nil
}

// AnalyzeNAT compares the mappings returned by several STUN servers:
//   - all observed ports equal            -> NATCone;
//   - at least two different ports        -> NATSymmetric, Delta = Port2 - Port1;
//   - fewer than two mappings             -> NATUnknown.
func AnalyzeNAT(mappings []ServerMapping) NATInfo {
	var valid []ServerMapping
	for _, m := range mappings {
		if m.Mapped != nil && m.Mapped.IP != nil && m.Mapped.Port > 0 {
			valid = append(valid, m)
		}
	}
	info := NATInfo{Kind: NATUnknown, Results: valid}
	if len(valid) == 0 {
		return info
	}
	info.Port1 = valid[0].Mapped.Port
	if len(valid) == 1 {
		return info
	}
	for _, m := range valid[1:] {
		if m.Mapped.Port != info.Port1 {
			info.Kind = NATSymmetric
			info.Port2 = m.Mapped.Port
			info.Delta = info.Port2 - info.Port1
			return info
		}
	}
	info.Kind = NATCone
	info.Port2 = info.Port1
	return info
}

// stunIdleAfterAnswer is how long QueryMulti keeps waiting for the remaining
// STUN servers after at least one of them has answered. Unresponsive servers
// (blocked or dead) no longer stretch every connection attempt to the full
// timeout, while a slow first answer within timeout is still accepted.
const stunIdleAfterAnswer = 1200 * time.Millisecond

// QueryMulti sends STUN Binding Requests to all servers at once from the same
// UDP socket and waits up to timeout for their answers. It must not run
// concurrently with other readers of conn. The returned NATInfo classifies the
// mapping as cone or symmetric using the ports reported by different servers.
//
// Once at least one server has answered, the wait is shortened to
// stunIdleAfterAnswer of silence, so a single fast server gives a result in
// ~1.3 s while still leaving the full timeout for the first (possibly slow)
// answer.
func QueryMulti(conn *net.UDPConn, servers []string, timeout time.Duration) (NATInfo, error) {
	if conn == nil {
		return NATInfo{}, errors.New("stun: nil UDP socket")
	}
	if len(servers) == 0 {
		servers = DefaultServers
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	type pendingQuery struct {
		idx  int
		addr *net.UDPAddr
		sent time.Time
	}
	waits := make(map[[12]byte]pendingQuery, len(servers))
	ordered := make([]ServerMapping, len(servers))
	for i, srv := range servers {
		ordered[i].Server = srv
		addr, err := net.ResolveUDPAddr("udp4", normalizeServer(srv))
		if err != nil || addr.IP.To4() == nil {
			ordered[i].Err = fmt.Errorf("resolve: %w", err)
			continue
		}
		id, req, err := NewBindingRequest()
		if err != nil {
			ordered[i].Err = err
			continue
		}
		waits[id] = pendingQuery{idx: i, addr: addr, sent: time.Now()}
		if _, err := conn.WriteToUDP(req, addr); err != nil {
			ordered[i].Err = fmt.Errorf("send: %w", err)
			delete(waits, id)
		}
	}
	pending := len(waits)
	if pending == 0 {
		return NATInfo{}, errors.New("stun: no server could be queried")
	}
	overallDeadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(overallDeadline); err != nil {
		return NATInfo{}, fmt.Errorf("stun: set deadline: %w", err)
	}
	defer conn.SetDeadline(time.Time{}) //nolint:errcheck

	buf := make([]byte, 1500)
	errStreak := 0
	answeredNow := 0
	for pending > 0 {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			// On Windows an ICMP port-unreachable from one STUN server can
			// surface as a read error; keep waiting for the other servers
			// until the overall deadline.
			errStreak++
			if errStreak > 200 {
				break
			}
			continue
		}
		errStreak = 0
		if n < headerSize {
			continue
		}
		var id [12]byte
		copy(id[:], buf[8:20])
		pq, ok := waits[id]
		if !ok || !from.IP.Equal(pq.addr.IP) {
			continue
		}
		mapped, perr := ParseBindingResponse(buf[:n], id)
		if perr != nil {
			if errors.Is(perr, ErrTxIDMismatch) {
				continue
			}
			ordered[pq.idx].Err = perr
			delete(waits, id)
			pending--
			continue
		}
		ordered[pq.idx].Mapped = mapped
		ordered[pq.idx].RTT = time.Since(pq.sent)
		delete(waits, id)
		pending--
		answeredNow++
		// At least one answer is in hand: do not wait the full timeout for
		// servers that never respond, only a short grace period for others.
		if pending > 0 {
			if idle := time.Now().Add(stunIdleAfterAnswer); idle.Before(overallDeadline) {
				_ = conn.SetDeadline(idle)
			}
		}
	}
	// Record a timeout for every server that never answered, for diagnostics.
	for id, pq := range waits {
		if ordered[pq.idx].Err == nil {
			ordered[pq.idx].Err = errors.New("timeout: no response")
		}
		_ = id
	}
	answered := make([]ServerMapping, 0, len(servers))
	for _, m := range ordered {
		if m.Mapped != nil {
			answered = append(answered, m)
		}
	}
	attempts := append([]ServerMapping(nil), ordered...)
	if len(answered) == 0 {
		info := AnalyzeNAT(nil)
		info.Attempts = attempts
		return info, errors.New("stun: no server answered")
	}
	info := AnalyzeNAT(answered)
	info.Attempts = attempts
	return info, nil
}

// PredictNextPort returns the next external port expected from a symmetric
// NAT: Port2 + Delta. With Delta == 0 it falls back to Port2 + 1.
func PredictNextPort(port2, delta int) int {
	if delta == 0 {
		delta = 1
	}
	return port2 + delta
}

// SprayPorts returns the "fan" of candidate ports for symmetric NAT port
// prediction: [predictedPort - radius, predictedPort + radius], where
// predictedPort = PredictNextPort(port2, delta), stepping by |delta| (or 1
// when delta is 0). Only valid ports 1..65535 are returned, sorted ascending.
func SprayPorts(port2, delta, radius int) []int {
	if radius <= 0 {
		radius = 15
	}
	step := delta
	if step == 0 {
		step = 1
	}
	if step < 0 {
		step = -step
	}
	predicted := PredictNextPort(port2, delta)
	k := radius / step
	seen := make(map[int]bool, 2*k+1)
	out := make([]int, 0, 2*k+1)
	for m := -k; m <= k; m++ {
		p := predicted + m*step
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}
