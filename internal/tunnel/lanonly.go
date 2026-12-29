package tunnel

import (
	"fmt"
	"net"
	"time"

	"runet/internal/stun"
)

const (
	// lanInviteFailFast is how long a LAN-only invite (only local addresses, no
	// STUN/UPnP/TCP endpoints) that shares no subnet with this PC keeps
	// punching before failing with an actionable error.
	lanInviteFailFast = 3 * time.Second
	// lanInviteHandshakeTimeout caps how long a LAN-only invite is tried when
	// at least one of its LAN addresses belongs to a local subnet (no public
	// endpoint exists, so waiting the full internet timeout is pointless).
	lanInviteHandshakeTimeout = 20 * time.Second
)

// errLANInviteWrongNetwork is shown both in the UI (ClientStatus.Detail) and in
// the diagnostic log when a LAN-only invite is used from a different network.
const errLANInviteWrongNetwork = "вы в другой сети: в приглашении только локальные адреса (хост создал сеть в локальном режиме LAN либо у хоста не определился внешний адрес по STUN). Хост должен выключить «Локальный режим (LAN тест без STUN)» в настройках, проверить STUN и создать сеть заново"

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// lanInviteAnalysis describes the invite endpoints relative to the networks
// this PC is currently connected to.
type lanInviteAnalysis struct {
	Targets    []string // "ip:port" of every LAN endpoint in the invite
	LocalNets  []string // active local IPv4 subnets with interface names
	Matched    []string // LAN endpoints that belong to a local subnet
	LocalMatch bool     // at least one LAN endpoint is in a local subnet
	HasLAN     bool
	HasPublic  bool // STUN / UPnP / TCP / Manual endpoints present
}

// analyzeInviteLAN compares the invite's LAN endpoints with the IPv4 subnets
// of interfaces that are currently UP (a just-disconnected adapter still keeps
// its old address on Windows, but it must not produce a false match).
func analyzeInviteLAN(eps []stun.Endpoint) lanInviteAnalysis {
	var a lanInviteAnalysis
	var nets []net.IPNet
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := ifi.Addrs()
			for _, ad := range addrs {
				ipn, ok := ad.(*net.IPNet)
				if !ok || ipn.IP.To4() == nil {
					continue
				}
				local := net.IPNet{IP: ipn.IP.To4(), Mask: ipn.Mask}
				dup := false
				for i := range nets {
					if nets[i].IP.Equal(local.IP) && nets[i].Mask.String() == local.Mask.String() {
						dup = true
						break
					}
				}
				if !dup {
					nets = append(nets, local)
					a.LocalNets = append(a.LocalNets, fmt.Sprintf("%s (%s)", local.String(), ifi.Name))
				}
			}
		}
	}
	for _, ep := range eps {
		if ep.Addr == nil {
			continue
		}
		ip4 := ep.Addr.IP.To4()
		if ip4 == nil {
			continue
		}
		switch ep.Kind {
		case stun.EndpointLAN:
			a.HasLAN = true
			a.Targets = append(a.Targets, ep.Addr.String())
			if ip4.IsLoopback() {
				a.Matched = append(a.Matched, ep.Addr.String())
				a.LocalMatch = true
				continue
			}
			for i := range nets {
				if nets[i].Contains(ip4) {
					a.Matched = append(a.Matched, ep.Addr.String())
					a.LocalMatch = true
					break
				}
			}
		case stun.EndpointManual:
			// Manual endpoints are used by loopback tests / explicit loopback
			// advertisement: a loopback manual endpoint is always reachable on
			// this very PC, so it counts as a local match.
			a.HasPublic = true
			if ip4.IsLoopback() {
				a.Matched = append(a.Matched, ep.Addr.String())
				a.LocalMatch = true
			}
		case stun.EndpointSTUN, stun.EndpointUPnP, stun.EndpointTCP:
			a.HasPublic = true
		}
	}
	return a
}
