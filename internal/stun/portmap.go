package stun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/huin/goupnp/dcps/internetgateway1"
	"github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/jackpal/gateway"
	natpmp "github.com/jackpal/go-nat-pmp"
)

// Port mapping methods reported in PortMapResult.Method.
const (
	PortMapUPnP  = "UPnP"
	PortMapNATPM = "NAT-PMP"
)

const (
	portMapDescription = "runet"
	defaultMapLifetime = 2 * time.Hour
	upnpDiscoverBudget = 3 * time.Second
	natpmpTimeout      = 1500 * time.Millisecond
)

// PortMapResult is a successful automatic router port forwarding (UPnP IGD or
// NAT-PMP). Any external client can reach ExternalIP:ExternalPort, which is
// forwarded to the host's local port (Protocol "UDP" or "TCP").
type PortMapResult struct {
	Method       string
	Protocol     string // "UDP" or "TCP"
	ExternalIP   net.IP
	ExternalPort int
	lifetime     time.Duration
	renew        func() error
	release      func()
}

// Renew refreshes the mapping lease on the router.
func (r *PortMapResult) Renew() error {
	if r == nil || r.renew == nil {
		return nil
	}
	return r.renew()
}

// Release removes the mapping from the router (best effort, e.g. on host Close).
func (r *PortMapResult) Release() {
	if r == nil || r.release == nil {
		return
	}
	r.release()
}

func logPortMap(logf func(string, ...any), format string, args ...any) {
	if logf != nil {
		logf(format, args...)
	}
}

// MapUDPPort tries to open a UDP port on the home router: first UPnP IGD
// (WANIPConnection2 / WANIPConnection1 / WANPPPConnection1), then NAT-PMP.
func MapUDPPort(parent context.Context, localPort int, lifetime time.Duration, logf func(string, ...any)) (*PortMapResult, error) {
	return MapPort(parent, "UDP", localPort, localPort, lifetime, logf)
}

// MapTCPPort tries to open a TCP port on the home router. requestedExternalPort
// lets the caller reuse the same external port as for UDP (so one IP:Port
// endpoint works for both protocols); pass 0 to request the local port.
func MapTCPPort(parent context.Context, localPort, requestedExternalPort int, lifetime time.Duration, logf func(string, ...any)) (*PortMapResult, error) {
	if requestedExternalPort <= 0 {
		requestedExternalPort = localPort
	}
	return MapPort(parent, "TCP", localPort, requestedExternalPort, lifetime, logf)
}

// MapPort opens a UDP or TCP port on the home router via UPnP IGD or NAT-PMP.
func MapPort(parent context.Context, protocol string, localPort, requestedExternalPort int, lifetime time.Duration, logf func(string, ...any)) (*PortMapResult, error) {
	protoUpper := strings.ToUpper(protocol)
	if protoUpper != "UDP" && protoUpper != "TCP" {
		return nil, errors.New("portmap: protocol must be UDP or TCP")
	}
	if localPort < 1 || localPort > 65535 {
		return nil, errors.New("portmap: invalid local port")
	}
	if requestedExternalPort < 1 || requestedExternalPort > 65535 {
		requestedExternalPort = localPort
	}
	if lifetime <= 0 {
		lifetime = defaultMapLifetime
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()

	res, upnpErr := tryUPnP(ctx, protoUpper, localPort, requestedExternalPort, lifetime, logf)
	if upnpErr == nil {
		logPortMap(logf, "UPnP: порт %s %d проброшен на %s:%d (аренда %v)", res.Protocol, localPort, res.ExternalIP, res.ExternalPort, lifetime)
		return res, nil
	}
	logPortMap(logf, "UPnP (%s): не удалось (%v)", protoUpper, upnpErr)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("portmap: UPnP (%s): %v", protoUpper, upnpErr)
	}
	res, pmpErr := tryNATPMP(protoUpper, localPort, requestedExternalPort, lifetime, logf)
	if pmpErr == nil {
		logPortMap(logf, "NAT-PMP: порт %s %d проброшен на %s:%d (аренда %v)", res.Protocol, localPort, res.ExternalIP, res.ExternalPort, lifetime)
		return res, nil
	}
	logPortMap(logf, "NAT-PMP (%s): не удалось (%v)", protoUpper, pmpErr)
	return nil, fmt.Errorf("portmap: UPnP: %v; NAT-PMP: %v", upnpErr, pmpErr)
}

func localIPToward(loc *url.URL) net.IP {
	if loc == nil {
		return nil
	}
	host := loc.Hostname()
	if host == "" {
		return nil
	}
	port := loc.Port()
	if port == "" {
		port = "1900"
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(host, port), time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP.To4()
	}
	return nil
}

func parseExternalIP(s string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsUnspecified() {
		return nil
	}
	return ip
}

func tryUPnP(ctx context.Context, proto string, localPort, requestedExternalPort int, lifetime time.Duration, logf func(string, ...any)) (*PortMapResult, error) {
	discoverCtx, cancel := context.WithTimeout(ctx, upnpDiscoverBudget)
	defer cancel()

	var (
		mu       sync.Mutex
		clients2 []*internetgateway2.WANIPConnection2
		clients1 []*internetgateway1.WANIPConnection1
		ppp1     []*internetgateway1.WANPPPConnection1
		wg       sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		c, _, err := internetgateway2.NewWANIPConnection2ClientsCtx(discoverCtx)
		if err == nil && len(c) > 0 {
			mu.Lock()
			clients2 = c
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		c, _, err := internetgateway1.NewWANIPConnection1ClientsCtx(discoverCtx)
		if err == nil && len(c) > 0 {
			mu.Lock()
			clients1 = c
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		c, _, err := internetgateway1.NewWANPPPConnection1ClientsCtx(discoverCtx)
		if err == nil && len(c) > 0 {
			mu.Lock()
			ppp1 = c
			mu.Unlock()
		}
	}()
	wg.Wait()

	total := len(clients2) + len(clients1) + len(ppp1)
	if total == 0 {
		return nil, errors.New("IGD not found")
	}
	logPortMap(logf, "UPnP: найдено IGD-устройств: %d (протокол %s)", total, proto)
	lease := uint32(lifetime.Seconds())
	var lastErr error

	for _, c := range clients2 {
		localIP := localIPToward(c.Location)
		if localIP == nil {
			lastErr = errors.New("cannot determine local IP")
			continue
		}
		extIP, err := c.GetExternalIPAddress()
		if err != nil {
			lastErr = err
			continue
		}
		ip := parseExternalIP(extIP)
		if ip == nil {
			lastErr = fmt.Errorf("router reported no external IP (%q)", extIP)
			continue
		}
		logPortMap(logf, "UPnP IGD WANIPConnection2: внешний IP роутера = %s, локальный IP = %s", ip, localIP)
		extPort := requestedExternalPort
		err = c.AddPortMapping("", uint16(extPort), proto, uint16(localPort), localIP.String(), true, portMapDescription, lease)
		if err != nil {
			if reserved, aerr := c.AddAnyPortMapping("", uint16(requestedExternalPort), proto, uint16(localPort), localIP.String(), true, portMapDescription, lease); aerr == nil && reserved != 0 {
				extPort = int(reserved)
				err = nil
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		client, local, internal, external := c, localIP.String(), localPort, extPort
		return &PortMapResult{
			Method:       PortMapUPnP,
			Protocol:     proto,
			ExternalIP:   ip,
			ExternalPort: extPort,
			lifetime:     lifetime,
			renew: func() error {
				return client.AddPortMapping("", uint16(external), proto, uint16(internal), local, true, portMapDescription, lease)
			},
			release: func() {
				_ = client.DeletePortMapping("", uint16(external), proto)
			},
		}, nil
	}

	for _, c := range clients1 {
		localIP := localIPToward(c.Location)
		if localIP == nil {
			lastErr = errors.New("cannot determine local IP")
			continue
		}
		extIP, err := c.GetExternalIPAddress()
		if err != nil {
			lastErr = err
			continue
		}
		ip := parseExternalIP(extIP)
		if ip == nil {
			lastErr = fmt.Errorf("router reported no external IP (%q)", extIP)
			continue
		}
		logPortMap(logf, "UPnP IGD WANIPConnection1: внешний IP роутера = %s, локальный IP = %s", ip, localIP)
		if err := c.AddPortMapping("", uint16(requestedExternalPort), proto, uint16(localPort), localIP.String(), true, portMapDescription, lease); err != nil {
			lastErr = err
			continue
		}
		client, local, port := c, localIP.String(), requestedExternalPort
		return &PortMapResult{
			Method:       PortMapUPnP,
			Protocol:     proto,
			ExternalIP:   ip,
			ExternalPort: port,
			lifetime:     lifetime,
			renew: func() error {
				return client.AddPortMapping("", uint16(port), proto, uint16(localPort), local, true, portMapDescription, lease)
			},
			release: func() {
				_ = client.DeletePortMapping("", uint16(port), proto)
			},
		}, nil
	}

	for _, c := range ppp1 {
		localIP := localIPToward(c.Location)
		if localIP == nil {
			lastErr = errors.New("cannot determine local IP")
			continue
		}
		extIP, err := c.GetExternalIPAddress()
		if err != nil {
			lastErr = err
			continue
		}
		ip := parseExternalIP(extIP)
		if ip == nil {
			lastErr = fmt.Errorf("router reported no external IP (%q)", extIP)
			continue
		}
		logPortMap(logf, "UPnP IGD WANPPPConnection1: внешний IP роутера = %s, локальный IP = %s", ip, localIP)
		if err := c.AddPortMapping("", uint16(requestedExternalPort), proto, uint16(localPort), localIP.String(), true, portMapDescription, lease); err != nil {
			lastErr = err
			continue
		}
		client, local, port := c, localIP.String(), requestedExternalPort
		return &PortMapResult{
			Method:       PortMapUPnP,
			Protocol:     proto,
			ExternalIP:   ip,
			ExternalPort: port,
			lifetime:     lifetime,
			renew: func() error {
				return client.AddPortMapping("", uint16(port), proto, uint16(localPort), local, true, portMapDescription, lease)
			},
			release: func() {
				_ = client.DeletePortMapping("", uint16(port), proto)
			},
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no working IGD client")
	}
	return nil, lastErr
}

func tryNATPMP(proto string, localPort, requestedExternalPort int, lifetime time.Duration, logf func(string, ...any)) (*PortMapResult, error) {
	gw, err := gateway.DiscoverGateway()
	if err != nil || gw == nil {
		return nil, errors.New("default gateway not found")
	}
	client := natpmp.NewClientWithTimeout(gw, natpmpTimeout)
	ext, err := client.GetExternalAddress()
	if err != nil {
		return nil, err
	}
	ip := net.IPv4(ext.ExternalIPAddress[0], ext.ExternalIPAddress[1], ext.ExternalIPAddress[2], ext.ExternalIPAddress[3]).To4()
	if ip == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("gateway reported no external IP")
	}
	protoLower := strings.ToLower(proto)
	logPortMap(logf, "NAT-PMP: шлюз %s, внешний IP роутера = %s (протокол %s)", gw, ip, proto)
	res, err := client.AddPortMapping(protoLower, localPort, requestedExternalPort, int(lifetime.Seconds()))
	if err != nil {
		return nil, err
	}
	mappedPort := int(res.MappedExternalPort)
	if mappedPort == 0 {
		mappedPort = requestedExternalPort
	}
	c, internal, external, seconds := client, localPort, mappedPort, int(lifetime.Seconds())
	return &PortMapResult{
		Method:       PortMapNATPM,
		Protocol:     proto,
		ExternalIP:   ip,
		ExternalPort: external,
		lifetime:     lifetime,
		renew: func() error {
			_, err := c.AddPortMapping(protoLower, internal, external, seconds)
			return err
		},
		release: func() {
			_, _ = c.AddPortMapping(protoLower, internal, 0, 0)
		},
	}, nil
}
