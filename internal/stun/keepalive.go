package stun

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultKeepAliveInterval is the period of STUN keep-alive requests sent from
// the tunnel socket while the invite is being shared with friends.
const DefaultKeepAliveInterval = 3 * time.Second

// KeepAlive periodically sends STUN Binding Requests from an existing UDP
// socket (the very socket KCP listens on) so the router does not expire the
// NAT mapping while the invite code is copied and sent via a messenger.
// Replies are not awaited: the outgoing packets alone keep the mapping alive
// and the tunnel read loop simply ignores unknown STUN responses.
type KeepAlive struct {
	conn     *net.UDPConn
	servers  []string
	interval time.Duration

	startOnce sync.Once
	stopOnce  sync.Once
	started   atomic.Bool
	stopCh    chan struct{}
	done      chan struct{}
	sent      atomic.Uint64
}

// NewKeepAlive creates a keep-alive sender. interval <= 0 selects 3 seconds;
// an empty server list selects DefaultServers.
func NewKeepAlive(conn *net.UDPConn, servers []string, interval time.Duration) *KeepAlive {
	if interval <= 0 {
		interval = DefaultKeepAliveInterval
	}
	if len(servers) == 0 {
		servers = append([]string(nil), DefaultServers...)
	} else {
		servers = append([]string(nil), servers...)
	}
	return &KeepAlive{
		conn:     conn,
		servers:  servers,
		interval: interval,
		stopCh:   make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// Start launches the background goroutine (idempotent).
func (k *KeepAlive) Start() {
	if k == nil || k.conn == nil {
		return
	}
	k.startOnce.Do(func() {
		k.started.Store(true)
		go k.loop()
	})
}

// Stop terminates the goroutine and waits for it to exit (idempotent, safe to
// call even if Start was never called).
func (k *KeepAlive) Stop() {
	if k == nil {
		return
	}
	k.stopOnce.Do(func() { close(k.stopCh) })
	if k.started.Load() {
		<-k.done
	}
}

// Sent returns the number of STUN Binding Requests successfully written.
func (k *KeepAlive) Sent() uint64 {
	if k == nil {
		return 0
	}
	return k.sent.Load()
}

func (k *KeepAlive) loop() {
	defer close(k.done)
	var targets []*net.UDPAddr
	for _, srv := range k.servers {
		addr, err := net.ResolveUDPAddr("udp4", normalizeServer(srv))
		if err != nil || addr.IP.To4() == nil {
			continue
		}
		targets = append(targets, addr)
	}
	ticker := time.NewTicker(k.interval)
	defer ticker.Stop()
	k.sendOnce(targets)
	for {
		select {
		case <-k.stopCh:
			return
		case <-ticker.C:
			k.sendOnce(targets)
		}
	}
}

func (k *KeepAlive) sendOnce(targets []*net.UDPAddr) {
	for _, addr := range targets {
		select {
		case <-k.stopCh:
			return
		default:
		}
		_, req, err := NewBindingRequest()
		if err != nil {
			continue
		}
		if _, err := k.conn.WriteToUDP(req, addr); err == nil {
			k.sent.Add(1)
		}
	}
}
