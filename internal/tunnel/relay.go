package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

// DefaultPorts is the built-in pool of standard game / LAN ports that is
// mapped automatically on both sides, so standard games need no configuration.
// Extra ports can be added by the user ("Добавить порт игры").
var DefaultPorts = []int{25565, 25566, 27015, 7777, 34197, 19132}

const (
	lanDiscoveryPort = 4445
	udpFlowIdle      = 60 * time.Second
	udpFlowSweep     = 10 * time.Second
	// lanDedupeWindow suppresses looped-back copies of a relayed announcement
	// (host side: local re-broadcast is captured by the host's own listener)
	// while still letting periodic game announcements (Minecraft sends one
	// every ~1.5 s) through.
	lanDedupeWindow = time.Second
	// lanRebroadcastGuard is the client-side equivalent: an announcement the
	// client has just injected into its local LAN is ignored by its own capture
	// loop for this long, so it is never forwarded back to the host.
	lanRebroadcastGuard = 900 * time.Millisecond
)

var (
	lanMulticastAddr = &net.UDPAddr{IP: net.IPv4(224, 0, 2, 60), Port: lanDiscoveryPort}
)

// NormalizePorts returns DefaultPorts followed by extra ports, deduplicated
// and filtered to the valid 1..65535 range.
func NormalizePorts(extra []int) []int {
	seen := make(map[int]bool, len(DefaultPorts)+len(extra))
	out := make([]int, 0, len(DefaultPorts)+len(extra))
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range DefaultPorts {
		add(p)
	}
	for _, p := range extra {
		add(p)
	}
	return out
}

func portSet(ports []int, fallback []int) map[uint16]bool {
	if len(ports) == 0 {
		ports = fallback
	}
	m := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			m[uint16(p)] = true
		}
	}
	return m
}

// Member describes one participant of the network (used in roster updates).
type Member struct {
	Login  string `json:"login"`
	PingMs int    `json:"ping_ms"`
	Host   bool   `json:"host,omitempty"`
}

// ParseMinecraftLANPort extracts the announced game port from a Minecraft
// "Open to LAN" discovery announcement ("... [AD]12345[/AD] ...").
func ParseMinecraftLANPort(data []byte) (uint16, bool) {
	const open, closeTag = "[AD]", "[/AD]"
	start := bytes.Index(data, []byte(open))
	if start < 0 {
		return 0, false
	}
	rest := data[start+len(open):]
	end := bytes.Index(rest, []byte(closeTag))
	if end <= 0 || end > 5 {
		return 0, false
	}
	p, err := strconv.Atoi(string(rest[:end]))
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return uint16(p), true
}

// ---------------------------------------------------------------------------
// Host-side UDP relay: one connected UDP socket per (session, flowID).
// ---------------------------------------------------------------------------

type hostUDPRelay struct {
	host *Host
	mux  *Mux

	mu     sync.Mutex
	flows  map[uint32]*hostUDPFlow
	closed bool
}

type hostUDPFlow struct {
	id       uint32
	port     uint16
	conn     *net.UDPConn
	lastSeen atomic.Int64
}

func newHostUDPRelay(h *Host, mux *Mux) *hostUDPRelay {
	return &hostUDPRelay{host: h, mux: mux, flows: make(map[uint32]*hostUDPFlow)}
}

// handle processes one frameUDP from the client. The first datagram for a
// flowID must carry the target port, which has to be in the host's allowed
// port set; later datagrams reuse the existing flow.
func (r *hostUDPRelay) handle(flowID uint32, port uint16, data []byte) {
	if flowID == 0 {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	fl := r.flows[flowID]
	if fl != nil && port != 0 && fl.port != port {
		r.mu.Unlock()
		return
	}
	if fl == nil {
		if port == 0 || !r.host.isPortAllowed(port) {
			r.mu.Unlock()
			return
		}
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: r.host.dialIP(), Port: int(port)})
		if err != nil {
			r.mu.Unlock()
			return
		}
		fl = &hostUDPFlow{id: flowID, port: port, conn: conn}
		fl.lastSeen.Store(time.Now().UnixNano())
		r.flows[flowID] = fl
		go r.readLoop(fl)
	}
	fl.lastSeen.Store(time.Now().UnixNano())
	conn := fl.conn
	r.mu.Unlock()
	if len(data) > 0 {
		_, _ = conn.Write(data)
	}
}

func (r *hostUDPRelay) readLoop(fl *hostUDPFlow) {
	defer fl.conn.Close()
	buf := make([]byte, 65535)
	for {
		_ = fl.conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := fl.conn.Read(buf)
		if n > 0 {
			fl.lastSeen.Store(time.Now().UnixNano())
			data := make([]byte, n)
			copy(data, buf[:n])
			_ = r.mux.SendUDP(fl.id, 0, data)
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				r.mu.Lock()
				closed := r.closed
				r.mu.Unlock()
				if closed {
					return
				}
				if time.Since(time.Unix(0, fl.lastSeen.Load())) > udpFlowIdle {
					r.remove(fl)
					return
				}
				continue
			}
			r.remove(fl)
			return
		}
	}
}

func (r *hostUDPRelay) remove(fl *hostUDPFlow) {
	r.mu.Lock()
	if cur := r.flows[fl.id]; cur == fl {
		delete(r.flows, fl.id)
	}
	r.mu.Unlock()
}

func (r *hostUDPRelay) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	flows := make([]*hostUDPFlow, 0, len(r.flows))
	for _, fl := range r.flows {
		flows = append(flows, fl)
	}
	r.flows = make(map[uint32]*hostUDPFlow)
	r.mu.Unlock()
	for _, fl := range flows {
		_ = fl.conn.Close()
	}
}

// ---------------------------------------------------------------------------
// Client-side relay: TCP + UDP listeners on 127.0.0.1:<port> for every mapped
// port, plus optional LAN discovery (224.0.2.60:4445 / 255.255.255.255:4445).
// ---------------------------------------------------------------------------

type relayListener struct {
	port      uint16
	owner     string // login of the player hosting the announced LAN server ("" = host)
	lanSrv    bool   // created for a LAN announcement (binding allows LAN IP connections)
	tcp       *net.TCPListener
	udp       *net.UDPConn
	closeOnce sync.Once
}

func (l *relayListener) close() {
	l.closeOnce.Do(func() {
		if l.tcp != nil {
			_ = l.tcp.Close()
		}
		if l.udp != nil {
			_ = l.udp.Close()
		}
	})
}

type udpFlowKey struct {
	port uint16
	src  string
}

type clientUDPFlow struct {
	id       uint32
	port     uint16
	src      *net.UDPAddr
	listener *relayListener
	lastSeen atomic.Int64
}

type clientRelay struct {
	mux   *Mux
	noLAN bool

	mu        sync.Mutex
	listeners map[uint16]*relayListener
	flows     map[uint32]*clientUDPFlow
	flowKeys  map[udpFlowKey]uint32
	nextFlow  uint32
	lanSock   *net.UDPConn
	// lanSeen remembers announcements this client has just re-broadcast on its
	// LAN (from the host); the capture loop ignores them to prevent loops.
	lanSeen map[string]time.Time
	// Local PC context for reverse relay: who we are, where our own local
	// services listen, where LAN relays bind, and which ports we announced.
	selfLogin string
	dialIP    net.IP
	lanBindIP net.IP
	exposed   map[uint16]bool
	// captureOK is true when the multicast LAN capture socket is active.
	captureOK bool
	// realPorts marks ports for which a real multicast LAN announcement was
	// captured while the local listener was running (synthetic announcements
	// from the TCP-table fallback are suppressed for such ports).
	realPorts map[uint16]time.Time
	synthSent map[uint16]bool
	logf      func(format string, args ...any)
	closed    bool

	closeCh   chan struct{}
	closeOnce sync.Once
}

func newClientRelay(mux *Mux, ports []int, enableLAN bool) *clientRelay {
	r := &clientRelay{
		mux:       mux,
		noLAN:     !enableLAN,
		listeners: make(map[uint16]*relayListener),
		flows:     make(map[uint32]*clientUDPFlow),
		flowKeys:  make(map[udpFlowKey]uint32),
		lanSeen:   make(map[string]time.Time),
		exposed:   make(map[uint16]bool),
		realPorts: make(map[uint16]time.Time),
		synthSent: make(map[uint16]bool),
		nextFlow:  1,
		closeCh:   make(chan struct{}),
	}
	r.mu.Lock()
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			r.addPortLocked(uint16(p), net.IPv4(127, 0, 0, 1))
		}
	}
	r.mu.Unlock()
	if enableLAN {
		r.initLANSocket()
	}
	go r.cleanupLoop()
	return r
}

// setLocalConfig sets the local PC context used for LAN announcements: own
// login (to ignore our own echoes), where this PC's services listen (dialIP,
// default 127.0.0.1) and where relay listeners for announced LAN ports bind
// (lanBindIP, default 0.0.0.0). Must be called before ports are added.
func (r *clientRelay) setLocalConfig(login string, dialIP, lanBindIP net.IP, logf func(format string, args ...any)) {
	r.mu.Lock()
	r.logf = logf
	r.selfLogin = strings.TrimSpace(login)
	if v4 := dialIP.To4(); v4 != nil {
		r.dialIP = v4
	} else {
		r.dialIP = net.IPv4(127, 0, 0, 1)
	}
	if v4 := lanBindIP.To4(); v4 != nil {
		r.lanBindIP = v4
	}
	noLAN := r.noLAN
	captureOK := r.captureOK
	sock := r.lanSock
	r.mu.Unlock()
	if noLAN {
		return
	}
	if logf != nil {
		switch {
		case captureOK && sock != nil:
			logf("LAN: multicast-захват 224.0.2.60:4445 активен (%s); резервный поиск локальных серверов по TCP-портам Java также включён", sock.LocalAddr())
		case sock != nil:
			logf("LAN: multicast-захват 224.0.2.60:4445 недоступен — используется резервный поиск локальных серверов по TCP-портам Java")
		default:
			logf("LAN: не удалось открыть сокет для LAN-анонсов — серверы на этом ПК могут быть не видны другим")
		}
	}
	go r.localServerDetectLoop()
}

// handleIncomingStream serves a stream opened by the host to a service on this
// PC (a Minecraft "Open to LAN" server this player announced earlier). Only
// ports this client actually announced on its LAN are reachable.
func (r *clientRelay) handleIncomingStream(st *Stream, port uint16) {
	r.mu.Lock()
	exposed := r.exposed[port]
	dialIP := r.dialIP
	logf := r.logf
	closed := r.closed
	r.mu.Unlock()
	if closed || !exposed || dialIP == nil {
		st.Abort()
		return
	}
	// Try 127.0.0.1 first; if the game binds only a LAN address, fall back to
	// the active IPv4 addresses of this PC.
	candidates := []net.IP{dialIP}
	if dialIP.Equal(net.IPv4(127, 0, 0, 1)) {
		ifaces, _ := net.Interfaces()
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := ifi.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
						candidates = append(candidates, v4)
					}
				}
			}
		}
	}
	var tcp net.Conn
	var lastErr error
	for _, ip := range candidates {
		target := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
		conn, err := net.DialTimeout("tcp4", target, 4*time.Second)
		if err == nil {
			tcp = conn
			break
		}
		lastErr = err
	}
	if tcp == nil {
		if logf != nil {
			logf("LAN: не удалось подключиться к локальному серверу на порту %d: %v", port, lastErr)
		}
		st.Abort()
		return
	}
	if logf != nil {
		logf("LAN: входящее подключение из сети → локальный сервис %s (порт %d)", tcp.RemoteAddr(), port)
	}
	PumpTCP(tcp, st)
}

// initLANSocket joins the Minecraft LAN discovery multicast group so the client
// can both capture announcements of local games/servers (to send them to the
// host and other players) and inject remote announcements into its own LAN.
// If multicast is unavailable it falls back to a plain socket used only for
// injecting remote announcements.
func (r *clientRelay) initLANSocket() {
	r.mu.Lock()
	if r.closed || r.noLAN || r.lanSock != nil {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	conn, err := listenLANDiscovery()
	if err != nil {
		if sock, err2 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err2 == nil {
			r.mu.Lock()
			if r.closed || r.lanSock != nil {
				r.mu.Unlock()
				_ = sock.Close()
				return
			}
			r.lanSock = sock
			r.mu.Unlock()
		}
		return
	}
	r.mu.Lock()
	if r.closed || r.lanSock != nil {
		r.mu.Unlock()
		_ = conn.Close()
		return
	}
	r.lanSock = conn
	r.captureOK = true
	r.mu.Unlock()
	go r.lanCaptureLoop(conn)
}

// addPort opens TCP and UDP listeners on the given IP and port and starts
// relaying them to the same port on the host. Existing listeners are kept.
func (r *clientRelay) addPort(port uint16, ip net.IP) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addPortLocked(port, ip)
}

func (r *clientRelay) addPortLocked(port uint16, ip net.IP) bool {
	if r.closed || r.listeners[port] != nil || port == 0 {
		return false
	}
	var l relayListener
	l.port = port
	if tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: int(port)}); err == nil {
		l.tcp = tcp
	}
	if udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: int(port)}); err == nil {
		l.udp = udp
	}
	if l.tcp == nil && l.udp == nil {
		return false
	}
	r.listeners[port] = &l
	if l.tcp != nil {
		go r.serveTCP(&l)
	}
	if l.udp != nil {
		go r.serveUDP(&l)
	}
	return true
}

// addLANPort opens a local relay for a Minecraft LAN announcement and records
// the login of the player hosting that server ("" = the host itself). Local
// connections to the port are routed to that player's PC.
func (r *clientRelay) addLANPort(port uint16, owner string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.listeners[port]; l != nil {
		if l.lanSrv {
			l.owner = owner // server owner may have changed (reconnect)
		}
		return
	}
	bind := net.IPv4zero
	if r.lanBindIP != nil {
		bind = r.lanBindIP
	}
	if r.addPortLocked(port, bind) {
		if l := r.listeners[port]; l != nil {
			l.lanSrv = true
			l.owner = owner
		}
	}
}

// AddPort is called by the UI when the user adds another game port while
// already connected: the new port is mapped on 127.0.0.1 immediately.
func (r *clientRelay) AddPort(port uint16) bool {
	return r.addPort(port, net.IPv4(127, 0, 0, 1))
}

func (r *clientRelay) serveTCP(l *relayListener) {
	for {
		tcp, err := l.tcp.AcceptTCP()
		if err != nil {
			return
		}
		go func() {
			var st *Stream
			var err error
			r.mu.Lock()
			owner := l.owner
			r.mu.Unlock()
			if owner != "" && !strings.EqualFold(owner, r.selfLogin) {
				// Server runs on another player's PC: the host relays the
				// stream to that player.
				st, err = r.mux.OpenStreamTo(l.port, owner)
			} else {
				st, err = r.mux.OpenStream(l.port)
			}
			if err != nil {
				_ = tcp.Close()
				return
			}
			PumpTCP(tcp, st)
		}()
	}
}

func (r *clientRelay) serveUDP(l *relayListener) {
	buf := make([]byte, 65535)
	for {
		n, src, err := l.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		r.forwardUDP(l, src, data)
	}
}

func (r *clientRelay) forwardUDP(l *relayListener, src *net.UDPAddr, data []byte) {
	if len(data) > maxFrameData-udpHeaderLen {
		return
	}
	key := udpFlowKey{port: l.port, src: src.String()}
	now := time.Now().UnixNano()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	id, ok := r.flowKeys[key]
	if !ok {
		id = r.nextFlow
		r.nextFlow++
		if r.nextFlow == 0 {
			r.nextFlow = 1
		}
		fl := &clientUDPFlow{id: id, port: l.port, src: src, listener: l}
		fl.lastSeen.Store(now)
		r.flows[id] = fl
		r.flowKeys[key] = id
	} else if fl := r.flows[id]; fl != nil {
		fl.lastSeen.Store(now)
	}
	r.mu.Unlock()
	_ = r.mux.SendUDP(id, l.port, data)
}

// handleUDPFromHost writes a reply datagram back to the local application
// through the same listener socket, so the source port matches the target.
func (r *clientRelay) handleUDPFromHost(flowID uint32, _ uint16, data []byte) {
	r.mu.Lock()
	fl := r.flows[flowID]
	r.mu.Unlock()
	if fl == nil || fl.listener == nil || fl.listener.udp == nil {
		return
	}
	fl.lastSeen.Store(time.Now().UnixNano())
	_, _ = fl.listener.udp.WriteToUDP(data, fl.src)
}

// handleLANAnnounce runs in the mux read loop for frameLAN from the host: it
// opens a mapping for the announced game port (if any) and re-broadcasts the
// announcement on the local LAN so games show the remote server in their
// "Local network" tab. Only the multicast group is used: sending the same
// announcement to 255.255.255.255 as well made Minecraft on Windows list the
// server twice (a wildcard UDP listener receives both copies).
func (r *clientRelay) handleLANAnnounce(owner string, data []byte) {
	if r.noLAN || len(data) == 0 || len(data) > maxFrameData-7 {
		return
	}
	// Never echo an announcement of a server running on this very PC back into
	// our own LAN (the host already skips the origin, this is a safety net).
	if owner != "" && strings.EqualFold(strings.TrimSpace(owner), r.selfLogin) {
		return
	}
	if port, ok := ParseMinecraftLANPort(data); ok {
		r.mu.Lock()
		existed := r.listeners[port] != nil
		logf := r.logf
		r.mu.Unlock()
		// Dynamic port for LAN-discovered games: bind all interfaces (or the
		// configured test address) so the local game may connect via either
		// 127.0.0.1 or the PC's LAN IP. Connections are routed to the player
		// whose PC hosts the announced server.
		r.addLANPort(port, owner)
		if !existed && logf != nil {
			if owner == "" {
				logf("LAN: сервер хоста на порту %d — открываю локальный relay", port)
			} else {
				logf("LAN: сервер игрока %q на порту %d — открываю локальный relay (подключение пойдёт через хост к его ПК)", owner, port)
			}
		}
	}
	now := time.Now()
	r.mu.Lock()
	sock := r.lanSock
	closed := r.closed
	if !closed {
		r.lanSeen[string(data)] = now
		if len(r.lanSeen) > 64 {
			for k, t := range r.lanSeen {
				if now.Sub(t) > lanRebroadcastGuard {
					delete(r.lanSeen, k)
				}
			}
		}
	}
	r.mu.Unlock()
	if sock == nil || closed {
		return
	}
	_, _ = sock.WriteToUDP(data, lanMulticastAddr)
}

// lanCaptureLoop reads LAN discovery announcements from this PC's local
// network (e.g. a Minecraft "Open to LAN" server started on the player's PC)
// and relays them to the host, which forwards them to the other players and to
// its own LAN. Announcements this client has just injected itself are ignored
// (lanRebroadcastGuard), so relayed copies never loop back.
func (r *clientRelay) lanCaptureLoop(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 || n > maxFrameData-7 {
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		r.relayLocalLAN(data)
	}
}

// relayLocalLAN forwards one LAN announcement captured on the local network to
// the host (frameLAN). It returns false when the announcement is suppressed as
// a recent echo of an announcement relayed from the host.
func (r *clientRelay) relayLocalLAN(data []byte) bool {
	if r.noLAN || len(data) == 0 || len(data) > maxFrameData-7 {
		return false
	}
	now := time.Now()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false
	}
	if t, ok := r.lanSeen[string(data)]; ok && now.Sub(t) < lanRebroadcastGuard {
		r.mu.Unlock()
		return false
	}
	// Remember that this PC exposes this port: the host may open a stream to
	// our local service for this announced LAN server.
	exposedPort := uint16(0)
	newlyExposed := false
	if port, ok := ParseMinecraftLANPort(data); ok {
		if r.exposed == nil {
			r.exposed = make(map[uint16]bool)
		}
		if !r.exposed[port] {
			newlyExposed = true
		}
		r.exposed[port] = true
		exposedPort = port
		// Remember that a real (multicast) announcement exists for this port;
		// the TCP-table fallback must not synthesize a duplicate for it. Our own
		// synthetic announcements heard via multicast loopback are ignored.
		if !isSyntheticLAN(data) {
			if r.realPorts == nil {
				r.realPorts = make(map[uint16]time.Time)
			}
			r.realPorts[port] = now
		}
	}
	mux := r.mux
	logf := r.logf
	r.mu.Unlock()
	if mux == nil {
		return false
	}
	ok := mux.SendLAN(data) == nil
	if ok && newlyExposed && logf != nil {
		logf("LAN: локальный сервер на порту %d — анонс отправлен хосту и остальным игрокам", exposedPort)
	}
	return ok
}

func (r *clientRelay) cleanupLoop() {
	ticker := time.NewTicker(udpFlowSweep)
	defer ticker.Stop()
	for {
		select {
		case <-r.closeCh:
			return
		case <-ticker.C:
			now := time.Now().UnixNano()
			r.mu.Lock()
			for id, fl := range r.flows {
				if now-fl.lastSeen.Load() > int64(udpFlowIdle) {
					delete(r.flows, id)
					delete(r.flowKeys, udpFlowKey{port: fl.port, src: fl.src.String()})
				}
			}
			r.mu.Unlock()
		}
	}
}

func (r *clientRelay) close() {
	r.closeOnce.Do(func() {
		close(r.closeCh)
		r.mu.Lock()
		r.closed = true
		listeners := make([]*relayListener, 0, len(r.listeners))
		for _, l := range r.listeners {
			listeners = append(listeners, l)
		}
		r.listeners = make(map[uint16]*relayListener)
		r.flows = make(map[uint32]*clientUDPFlow)
		r.flowKeys = make(map[udpFlowKey]uint32)
		sock := r.lanSock
		r.lanSock = nil
		r.mu.Unlock()
		for _, l := range listeners {
			l.close()
		}
		if sock != nil {
			_ = sock.Close()
		}
	})
}

// ---------------------------------------------------------------------------
// Host-side LAN discovery capture (multicast 224.0.2.60:4445).
// ---------------------------------------------------------------------------

// listenLANDiscovery joins the Minecraft LAN discovery multicast group on all
// multicast-capable IPv4 interfaces. SO_REUSEADDR allows coexistence with a
// game that listens on the same port.
func listenLANDiscovery() (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var soErr error
			if err := c.Control(func(fd uintptr) {
				soErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return soErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", lanDiscoveryPort))
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("tunnel: unexpected packet conn type")
	}
	p4 := ipv4.NewPacketConn(conn)
	joined := 0
	ifaces, _ := net.Interfaces()
	group := &net.UDPAddr{IP: net.IPv4(224, 0, 2, 60)}
	for i := range ifaces {
		ifi := ifaces[i]
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		has4 := false
		if addrs, err := ifi.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
					has4 = true
					break
				}
			}
		}
		if !has4 {
			continue
		}
		iface := ifi
		if err := p4.JoinGroup(&iface, group); err == nil {
			joined++
		}
	}
	if joined == 0 {
		_ = conn.Close()
		return nil, errors.New("tunnel: no multicast interface available")
	}
	return conn, nil
}

// Roster wire format (compact binary, no reflection/JSON in the hot data path):
//
//	[count u16] repeated count times:
//	  [host u8][pingMs u32][loginLen u16][login bytes]
func marshalRoster(members []Member) []byte {
	buf := make([]byte, 2, 2+len(members)*24)
	binary.BigEndian.PutUint16(buf, uint16(len(members)))
	for _, m := range members {
		var host byte
		if m.Host {
			host = 1
		}
		buf = append(buf, host)
		buf = binary.BigEndian.AppendUint32(buf, uint32(int32(m.PingMs)))
		name := m.Login
		if len(name) > 255 {
			name = name[:255]
		}
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(name)))
		buf = append(buf, name...)
	}
	return buf
}

func unmarshalRoster(data []byte) ([]Member, error) {
	if len(data) < 2 {
		return nil, errors.New("tunnel: short roster")
	}
	n := int(binary.BigEndian.Uint16(data))
	data = data[2:]
	if n > 256 {
		return nil, errors.New("tunnel: too many roster entries")
	}
	out := make([]Member, 0, n)
	for i := 0; i < n; i++ {
		if len(data) < 7 {
			return nil, errors.New("tunnel: truncated roster")
		}
		host := data[0] != 0
		ping := int(int32(binary.BigEndian.Uint32(data[1:5])))
		l := int(binary.BigEndian.Uint16(data[5:7]))
		data = data[7:]
		if l > 255 || len(data) < l {
			return nil, errors.New("tunnel: truncated roster login")
		}
		out = append(out, Member{Login: string(data[:l]), PingMs: ping, Host: host})
		data = data[l:]
	}
	if len(data) != 0 {
		return nil, errors.New("tunnel: trailing roster data")
	}
	return out, nil
}
