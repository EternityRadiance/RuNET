package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"runet/internal/auth"
	"runet/internal/crypto"
	"runet/internal/netlog"
	"runet/internal/stun"
)

const (
	defaultPendingTTL     = 15 * time.Second
	maxPendingHandshakes  = 256
	maxPendingPerIP       = 16
	hostSTUNRefreshPeriod = 25 * time.Second
	punchBurstDuration    = 15 * time.Second
	punchInterval         = 100 * time.Millisecond // 10 packets per second
	portMapRenewInterval  = time.Hour
	punchSeenTTL          = 15 * time.Second
)

// AdmittedHint is a player's reply code (the one pasted in "Код от друга")
// remembered by the host so the player can reconnect without a new code.
type AdmittedHint struct {
	Login string
	Code  string
}

// HostConfig configures StartHost.
type HostConfig struct {
	Login             string         // display name of the host in member lists
	UDPPort           int            // UDP port to bind; 0 picks a free port
	PreferredPort     int            // if UDPPort is 0, try this saved port after room restore (fallback: ephemeral)
	RoomID            []byte         // optional saved 8-byte room ID: reuse it so earlier invites stay valid
	AdmittedHints     []AdmittedHint // saved reply codes of previously admitted players (auto-punched)
	LANOnly           bool           // skip STUN; invite contains LAN endpoints only
	IdentitySeed      []byte         // Ed25519 room identity (32-byte seed); required
	Users             []crypto.UserRecord
	AllowedPorts      []int  // local service ports players may reach; nil = DefaultPorts
	DialIP            net.IP // where local services listen (default 127.0.0.1; tests may use 127.0.0.2)
	STUNServers       []string
	STUNTimeout       time.Duration
	MaxSessions       int           // default 20
	IdleTimeout       time.Duration // peer silence timeout, default 35s
	AdvertiseLoopback bool          // add 127.0.0.1:<udp port> (tests / local checks)
	BindIP            net.IP        // local bind address; nil = all interfaces (0.0.0.0)
	RelayBindIP       net.IP        // bind address for LAN relays of player-hosted servers (default 0.0.0.0; tests use a loopback alias)
	NoLANRelay        bool          // disable multicast LAN discovery relay (enabled by default)
	DisablePortMap    bool          // skip UPnP/NAT-PMP automatic port forwarding
	KeepAliveInterval time.Duration // STUN keep-alive period; 0 = 3 seconds
	Logf              func(format string, args ...any)
	Diag              *netlog.Logger // detailed diagnostic log file (./logs/net_*.log)
}

// SessionInfo describes one connected player for the host UI.
type SessionInfo struct {
	Conv        uint32
	Login       string
	IP          string // client's observed IP address
	Addr        string // client's observed IP:port
	PingMs      int
	ConnectedAt time.Time
	Streams     int
	BytesSent   uint64
	BytesRecv   uint64
}

// Host is a running P2P network: one UDP socket, a signed invite and up to
// MaxSessions authenticated players, each with a reliable encrypted tunnel
// carrying TCP streams, UDP datagrams, LAN announcements and roster updates.
type Host struct {
	cfg          HostConfig
	login        string
	udp          *net.UDPConn
	udpPort      int
	roomID       [8]byte
	identitySeed []byte
	identityPub  [32]byte
	authMgr      *auth.Manager
	guard        *auth.Guard
	maxSessions  int
	idleTimeout  time.Duration
	stunServers  []string
	stunTimeout  time.Duration
	dialIPVal    net.IP
	logf         func(format string, args ...any)
	diag         *netlog.Logger

	// NAT traversal results (set once during StartHost before goroutines run).
	natInfo      stun.NATInfo
	portMap      *stun.PortMapResult
	tcpMap       *stun.PortMapResult
	directPort   bool
	cgnat        bool
	cgnatReason  string
	invSymmetric bool
	invPort1     uint16
	invPort2     uint16
	invDelta     int16
	keepAlive    *stun.KeepAlive

	// TCP fallback listener (simultaneous open) on the same port number as UDP.
	tcpListener *net.TCPListener
	tcpMu       sync.Mutex
	tcpPending  map[*net.TCPConn]bool

	fwMu     sync.Mutex
	firewall netlog.FirewallStatus

	allowedMu sync.RWMutex
	allowed   map[uint16]bool

	punchMu     sync.Mutex
	punchSeen   map[string]time.Time // addresses that recently sent us punch packets
	punchActive int

	// Persistent admission: reply codes that led to a successful connection.
	// The host periodically punches their addresses so returning players can
	// reconnect without exchanging a new reply code.
	admittedMu sync.Mutex
	admitted   []admittedHint // keyed by Login (one per player)
	recent     []recentHint   // codes added via AddPunchHint, not yet linked to a login

	mu        sync.RWMutex
	endpoints []stun.Endpoint
	stunRes   *stun.Result
	stunErr   error
	invite    string
	sessions  map[uint32]*hostSession
	pending   map[pendingKey]*pendingHS
	accepted  map[pendingKey]*acceptedHS
	closed    bool

	stunMu   sync.Mutex
	stunWait map[[12]byte]chan *net.UDPAddr

	lanMu     sync.Mutex
	lanConn   *net.UDPConn
	lanSeen   map[string]lanSeenEntry
	lanOwners map[uint16]string        // announced LAN port -> login of the player hosting it ("" = host)
	lanRelays map[uint16]*hostLANRelay // local listeners on the host for player-hosted LAN servers

	rosterKick chan struct{}

	closeCh   chan struct{}
	closeOnce sync.Once
	readDone  chan struct{}
	wg        sync.WaitGroup
}

// lanSeenEntry remembers a recently processed LAN announcement. client is true
// when the announcement was attributed to a player's PC (frameLAN from that
// player or a direct LAN packet from the player's address), false when it was
// treated as a server running on the host itself.
type lanSeenEntry struct {
	at     time.Time
	client bool
}

type pendingKey struct {
	conv uint32
	id   [8]byte
	addr string
}

type pendingHS struct {
	addr         *net.UDPAddr
	ip           string
	helloRaw     []byte
	challengeRaw []byte
	username     string
	keys         *HandshakeKeys
	transcript   [32]byte
	expires      time.Time
}

// acceptedHS remembers a recently accepted handshake for a short time so a
// retransmitted Proof (lost Accept) is answered with the same Accept without
// creating a second session.
type acceptedHS struct {
	addr          *net.UDPAddr
	expectedProof [32]byte
	acceptRaw     []byte
	session       *hostSession
	expires       time.Time
}

type hostSession struct {
	conv        uint32
	sess        *kcpSession       // UDP/KCP transport (nil for TCP fallback)
	tcp         *tcpSecureSession // TCP fallback transport (nil for UDP)
	mux         *Mux
	udpRelay    *hostUDPRelay
	login       string
	ip          string
	addr        string
	transport   string
	connectedAt time.Time
	kickOnce    sync.Once
}

func (hs *hostSession) remoteAddr() string {
	if hs.addr != "" {
		return hs.addr
	}
	if hs.sess != nil {
		return hs.sess.remote.String()
	}
	return hs.ip
}

func (hs *hostSession) stats() (sent, recv uint64) {
	if hs.sess != nil {
		return hs.sess.Stats()
	}
	if hs.tcp != nil {
		return hs.tcp.Stats()
	}
	return 0, 0
}

func (hs *hostSession) isAlive() bool {
	if hs.sess != nil {
		return !hs.sess.isClosed()
	}
	if hs.tcp != nil {
		return !hs.tcp.isClosed()
	}
	return false
}

func (hs *hostSession) closeTransport() {
	if hs.sess != nil {
		_ = hs.sess.Close()
	}
	if hs.tcp != nil {
		_ = hs.tcp.Close()
	}
}

func (hs *hostSession) kick() {
	hs.kickOnce.Do(func() {
		if hs.sess != nil {
			_ = hs.sess.sendPacket(PktKick, []byte{1})
			_ = hs.sess.Close()
		}
		if hs.tcp != nil {
			_ = hs.tcp.Close()
		}
	})
}

// StartHost binds the UDP socket, discovers the external mapping via Russian
// STUN servers (unless LANOnly), generates the network invite and starts
// serving TCP/UDP port mappings and LAN discovery for authenticated players.
func StartHost(cfg HostConfig) (*Host, error) {
	if cfg.UDPPort < 0 || cfg.UDPPort > 65535 {
		return nil, errors.New("tunnel: invalid UDP port")
	}
	if len(cfg.IdentitySeed) != 32 {
		return nil, errors.New("tunnel: identity seed must be 32 bytes")
	}
	login := strings.TrimSpace(cfg.Login)
	if login == "" {
		login = "Хост"
	}
	dialIP := cfg.DialIP
	if dialIP == nil {
		dialIP = net.IPv4(127, 0, 0, 1)
	}
	if v4 := dialIP.To4(); v4 != nil {
		dialIP = v4
	} else {
		return nil, errors.New("tunnel: dial IP must be IPv4 and is required")
	}
	maxSessions := cfg.MaxSessions
	if maxSessions <= 0 {
		maxSessions = auth.DefaultMaxSessions
	}
	idle := cfg.IdleTimeout
	if idle <= 0 {
		idle = defaultIdleTimeout
	}
	servers := cfg.STUNServers
	if len(servers) == 0 {
		servers = stun.DefaultServers
	}
	stunTimeout := cfg.STUNTimeout
	if stunTimeout <= 0 {
		stunTimeout = stun.DefaultTimeout
	}
	bindIP := cfg.BindIP
	if bindIP == nil {
		bindIP = net.IPv4zero
	}

	authMgr, err := auth.NewManager(cfg.Users, maxSessions)
	if err != nil {
		return nil, err
	}
	priv, err := crypto.Ed25519FromSeed(cfg.IdentitySeed)
	if err != nil {
		return nil, err
	}
	room, err := stun.NewRoomID()
	if err != nil {
		return nil, err
	}
	reusedRoom := false
	if len(cfg.RoomID) == stun.RoomIDSize {
		copy(room[:], cfg.RoomID)
		reusedRoom = true
	}

	// A restored room prefers its previous UDP port so the saved invite keeps
	// pointing at the same local endpoint; if the port is busy, fall back to an
	// ephemeral one.
	bindPort := cfg.UDPPort
	preferredPort := 0
	if bindPort == 0 && cfg.PreferredPort >= 1 && cfg.PreferredPort <= 65535 {
		preferredPort = cfg.PreferredPort
		bindPort = preferredPort
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: bindPort})
	preferredErr := err
	if err != nil && bindPort != 0 {
		udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: 0})
	}
	if err != nil {
		return nil, fmt.Errorf("tunnel: bind UDP: %w", err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port

	h := &Host{
		cfg:          cfg,
		login:        login,
		udp:          udp,
		udpPort:      port,
		roomID:       room,
		identitySeed: append([]byte(nil), cfg.IdentitySeed...),
		authMgr:      authMgr,
		guard:        authMgr.Guard(),
		maxSessions:  maxSessions,
		idleTimeout:  idle,
		stunServers:  append([]string(nil), servers...),
		stunTimeout:  stunTimeout,
		dialIPVal:    dialIP,
		logf:         cfg.Logf,
		diag:         cfg.Diag,
		allowed:      portSet(cfg.AllowedPorts, DefaultPorts),
		sessions:     make(map[uint32]*hostSession),
		pending:      make(map[pendingKey]*pendingHS),
		accepted:     make(map[pendingKey]*acceptedHS),
		stunWait:     make(map[[12]byte]chan *net.UDPAddr),
		lanSeen:      make(map[string]lanSeenEntry),
		lanOwners:    make(map[uint16]string),
		lanRelays:    make(map[uint16]*hostLANRelay),
		punchSeen:    make(map[string]time.Time),
		rosterKick:   make(chan struct{}, 1),
		closeCh:      make(chan struct{}),
		readDone:     make(chan struct{}),
	}
	copy(h.identityPub[:], priv.Public().(ed25519.PublicKey))
	loopbackOnly := bindIP.IsLoopback()

	if reusedRoom {
		h.log("Комната восстановлена из сохранения: roomID=%x — прежнее приглашение остаётся действительным", room)
		if preferredPort != 0 && port != preferredPort {
			h.log("Прежний UDP-порт %d занят (%v) — выбран порт %d; сохранённые ответные коды друзей всё равно будут пробиты автоматически", preferredPort, preferredErr, port)
		} else {
			h.log("UDP-порт комнаты сохранён: %d", port)
		}
	}
	h.initAdmitted(cfg.AdmittedHints)

	// Diagnostics: network environment synchronously; firewall check in background.
	if h.diag != nil {
		netlog.LogEnvironment(h.diag)
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			st := netlog.EnsureFirewall(h.diag, "")
			h.fwMu.Lock()
			h.firewall = st
			h.fwMu.Unlock()
			if st.Warning != "" {
				h.log("Брандмауэр: %s", st.Warning)
			}
		}()
	}

	h.log("Единый UDP-сокет: %s (STUN 0x00/0x01, PUNCH 0xFE/0xFD, рукопожатие 0x10-0x14, KCP/AEAD 0x03-0x06)", udp.LocalAddr())

	// TCP fallback listener on the same port number as UDP (simultaneous open).
	tcpBindIP := net.IPv4zero
	if loopbackOnly {
		tcpBindIP = net.IPv4(127, 0, 0, 1)
	}
	if ln, lerr := listenTCPFallback(tcpBindIP, port); lerr == nil {
		h.tcpListener = ln
		h.log("TCP-резерв (Simultaneous Open): слушаем TCP %s (тот же номер порта, что UDP %d)", ln.Addr(), port)
	} else {
		h.log("TCP-резерв недоступен: не удалось открыть TCP-порт %d: %v", port, lerr)
	}

	// Build endpoints and the NAT traversal plan. The STUN multi-query runs on
	// the very socket that will carry P2P traffic (before the read loop starts);
	// UPnP/NAT-PMP port mapping runs in parallel and does not use that socket.
	endpoints := make([]stun.Endpoint, 0, 10)
	if cfg.AdvertiseLoopback || loopbackOnly {
		endpoints = append(endpoints, stun.Endpoint{Kind: stun.EndpointManual, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}})
	}
	h.directPort = cfg.LANOnly
	if cfg.LANOnly {
		h.log("Локальный режим (LAN): STUN, UPnP/NAT-PMP и keep-alive отключены")
	}
	if !cfg.LANOnly {
		type stunOutcome struct {
			info stun.NATInfo
			err  error
		}
		type mapOutcome struct {
			res    *stun.PortMapResult
			tcpRes *stun.PortMapResult
			err    error
		}
		stunCh := make(chan stunOutcome, 1)
		mapCh := make(chan mapOutcome, 1)
		h.log("Определение внешнего адреса: опрос STUN-серверов %v и попытка UPnP/NAT-PMP…", servers)
		go func() {
			info, qerr := stun.QueryMulti(udp, servers, stunTimeout)
			stunCh <- stunOutcome{info, qerr}
		}()
		go func() {
			if cfg.DisablePortMap {
				mapCh <- mapOutcome{err: errors.New("disabled")}
				return
			}
			res, perr := stun.MapUDPPort(context.Background(), port, 2*time.Hour, h.log)
			out := mapOutcome{res: res, err: perr}
			if perr == nil && res != nil {
				// Also map TCP on the same external port for the TCP fallback channel.
				tres, terr := stun.MapTCPPort(context.Background(), port, res.ExternalPort, 2*time.Hour, h.log)
				if terr == nil {
					out.tcpRes = tres
				} else {
					h.log("UPnP/NAT-PMP TCP: не удалось пробросить TCP-порт (TCP-резерв останется для LAN/Simultaneous Open): %v", terr)
				}
			}
			mapCh <- out
		}()
		so := <-stunCh
		mo := <-mapCh

		// Step-by-step STUN diagnostics: every server, RTT, mapped address, local socket.
		h.log("STUN: локальный сокет %s, опрошено серверов: %d", udp.LocalAddr(), len(so.info.Attempts))
		for _, a := range so.info.Attempts {
			if a.Mapped != nil {
				h.log("STUN %s: MappedAddress=%s, RTT=%v, LocalAddr=%s", a.Server, a.Mapped, a.RTT.Round(time.Millisecond), udp.LocalAddr())
			} else {
				h.log("STUN %s: нет ответа (%v), LocalAddr=%s", a.Server, a.Err, udp.LocalAddr())
			}
		}
		if so.err != nil {
			h.stunErr = so.err
			h.log("STUN: не удалось определить внешний адрес: %v", so.err)
		} else {
			h.natInfo = so.info
			h.invSymmetric = so.info.Symmetric()
			h.invPort1 = uint16(so.info.Port1)
			h.invPort2 = uint16(so.info.Port2)
			h.invDelta = int16(so.info.Delta)
			for _, m := range so.info.Results {
				endpoints = append(endpoints, stun.Endpoint{Kind: stun.EndpointSTUN, Addr: m.Mapped})
			}
			if first := so.info.Mapped(); first != nil {
				h.stunRes = &stun.Result{Mapped: first, Server: so.info.Results[0].Server, RTT: so.info.Results[0].RTT}
			}
			switch so.info.Kind {
			case stun.NATCone:
				h.log("Тип NAT: Cone (внешний порт %d одинаков для всех STUN-серверов)", so.info.Port1)
			case stun.NATSymmetric:
				h.log("Тип NAT: Symmetric (Port1=%d, Port2=%d, delta=%d, прогноз следующего порта %d)",
					so.info.Port1, so.info.Port2, so.info.Delta, stun.PredictNextPort(so.info.Port2, so.info.Delta))
			default:
				h.log("Тип NAT: не определён (ответил один STUN-сервер, порт %d)", so.info.Port1)
			}
		}
		var stunIP net.IP
		if so.err == nil {
			if m := so.info.Mapped(); m != nil {
				stunIP = m.IP
			}
		}
		if mo.res != nil {
			// Router WAN IP vs STUN external IP: mismatch or private/CGNAT range
			// means UPnP cannot provide a directly reachable port.
			cgnat, reason := netlog.ClassifyCGNAT(mo.res.ExternalIP, stunIP)
			if cgnat {
				h.cgnat = true
				h.cgnatReason = reason
				h.log("%s: порт UDP %d проброшен на роутере (%s:%d), но прямой доступ из интернета невозможен: %s", mo.res.Method, port, mo.res.ExternalIP, mo.res.ExternalPort, reason)
				h.log("CGNAT_DETECTED: UPnP бесполезен, нужен строго двусторонний Hole Punching (%s)", reason)
				pm := mo.res
				go pm.Release()
				if mo.tcpRes != nil {
					tp := mo.tcpRes
					go tp.Release()
				}
			} else {
				h.portMap = mo.res
				h.directPort = true
				endpoints = append(endpoints, stun.Endpoint{Kind: stun.EndpointUPnP, Addr: &net.UDPAddr{IP: mo.res.ExternalIP, Port: mo.res.ExternalPort}})
				h.log("CGNAT не обнаружен: WAN IP роутера %s совпадает с внешним IP по STUN", mo.res.ExternalIP)
				if mo.tcpRes != nil {
					h.tcpMap = mo.tcpRes
					h.log("TCP-резерв: %s пробросил TCP %s:%d (локальный порт %d)", mo.tcpRes.Method, mo.tcpRes.ExternalIP, mo.tcpRes.ExternalPort, port)
					if mo.tcpRes.ExternalPort != mo.res.ExternalPort {
						endpoints = append(endpoints, stun.Endpoint{Kind: stun.EndpointTCP, Addr: &net.UDPAddr{IP: mo.tcpRes.ExternalIP, Port: mo.tcpRes.ExternalPort}})
					}
				}
			}
		} else {
			h.log("Автоматический проброс порта недоступен (%v) — если односторонний пробой не пройдёт, понадобится ответный код игрока", mo.err)
			if stunIP != nil {
				if cgnat, reason := netlog.ClassifyCGNAT(nil, stunIP); cgnat {
					h.cgnat = true
					h.cgnatReason = reason
					h.log("CGNAT_DETECTED: UPnP бесполезен, нужен строго двусторонний Hole Punching (%s)", reason)
				}
			}
		}
		switch {
		case h.portMap != nil:
			h.log("Соединение: прямой порт (%s) %s:%d — игрокам ответный код не нужен", h.portMap.Method, h.portMap.ExternalIP, h.portMap.ExternalPort)
		case h.cgnat:
			h.log("Соединение: CGNAT/двойной NAT — принудительный двусторонний обмен кодами (хост даёт код, игрок присылает ответный код)")
		default:
			h.log("Соединение: за NAT (нужен ответный код, если односторонний пробой не пройдёт)")
		}
		if h.stunRes == nil && h.portMap == nil {
			h.log("ВНИМАНИЕ: STUN недоступен и UPnP/NAT-PMP не сработал — в приглашении остались только локальные адреса, подключение из другой сети невозможно. Проверьте STUN/интернет и создайте сеть заново.")
		}
	}
	if !loopbackOnly {
		endpoints = append(endpoints, stun.LocalEndpoints(port)...)
	}
	h.endpoints = dedupeEndpoints(endpoints)
	if h.portMap != nil {
		// Try the automatically forwarded port first.
		ordered := make([]stun.Endpoint, 0, len(h.endpoints))
		for _, ep := range h.endpoints {
			if ep.Kind == stun.EndpointUPnP {
				ordered = append(ordered, ep)
			}
		}
		for _, ep := range h.endpoints {
			if ep.Kind != stun.EndpointUPnP {
				ordered = append(ordered, ep)
			}
		}
		h.endpoints = ordered
	}
	invite, err := h.signInviteLocked()
	if err != nil {
		if h.keepAlive != nil {
			h.keepAlive.Stop()
		}
		if h.tcpListener != nil {
			_ = h.tcpListener.Close()
		}
		_ = udp.Close()
		if h.portMap != nil {
			go h.portMap.Release()
		}
		if h.tcpMap != nil {
			go h.tcpMap.Release()
		}
		return nil, err
	}
	h.invite = invite
	h.log("Сеть создана: UDP-порт %d, адресов в приглашении: %d, хэш-приглашение: %d символов", port, len(h.endpoints), len(invite))
	if cfg.LANOnly {
		h.log("ВНИМАНИЕ: сеть создана в ЛОКАЛЬНОМ РЕЖИМЕ (LAN) — приглашение содержит только локальные адреса и НЕ сработает из другой сети. Для игры через интернет выключите «Локальный режим (LAN тест без STUN)» в настройках (шестерёнка), затем создайте сеть заново и отправьте новое приглашение.")
	} else {
		h.log("Режим сети: интернет (STUN %s, UPnP/NAT-PMP %v, прямой порт: %v, CGNAT: %v)", h.stunSummary(), h.portMap != nil, h.directPort, h.cgnat)
	}

	if !cfg.LANOnly {
		kaInterval := cfg.KeepAliveInterval
		if kaInterval <= 0 {
			kaInterval = stun.DefaultKeepAliveInterval
		}
		h.keepAlive = stun.NewKeepAlive(udp, servers, kaInterval)
		h.keepAlive.Start()
		h.log("Keep-Alive: STUN Binding Request каждые %v с того же UDP-порта %d (удержание NAT)", kaInterval, port)
	}

	h.wg.Add(4)
	go func() { defer h.wg.Done(); h.readLoop() }()
	go func() { defer h.wg.Done(); h.maintenanceLoop() }()
	go func() { defer h.wg.Done(); h.stunRefreshLoop() }()
	go func() { defer h.wg.Done(); h.rosterLoop() }()
	if h.tcpListener != nil {
		h.wg.Add(1)
		go h.tcpAcceptLoop(h.tcpListener)
	}
	// Keep punching the saved reply-code addresses so admitted players can
	// come back after a drop, sleep or app restart without a new code.
	h.wg.Add(1)
	go func() { defer h.wg.Done(); h.admittedPunchLoop() }()
	if h.portMap != nil {
		h.wg.Add(1)
		go func() { defer h.wg.Done(); h.portMapRenewLoop() }()
	}
	if !cfg.NoLANRelay {
		h.startLANCapture()
	}
	return h, nil
}

// log writes a line to the in-app console (Logf) and to the diagnostic log
// file (Diag), if configured.
func (h *Host) log(format string, args ...any) {
	if h.logf != nil {
		h.logf(format, args...)
	}
	if h.diag != nil {
		h.diag.Printf(format, args...)
	}
}

func (h *Host) portMapRenewLoop() {
	ticker := time.NewTicker(portMapRenewInterval)
	defer ticker.Stop()
	for {
		select {
		case <-h.closeCh:
			return
		case <-ticker.C:
			if err := h.portMap.Renew(); err != nil {
				h.log("Продление проброса порта (%s) не удалось: %v", h.portMap.Method, err)
			} else {
				h.log("Проброс порта (%s, %s:%d) продлён", h.portMap.Method, h.portMap.ExternalIP, h.portMap.ExternalPort)
			}
		}
	}
}

func dedupeEndpoints(eps []stun.Endpoint) []stun.Endpoint {
	seen := make(map[string]bool)
	out := make([]stun.Endpoint, 0, len(eps))
	for _, ep := range eps {
		if ep.Addr == nil {
			continue
		}
		key := ep.Addr.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
	}
	return out
}

func (h *Host) signInviteLocked() (string, error) {
	inv := &stun.Invite{
		RoomID:      h.roomID,
		IdentityPub: h.identityPub,
		Endpoints:   append([]stun.Endpoint(nil), h.endpoints...),
		DirectPort:  h.directPort,
		Symmetric:   h.invSymmetric,
		CGNAT:       h.cgnat,
		TCPFallback: h.tcpListener != nil,
		LANOnly:     h.cfg.LANOnly,
		Port1:       h.invPort1,
		Port2:       h.invPort2,
		Delta:       h.invDelta,
	}
	return inv.Sign(h.identitySeed)
}

// Login returns the host's display name.
func (h *Host) Login() string { return h.login }

// DirectPort reports whether the host is directly reachable without a reply
// code (UPnP/NAT-PMP port mapping succeeded, or LAN-only mode).
func (h *Host) DirectPort() bool { return h.directPort }

// PortMap returns the active UPnP/NAT-PMP port mapping, or nil.
func (h *Host) PortMap() *stun.PortMapResult { return h.portMap }

// NATInfo returns the host's STUN NAT classification.
func (h *Host) NATInfo() stun.NATInfo { return h.natInfo }

// stunSummary returns a short human-readable summary of the host's STUN result
// for the diagnostic log.
func (h *Host) stunSummary() string {
	if h.stunErr != nil {
		return "ошибка: " + h.stunErr.Error()
	}
	if m := h.natInfo.Mapped(); m != nil {
		return m.String() + " (" + h.natInfo.Kind.String() + ")"
	}
	return "нет данных"
}

// CGNAT reports whether a double NAT / CGNAT was detected (router WAN address
// is private/CGNAT or differs from STUN): two-way code exchange is forced.
func (h *Host) CGNAT() bool { return h.cgnat }

// LANOnly reports whether the host was started in local mode (no STUN/UPnP;
// the invite contains only LAN addresses and works only in one local network).
func (h *Host) LANOnly() bool { return h.cfg.LANOnly }

// FirewallStatus returns the Windows Firewall check result for this executable.
func (h *Host) FirewallStatus() netlog.FirewallStatus {
	h.fwMu.Lock()
	defer h.fwMu.Unlock()
	return h.firewall
}

// FirewallWarning returns a user-facing firewall warning, or "".
func (h *Host) FirewallWarning() string { return h.FirewallStatus().Warning }

// TCPFallbackEnabled reports whether the host TCP fallback listener is active.
func (h *Host) TCPFallbackEnabled() bool { return h.tcpListener != nil }

// InviteToken returns the current signed invite code ("хэш-приглашение сети").
func (h *Host) InviteToken() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.invite
}

// Endpoints returns a copy of the advertised endpoints.
func (h *Host) Endpoints() []stun.Endpoint {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]stun.Endpoint(nil), h.endpoints...)
}

// UDPPort returns the bound local UDP port.
func (h *Host) UDPPort() int { return h.udpPort }

// STUNResult returns the last successful STUN discovery, or nil.
func (h *Host) STUNResult() *stun.Result {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.stunRes == nil {
		return nil
	}
	cp := *h.stunRes
	return &cp
}

// STUNError returns the initial STUN failure, if any.
func (h *Host) STUNError() error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.stunErr
}

// RoomID returns the room identifier.
func (h *Host) RoomID() [8]byte { return h.roomID }

// IdentityPub returns the room identity public key embedded in invites.
func (h *Host) IdentityPub() [32]byte { return h.identityPub }

// SetUsers replaces the allowed account list while the host is running.
func (h *Host) SetUsers(users []crypto.UserRecord) error {
	return h.authMgr.SetUsers(users)
}

// SetAllowedPorts replaces the set of local service ports players may reach.
func (h *Host) SetAllowedPorts(ports []int) {
	h.allowedMu.Lock()
	h.allowed = portSet(ports, DefaultPorts)
	h.allowedMu.Unlock()
}

// AddAllowedPort exposes one more local port to connected players.
func (h *Host) AddAllowedPort(port uint16) {
	if port == 0 {
		return
	}
	h.allowedMu.Lock()
	h.allowed[port] = true
	h.allowedMu.Unlock()
}

// AllowedPorts returns the sorted list of exposed local ports.
func (h *Host) AllowedPorts() []int {
	h.allowedMu.RLock()
	out := make([]int, 0, len(h.allowed))
	for p := range h.allowed {
		out = append(out, int(p))
	}
	h.allowedMu.RUnlock()
	sort.Ints(out)
	return out
}

func (h *Host) isPortAllowed(port uint16) bool {
	h.allowedMu.RLock()
	ok := h.allowed[port]
	h.allowedMu.RUnlock()
	return ok
}

func (h *Host) dialIP() net.IP { return h.dialIPVal }

// Sessions returns a snapshot of active player sessions sorted by connect time.
func (h *Host) Sessions() []SessionInfo {
	h.mu.RLock()
	list := make([]SessionInfo, 0, len(h.sessions))
	for _, hs := range h.sessions {
		sent, recv := hs.stats()
		list = append(list, SessionInfo{
			Conv:        hs.conv,
			Login:       hs.login,
			IP:          hs.ip,
			Addr:        hs.remoteAddr(),
			PingMs:      hs.mux.PingMs(),
			ConnectedAt: hs.connectedAt,
			Streams:     hs.mux.StreamCount(),
			BytesSent:   sent,
			BytesRecv:   recv,
		})
	}
	h.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool {
		if list[i].ConnectedAt.Equal(list[j].ConnectedAt) {
			return list[i].Conv < list[j].Conv
		}
		return list[i].ConnectedAt.Before(list[j].ConnectedAt)
	})
	return list
}

// Members returns the roster as shown to players: the host first, then the
// connected players in connection order.
func (h *Host) Members() []Member {
	members := []Member{{Login: h.login, Host: true}}
	for _, s := range h.Sessions() {
		members = append(members, Member{Login: s.Login, PingMs: s.PingMs})
	}
	return members
}

// Kick disconnects the player with the given conv (session id from Sessions).
func (h *Host) Kick(conv uint32) {
	h.mu.Lock()
	hs := h.sessions[conv]
	if hs != nil {
		delete(h.sessions, conv)
	}
	h.mu.Unlock()
	if hs != nil {
		h.log("Игрок исключён хостом: %s (%s)", hs.login, hs.ip)
		h.notifyRoster()
		hs.kick()
	}
}

func (h *Host) notePunchSource(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	key := addr.String()
	now := time.Now()
	h.punchMu.Lock()
	if h.punchSeen == nil {
		h.punchSeen = make(map[string]time.Time)
	}
	h.punchSeen[key] = now
	if len(h.punchSeen) > 64 {
		for k, t := range h.punchSeen {
			if now.Sub(t) > punchSeenTTL || len(h.punchSeen) > 64 {
				delete(h.punchSeen, k)
			}
		}
	}
	h.punchMu.Unlock()
}

func symmetricLabel(sym bool) string {
	if sym {
		return "Symmetric"
	}
	return "Cone/не определён"
}

// AddPunchHint accepts a player's reply code ("MCP2C1.…" — address, nonce and
// the player's NAT parameters) and punches towards the player for 15 seconds
// at 10 packets per second. If the player's NAT is symmetric, packets are also
// sprayed over the predicted port range (Port2+Delta ± 15). Packets are also
// sent to addresses that recently sent us punch packets, opening the host NAT
// for the player's actual mapping. The hint is only a network hint and never
// authorizes anyone by itself.
func (h *Host) AddPunchHint(code string) error {
	hint, err := stun.ParseClientHint(code)
	if err != nil {
		return err
	}
	if hint.RoomID != h.roomID {
		return errors.New("tunnel: player code belongs to a different room")
	}
	h.rememberRecentHint(code, hint)
	// Register the puncher goroutine under the same lock Close uses to set
	// h.closed, so wg.Add can never race with Close's wg.Wait.
	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return errors.New("tunnel: host is closed")
	}
	h.wg.Add(1)
	h.mu.RUnlock()

	// Targets: the hint address itself plus, for a symmetric NAT player, the
	// predicted port fan around Port2+Delta (±SprayRadius = ±50).
	sprayTargets := make([]*net.UDPAddr, 0, 128)
	if hint.Symmetric && hint.Port2 != 0 {
		for _, port := range stun.SprayPorts(int(hint.Port2), int(hint.Delta), stun.SprayRadius) {
			if port == hint.Addr.Port {
				continue
			}
			sprayTargets = append(sprayTargets, &net.UDPAddr{IP: hint.Addr.IP, Port: port})
		}
	}
	// Launch the TCP simultaneous-open dialer too (additional wg slot below).
	tcpDial := h.tcpListener != nil
	if tcpDial {
		h.wg.Add(1)
	}
	h.punchMu.Lock()
	h.punchActive++
	h.punchMu.Unlock()
	h.log("Впуск: серия 10 пакетов/с в течение %v на %s; NAT игрока: %s, порты %d/%d delta=%d, веер ±%d (%d портов)",
		punchBurstDuration, hint.Addr, symmetricLabel(hint.Symmetric), hint.Port1, hint.Port2, hint.Delta, stun.SprayRadius, len(sprayTargets))
	if tcpDial {
		h.log("Впуск: параллельно запускаем TCP Simultaneous Open (локальный TCP-порт %d)", h.udpPort)
		go func() {
			defer h.wg.Done()
			h.tcpDialPunchLoop(hint, h.udpPort, punchBurstDuration)
		}()
	} else {
		h.log("Впуск: TCP-резерв не активен (TCP-порт %d не открыт) — только UDP-пробитие", h.udpPort)
	}

	go func() {
		defer h.wg.Done()
		defer func() {
			h.punchMu.Lock()
			h.punchActive--
			h.punchMu.Unlock()
		}()
		ticker := time.NewTicker(punchInterval)
		defer ticker.Stop()
		deadline := time.NewTimer(punchBurstDuration)
		defer deadline.Stop()
		pkt := stun.BuildPunch(stun.PktPunchAck, h.roomID, hint.Nonce)
		tick := 0
		sprayIdx := 0
		for {
			// 1) The hinted address every tick (10 pps).
			_ = h.writeTo(pkt, hint.Addr)
			// 2) Port spraying: one predicted port per tick (round-robin).
			if len(sprayTargets) > 0 {
				_ = h.writeTo(pkt, sprayTargets[sprayIdx%len(sprayTargets)])
				sprayIdx++
			}
			// 3) Addresses that recently sent us punch packets (their real NAT mapping).
			h.punchMu.Lock()
			now := time.Now()
			seen := make([]*net.UDPAddr, 0, 4)
			for k, t := range h.punchSeen {
				if now.Sub(t) > punchSeenTTL {
					continue
				}
				if ua, err := net.ResolveUDPAddr("udp4", k); err == nil {
					seen = append(seen, ua)
				}
				if len(seen) >= 8 {
					break
				}
			}
			h.punchMu.Unlock()
			for _, ua := range seen {
				_ = h.writeTo(pkt, ua)
			}
			tick++
			if tick%10 == 0 { // once per second
				sprayNow := "нет"
				if len(sprayTargets) > 0 {
					sprayNow = sprayTargets[sprayIdx%len(sprayTargets)].String()
				}
				seenStr := "нет"
				if len(seen) > 0 {
					parts := make([]string, len(seen))
					for i, ua := range seen {
						parts[i] = ua.String()
					}
					seenStr = strings.Join(parts, ", ")
				}
				h.log("Впуск (посекундно): t=%d с, отправлено PUNCH: %d с локального порта %d -> %s; веер ±%d: следующий %s (отправлено %d, целей %d); изученные адреса: %s",
					tick/10, tick, h.udpPort, hint.Addr, stun.SprayRadius, sprayNow, sprayIdx, len(sprayTargets), seenStr)
			}
			select {
			case <-h.closeCh:
				return
			case <-deadline.C:
				h.log("Впуск: серия завершена (15 с, %d серий)", tick)
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

// Close stops the host, disconnects all players and closes the UDP socket.
func (h *Host) Close() error {
	h.closeOnce.Do(func() {
		if h.keepAlive != nil {
			h.keepAlive.Stop()
		}
		close(h.closeCh)
		h.mu.Lock()
		h.closed = true
		sessions := make([]*hostSession, 0, len(h.sessions))
		for _, hs := range h.sessions {
			sessions = append(sessions, hs)
		}
		h.sessions = make(map[uint32]*hostSession)
		h.pending = make(map[pendingKey]*pendingHS)
		h.accepted = make(map[pendingKey]*acceptedHS)
		h.mu.Unlock()
		h.lanMu.Lock()
		lanConn := h.lanConn
		h.lanConn = nil
		lanRelays := make([]*hostLANRelay, 0, len(h.lanRelays))
		for _, r := range h.lanRelays {
			if r != nil && r.ln != nil {
				lanRelays = append(lanRelays, r)
			}
		}
		h.lanRelays = make(map[uint16]*hostLANRelay)
		h.lanOwners = make(map[uint16]string)
		h.lanMu.Unlock()
		if lanConn != nil {
			_ = lanConn.Close()
		}
		for _, r := range lanRelays {
			_ = r.ln.Close()
		}
		if h.tcpListener != nil {
			_ = h.tcpListener.Close()
		}
		h.tcpMu.Lock()
		for c := range h.tcpPending {
			_ = c.Close()
		}
		h.tcpPending = make(map[*net.TCPConn]bool)
		h.tcpMu.Unlock()
		if h.portMap != nil {
			// Best effort: remove the router mapping in the background.
			pm := h.portMap
			go pm.Release()
			h.log("Проброс порта (%s) снят при остановке сети", pm.Method)
		}
		if h.tcpMap != nil {
			tm := h.tcpMap
			go tm.Release()
		}
		_ = h.udp.Close()
		for _, hs := range sessions {
			hs.kick()
		}
		h.log("Сеть остановлена")
	})
	h.wg.Wait()
	return nil
}

func (h *Host) writeTo(pkt []byte, addr *net.UDPAddr) error {
	if addr == nil {
		return errors.New("tunnel: nil UDP address")
	}
	_, err := h.udp.WriteToUDP(pkt, addr)
	return err
}

func (h *Host) readLoop() {
	defer close(h.readDone)
	buf := make([]byte, 65535)
	errStreak := 0
	for {
		n, addr, err := h.udp.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-h.closeCh:
				return
			default:
			}
			errStreak++
			if errStreak > 50 {
				time.Sleep(20 * time.Millisecond)
				errStreak = 0
			}
			continue
		}
		errStreak = 0
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		h.dispatch(pkt, addr)
	}
}

// dispatch handles one UDP datagram. Only a valid Proof for an existing
// pending handshake can create a session; everything else is dropped at this
// layer before any session state exists.
func (h *Host) dispatch(pkt []byte, addr *net.UDPAddr) {
	if len(pkt) == 0 {
		return
	}
	h.logIncoming(pkt, addr)
	switch pkt[0] {
	case stun.PktPunch:
		if typ, room, nonce, ok := stun.ParsePunch(pkt); ok && typ == stun.PktPunch && room == h.roomID {
			h.notePunchSource(addr)
			_ = h.writeTo(stun.BuildPunch(stun.PktPunchAck, room, nonce), addr)
		}
	case stun.PktPunchAck:
		if typ, room, _, ok := stun.ParsePunch(pkt); ok && typ == stun.PktPunchAck && room == h.roomID {
			h.notePunchSource(addr)
		}
	case PktHello:
		h.handleHello(addr, pkt)
	case PktProof:
		h.handleProof(addr, pkt)
	case PktData, PktKeepAlive, PktBye, PktKick:
		if len(pkt) < 5 {
			return
		}
		conv := binary.BigEndian.Uint32(pkt[1:5])
		h.mu.RLock()
		hs := h.sessions[conv]
		h.mu.RUnlock()
		if hs != nil && hs.sess != nil {
			hs.sess.HandleDatagram(pkt)
		}
	default:
		if stun.IsResponsePacket(pkt) {
			h.routeSTUNResponse(pkt)
		}
		// Unknown / unauthenticated packets are ignored (already logged above).
	}
}

// logIncoming logs inbound UDP packets for diagnostics, except bulk KCP/AEAD
// data belonging to an existing session.
func (h *Host) logIncoming(pkt []byte, addr *net.UDPAddr) {
	if len(pkt) == 0 {
		return
	}
	switch pkt[0] {
	case PktData, PktKeepAlive, PktBye, PktKick:
		if len(pkt) >= 5 {
			conv := binary.BigEndian.Uint32(pkt[1:5])
			h.mu.RLock()
			hs := h.sessions[conv]
			h.mu.RUnlock()
			if hs != nil {
				return
			}
		}
	}
	h.log("RX UDP от %s: %d байт, класс=%s, тип=%s, заголовок=%s", addr, len(pkt), PacketClass(pkt), PacketTypeName(pkt), PacketHeaderHex(pkt, 16))
}

func (h *Host) routeSTUNResponse(pkt []byte) {
	txid, ok := stun.ResponseTxID(pkt)
	if !ok {
		return
	}
	h.stunMu.Lock()
	ch := h.stunWait[txid]
	h.stunMu.Unlock()
	if ch == nil {
		return
	}
	mapped, err := stun.ParseBindingResponse(pkt, txid)
	if err != nil {
		return
	}
	select {
	case ch <- mapped:
	default:
	}
}

func (h *Host) handleHello(addr *net.UDPAddr, raw []byte) {
	ip := addr.IP.String()
	if blocked, _ := h.guard.Blocked(ip); blocked {
		return
	}
	hello, err := ParseHello(raw)
	if err != nil {
		return
	}
	if hello.RoomID != h.roomID {
		_, _ = h.udp.WriteToUDP((&Reject{Conv: hello.Conv, Reason: RejectRoomMismatch}).Marshal(), addr)
		return
	}

	now := time.Now()
	// Bound pending handshake state. A retransmitted Hello (same address,
	// conv and bytes) gets the same Challenge resent instead of allocating a
	// new pending handshake.
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	perIP := 0
	var existing *pendingHS
	for k, ph := range h.pending {
		if now.After(ph.expires) {
			delete(h.pending, k)
			continue
		}
		if ph.ip == ip {
			perIP++
			if k.conv == hello.Conv && bytes.Equal(ph.helloRaw, raw) {
				existing = ph
			}
		}
	}
	if existing != nil {
		chRaw := existing.challengeRaw
		h.mu.Unlock()
		_ = h.writeTo(chRaw, addr)
		return
	}
	if len(h.pending) >= maxPendingHandshakes || perIP >= maxPendingPerIP {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()

	ch, keys, th, err := h.buildChallenge(hello, raw)
	if err != nil {
		h.log("Не удалось сформировать Challenge для %s: %v", addr, err)
		return
	}
	chRaw := ch.Marshal()
	hsID := ch.HandshakeID

	h.mu.Lock()
	if h.closed || len(h.pending) >= maxPendingHandshakes {
		h.mu.Unlock()
		return
	}
	h.pending[pendingKey{conv: hello.Conv, id: hsID, addr: addr.String()}] = &pendingHS{
		addr:         addr,
		ip:           ip,
		helloRaw:     append([]byte(nil), raw...),
		challengeRaw: append([]byte(nil), chRaw...),
		username:     hello.Username,
		keys:         keys,
		transcript:   th,
		expires:      now.Add(defaultPendingTTL),
	}
	h.mu.Unlock()

	_ = h.writeTo(chRaw, addr)
}

// buildChallenge creates the signed Challenge, derives the handshake keys and
// computes the transcript hash for a parsed Hello. It is shared by the UDP and
// TCP handshake paths. Unknown usernames get a dummy key and a random salt, so
// they fail the same way as a wrong password.
func (h *Host) buildChallenge(hello *Hello, raw []byte) (*Challenge, *HandshakeKeys, [32]byte, error) {
	var zero [32]byte
	identity := h.authMgr.Lookup(hello.Username)
	hostPriv, err := crypto.GenerateX25519Key(nil)
	if err != nil {
		return nil, nil, zero, err
	}
	shared, err := crypto.X25519Shared(hostPriv, hello.ClientPub[:])
	if err != nil {
		crypto.ZeroBytes(identity.Key)
		return nil, nil, zero, err
	}
	var serverNonce [8]byte
	var hsID [8]byte
	if err := crypto.FillRandom(serverNonce[:]); err != nil {
		crypto.ZeroBytes(shared)
		crypto.ZeroBytes(identity.Key)
		return nil, nil, zero, err
	}
	if err := crypto.FillRandom(hsID[:]); err != nil {
		crypto.ZeroBytes(shared)
		crypto.ZeroBytes(identity.Key)
		return nil, nil, zero, err
	}
	keys, err := DeriveHandshakeKeys(shared, identity.Key, hello.ClientNonce[:], serverNonce[:])
	crypto.ZeroBytes(shared)
	crypto.ZeroBytes(identity.Key)
	if err != nil {
		return nil, nil, zero, err
	}
	var salt [16]byte
	copy(salt[:], identity.Salt)
	ch := &Challenge{
		Conv:        hello.Conv,
		ServerNonce: serverNonce,
		HandshakeID: hsID,
		Salt:        salt,
		Argon:       identity.Params,
	}
	copy(ch.HostPub[:], hostPriv.PublicKey().Bytes())
	if err := ch.Sign(h.identitySeed, raw); err != nil {
		return nil, nil, zero, err
	}
	th := TranscriptHash(raw, ch.Marshal())
	return ch, keys, th, nil
}

func (h *Host) handleProof(addr *net.UDPAddr, raw []byte) {
	ip := addr.IP.String()
	if blocked, _ := h.guard.Blocked(ip); blocked {
		return
	}
	proof, err := ParseProof(raw)
	if err != nil {
		return
	}
	key := pendingKey{conv: proof.Conv, id: proof.HandshakeID, addr: addr.String()}
	now := time.Now()

	h.mu.Lock()
	// A retransmitted Proof for a recently accepted handshake only gets the
	// same Accept resent (covers a lost Accept) while its session is alive.
	if acc := h.accepted[key]; acc != nil {
		if now.After(acc.expires) {
			delete(h.accepted, key)
			h.mu.Unlock()
			return
		}
		acceptRaw := acc.acceptRaw
		expected := acc.expectedProof
		alive := acc.session != nil && acc.session.isAlive()
		h.mu.Unlock()
		if alive && ProofsEqual(expected, proof.Proof) {
			_ = h.writeTo(acceptRaw, addr)
		}
		return
	}
	ph := h.pending[key]
	if ph == nil || now.After(ph.expires) {
		if ph != nil {
			delete(h.pending, key)
		}
		h.mu.Unlock()
		return
	}
	expected := ComputeClientProof(ph.keys, ph.transcript)
	if !ProofsEqual(expected, proof.Proof) {
		delete(h.pending, key)
		h.mu.Unlock()
		_, _ = h.guard.Failure(ip)
		h.log("Отказ аутентификации: логин %q с %s (неверный логин или пароль)", ph.username, addr)
		_, _ = h.udp.WriteToUDP((&Reject{Conv: proof.Conv, HandshakeID: proof.HandshakeID, Reason: RejectBadCredentials}).Marshal(), addr)
		return
	}
	// Consume the pending handshake; it frees the per-IP/global pending slot.
	delete(h.pending, key)
	h.mu.Unlock()

	hostProof := ComputeHostProof(ph.keys, ph.transcript, expected)
	acceptRaw := (&Accept{Conv: proof.Conv, HandshakeID: proof.HandshakeID, HostProof: hostProof}).Marshal()

	hs := h.newHostSession(proof.Conv, ph.keys.S2CKey, ph.keys.C2SKey, addr, ph.username)

	h.mu.Lock()
	reason := byte(0)
	switch {
	case h.closed:
		reason = RejectProtocol
	case h.sessions[proof.Conv] != nil:
		reason = RejectProtocol
	case len(h.sessions) >= h.maxSessions:
		reason = RejectRoomFull
	default:
		h.sessions[proof.Conv] = hs
		h.accepted[key] = &acceptedHS{
			addr:          addr,
			expectedProof: expected,
			acceptRaw:     acceptRaw,
			session:       hs,
			expires:       now.Add(defaultPendingTTL),
		}
	}
	h.mu.Unlock()

	if reason != 0 {
		_ = hs.sess.Close()
		_ = h.writeTo((&Reject{Conv: proof.Conv, HandshakeID: proof.HandshakeID, Reason: reason}).Marshal(), addr)
		return
	}

	// Success: reset this IP's failure history and confirm to the client.
	h.guard.Success(ip)
	h.log("Игрок подключился: %s (%s)", ph.username, addr)
	h.associateAdmittedHint(ph.username, ip)
	_ = h.writeTo(acceptRaw, addr)
	h.notifyRoster()

	go func() {
		<-hs.mux.Done()
		hs.closeTransport()
		if hs.udpRelay != nil {
			hs.udpRelay.close()
		}
		h.removeSession(proof.Conv, hs)
	}()
}

func (h *Host) newHostSession(conv uint32, sendKey, recvKey [32]byte, addr *net.UDPAddr, login string) *hostSession {
	sess := newKCPSession(conv, sendKey, recvKey, addr, h.writeTo, h.idleTimeout)
	hs := &hostSession{
		conv:        conv,
		sess:        sess,
		login:       login,
		ip:          addr.IP.String(),
		addr:        addr.String(),
		transport:   "UDP",
		connectedAt: time.Now(),
	}
	mux := NewMux(sess, false, h.handleStream)
	relay := newHostUDPRelay(h, mux)
	mux.SetUDPHandler(relay.handle)
	mux.SetLANHandler(func(owner string, data []byte) { h.handleClientLAN(hs, data) })
	mux.SetTargetHandler(func(st *Stream, port uint16, target string) { h.handleTargetStream(hs, st, port, target) })
	hs.mux = mux
	hs.udpRelay = relay
	return hs
}

func (h *Host) newHostTCPSession(conv uint32, keys *HandshakeKeys, conn *net.TCPConn, login, ip string) *hostSession {
	tcpSess := newTCPSecureSession(conn, keys.S2CKey, keys.C2SKey, h.log)
	hs := &hostSession{
		conv:        conv,
		tcp:         tcpSess,
		login:       login,
		ip:          ip,
		addr:        conn.RemoteAddr().String(),
		transport:   "TCP",
		connectedAt: time.Now(),
	}
	mux := NewMux(tcpSess, false, h.handleStream)
	relay := newHostUDPRelay(h, mux)
	mux.SetUDPHandler(relay.handle)
	mux.SetLANHandler(func(owner string, data []byte) { h.handleClientLAN(hs, data) })
	mux.SetTargetHandler(func(st *Stream, port uint16, target string) { h.handleTargetStream(hs, st, port, target) })
	hs.mux = mux
	hs.udpRelay = relay
	return hs
}

func (h *Host) removeSession(conv uint32, hs *hostSession) {
	h.mu.Lock()
	changed := false
	if cur, ok := h.sessions[conv]; ok && cur == hs {
		delete(h.sessions, conv)
		changed = true
	}
	h.mu.Unlock()
	if changed {
		h.log("Игрок отключился: %s (%s)", hs.login, hs.ip)
		h.notifyRoster()
	}
}

func (h *Host) notifyRoster() {
	select {
	case h.rosterKick <- struct{}{}:
	default:
	}
}

// rosterLoop periodically sends the member list to every connected player so
// clients can display the host and all other players with their ping.
func (h *Host) rosterLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastSent := ""
	force := true
	for {
		select {
		case <-h.closeCh:
			return
		case <-h.rosterKick:
			force = true
		case <-ticker.C:
		}
		members := h.Members()
		data := marshalRoster(members)
		sig := string(data)
		if !force && sig == lastSent {
			continue
		}
		force = false
		lastSent = sig
		h.mu.RLock()
		sessions := make([]*hostSession, 0, len(h.sessions))
		for _, hs := range h.sessions {
			sessions = append(sessions, hs)
		}
		h.mu.RUnlock()
		for _, hs := range sessions {
			_ = hs.mux.SendRoster(data)
		}
	}
}

// handleStream dials the local service for a new TCP stream opened by a
// player. Only ports from the host's allowed set can be reached.
func (h *Host) handleStream(st *Stream, port uint16) {
	if port == 0 || !h.isPortAllowed(port) {
		st.Abort()
		return
	}
	target := net.JoinHostPort(h.dialIPVal.String(), strconv.Itoa(int(port)))
	tcp, err := net.DialTimeout("tcp4", target, 10*time.Second)
	if err != nil {
		st.Abort()
		return
	}
	PumpTCP(tcp, st)
}

// startLANCapture joins the Minecraft LAN discovery multicast group and
// forwards captured announcements to all players. Failures are non-fatal:
// games can still use the mapped ports directly.
func (h *Host) startLANCapture() {
	conn, err := listenLANDiscovery()
	if err != nil {
		h.log("LAN-захват (хост): multicast 224.0.2.60:4445 недоступен (%v) — анонсы серверов игроков не будут переизлучаться в LAN хоста", err)
		return
	}
	h.lanMu.Lock()
	if h.lanConn != nil {
		h.lanMu.Unlock()
		_ = conn.Close()
		return
	}
	h.lanConn = conn
	h.lanMu.Unlock()
	h.log("LAN-захват (хост): слушаю multicast 224.0.2.60:4445")
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			h.handleLANCapture(src, data)
		}
	}()
}

// handleLANCapture processes an announcement captured on the host's LAN. A
// packet whose source address belongs to a connected player is that player's
// server (the player may be on the same physical LAN as the host): it is
// attributed to that player and the host does not re-broadcast it to its own
// LAN (the original multicast packet is already there). Any other source is
// treated as a server on the host's LAN and forwarded as host-owned.
func (h *Host) handleLANCapture(src net.Addr, data []byte) {
	if h.cfg.NoLANRelay || len(data) == 0 || len(data) > maxFrameData-7 {
		return
	}
	if ua, ok := src.(*net.UDPAddr); ok && ua != nil && ua.IP != nil {
		if hs := h.findSessionByIP(ua.IP); hs != nil {
			h.processClientLAN(hs, data, false)
			return
		}
	}
	h.AnnounceLAN(data)
}

// findSessionByIP returns the connected session whose UDP endpoint IP equals
// ip, or nil.
func (h *Host) findSessionByIP(ip net.IP) *hostSession {
	if ip == nil {
		return nil
	}
	want := ip.String()
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, hs := range h.sessions {
		if hs == nil {
			continue
		}
		if hs.ip == want {
			return hs
		}
		if host, _, err := net.SplitHostPort(hs.addr); err == nil && host == want {
			return hs
		}
	}
	return nil
}

// clientOnHostLAN reports whether the player's endpoint address is in one of
// the host's own non-loopback IPv4 subnets. In that case LAN multicast from
// the player reaches the host directly, so re-broadcasting the announcement
// into the host's LAN would list the same server twice.
func (h *Host) clientOnHostLAN(origin *hostSession) bool {
	if origin == nil {
		return false
	}
	ip := net.ParseIP(origin.ip)
	if ip == nil || ip.To4() == nil || ip.IsLoopback() {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			if ipn.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// AnnounceLAN relays a LAN discovery announcement (e.g. Minecraft "Open to
// LAN": "[MOTD]...[/MOTD][AD]port[/AD]") to all connected players and exposes
// the announced port to them. Identical announcements seen within a short
// window are ignored so relayed copies cannot loop back.
func (h *Host) AnnounceLAN(data []byte) {
	if len(data) == 0 || len(data) > maxFrameData-7 {
		return
	}
	if port, ok := ParseMinecraftLANPort(data); ok {
		h.AddAllowedPort(port)
	}
	now := time.Now()
	key := string(data)
	h.lanMu.Lock()
	if h.lanSeen == nil {
		h.lanSeen = make(map[string]lanSeenEntry)
	}
	if e, ok := h.lanSeen[key]; ok && now.Sub(e.at) < lanDedupeWindow {
		h.lanMu.Unlock()
		return
	}
	h.lanSeen[key] = lanSeenEntry{at: now}
	if len(h.lanSeen) > 64 {
		for k, e := range h.lanSeen {
			if now.Sub(e.at) > lanDedupeWindow {
				delete(h.lanSeen, k)
			}
		}
	}
	h.lanMu.Unlock()

	h.mu.RLock()
	sessions := make([]*hostSession, 0, len(h.sessions))
	for _, hs := range h.sessions {
		sessions = append(sessions, hs)
	}
	h.mu.RUnlock()
	for _, hs := range sessions {
		// Empty owner = the server runs on the host itself; clients already
		// know how to route such ports to the host's local services.
		_ = hs.mux.SendLANOwned("", data)
	}
}

// hostLANRelay is a TCP listener on the host that forwards connections from the
// host's own LAN to a LAN server hosted on a player's PC.
type hostLANRelay struct {
	port uint16
	ln   *net.TCPListener
}

// handleClientLAN handles a LAN discovery announcement captured on a player's
// PC (frameLAN sent by that player's client). The announced game port is
// allowed on the host, a local relay listener on the host is opened and bound
// to that player (so the host's own game can join the player's server), the
// announcement is forwarded to every other player with the owner's login, and
// it is re-broadcast into the host's own LAN. The origin player is skipped (it
// already sees its local server) and identical announcements within
// lanDedupeWindow are ignored so relayed copies cannot loop.
func (h *Host) handleClientLAN(origin *hostSession, data []byte) {
	// A player on the host's own LAN already reaches the host by multicast;
	// re-broadcasting would add a second entry (via the host's relay address).
	h.processClientLAN(origin, data, !h.clientOnHostLAN(origin))
}

// processClientLAN relays an announcement attributed to the player origin.
// rebroadcast controls whether the raw announcement is also injected into the
// host's LAN (needed when the player is on a different network, not needed
// when the player's own multicast already reaches the host's LAN).
func (h *Host) processClientLAN(origin *hostSession, data []byte, rebroadcast bool) {
	if h.cfg.NoLANRelay || len(data) == 0 || len(data) > maxFrameData-7 {
		return
	}
	owner := ""
	if origin != nil {
		owner = origin.login
	}
	relayPort := uint16(0)
	if port, ok := ParseMinecraftLANPort(data); ok {
		h.AddAllowedPort(port)
		relayPort = port
	}
	now := time.Now()
	key := string(data)
	correcting := false
	h.lanMu.Lock()
	if h.lanSeen == nil {
		h.lanSeen = make(map[string]lanSeenEntry)
	}
	if e, ok := h.lanSeen[key]; ok && now.Sub(e.at) < lanDedupeWindow {
		if e.client {
			// Already handled as this (or another) player's announcement.
			h.lanMu.Unlock()
			return
		}
		// A host-attributed entry seen just before does not suppress this
		// call: the client's frame corrects a host-capture packet that
		// arrived first on a shared LAN. The packet is already on the host's
		// LAN, so neither re-broadcast nor a host relay is needed.
		correcting = true
		rebroadcast = false
	}
	h.lanSeen[key] = lanSeenEntry{at: now, client: true}
	if len(h.lanSeen) > 64 {
		for k, e := range h.lanSeen {
			if now.Sub(e.at) > lanDedupeWindow {
				delete(h.lanSeen, k)
			}
		}
	}
	conn := h.lanConn
	prevOwner, known := h.lanOwners[relayPort]
	if relayPort != 0 {
		h.lanOwners[relayPort] = owner
	}
	// A host relay is only needed when the announcement is relayed from a
	// player on another network: when the player's own multicast is already
	// on the host's LAN, the host's game joins the server directly.
	needHostRelay := relayPort != 0 && rebroadcast && !correcting
	h.lanMu.Unlock()

	if relayPort != 0 && (!known || prevOwner != owner) {
		if needHostRelay {
			h.log("LAN-сервер игрока %q на порту %d — хост открывает локальный relay и пересылает анонс остальным", owner, relayPort)
		} else {
			h.log("LAN-сервер игрока %q на порту %d — сервер уже виден в LAN хоста, пересылаю анонс остальным", owner, relayPort)
		}
	}
	if needHostRelay {
		h.ensureHostLANRelay(relayPort, owner)
	}

	h.mu.RLock()
	sessions := make([]*hostSession, 0, len(h.sessions))
	for _, hs := range h.sessions {
		sessions = append(sessions, hs)
	}
	h.mu.RUnlock()
	for _, hs := range sessions {
		if hs == origin {
			continue
		}
		// The announcement carries the owner's login so other players route
		// their local connections to that player's PC, not to the host.
		_ = hs.mux.SendLANOwned(owner, data)
	}
	// Re-broadcast into the host's LAN so the host's own game sees the remote
	// server too (lanConn is the discovery socket joined to the multicast group;
	// our own capture loop ignores this copy via lanSeen).
	if rebroadcast && conn != nil {
		_, _ = conn.WriteToUDP(data, lanMulticastAddr)
	}
}

// listenHostLANRelay binds the host-side TCP listener for a player-hosted LAN
// server: the wildcard address first (so the host's game can connect via any
// local IP), then each up non-loopback IPv4 address if the wildcard is taken.
func (h *Host) listenHostLANRelay(port uint16) (*net.TCPListener, error) {
	if v4 := h.cfg.RelayBindIP.To4(); v4 != nil {
		return net.ListenTCP("tcp4", &net.TCPAddr{IP: v4, Port: int(port)})
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4zero, Port: int(port)})
	if err == nil {
		return ln, nil
	}
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipn.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			if l2, e2 := net.ListenTCP("tcp4", &net.TCPAddr{IP: v4, Port: int(port)}); e2 == nil {
				return l2, nil
			}
		}
	}
	return nil, err
}

// ensureHostLANRelay starts (once per port) the host's local listener that
// forwards connections to the LAN server hosted on the player's PC.
func (h *Host) ensureHostLANRelay(port uint16, owner string) {
	// Reserve a wg slot safely against Close (which sets h.closed then waits).
	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	h.wg.Add(1)
	h.mu.RUnlock()
	added := false
	defer func() {
		if !added {
			h.wg.Done()
		}
	}()

	h.lanMu.Lock()
	if h.lanRelays == nil {
		h.lanRelays = make(map[uint16]*hostLANRelay)
	}
	if existing, ok := h.lanRelays[port]; ok && existing != nil {
		h.lanOwners[port] = owner
		h.lanMu.Unlock()
		return
	}
	h.lanMu.Unlock()

	ln, err := h.listenHostLANRelay(port)
	if err != nil {
		h.log("LAN-relay (хост): не удалось занять TCP-порт %d для сервера игрока %q: %v", port, owner, err)
		return
	}
	relay := &hostLANRelay{port: port, ln: ln}
	h.lanMu.Lock()
	if existing, ok := h.lanRelays[port]; ok && existing != nil {
		// Another goroutine won the race.
		h.lanOwners[port] = owner
		h.lanMu.Unlock()
		_ = ln.Close()
		return
	}
	h.lanRelays[port] = relay
	h.lanOwners[port] = owner
	h.lanMu.Unlock()
	added = true
	h.log("LAN-relay (хост): слушаю TCP %s → сервер игрока %q (порт %d)", ln.Addr(), owner, port)
	go func() {
		defer h.wg.Done()
		h.serveHostLANRelay(relay)
	}()
}

func (h *Host) serveHostLANRelay(relay *hostLANRelay) {
	for {
		tcp, err := relay.ln.AcceptTCP()
		if err != nil {
			return
		}
		go func() {
			h.lanMu.Lock()
			owner := h.lanOwners[relay.port]
			h.lanMu.Unlock()
			target := h.findSessionByLogin(owner)
			if target == nil || target.mux == nil {
				_ = tcp.Close()
				return
			}
			st, err := target.mux.OpenStream(relay.port)
			if err != nil {
				_ = tcp.Close()
				return
			}
			PumpTCP(tcp, st)
		}()
	}
}

// findSessionByLogin returns the connected session of the given player (login
// comparison is case-insensitive), or nil.
func (h *Host) findSessionByLogin(login string) *hostSession {
	login = strings.TrimSpace(login)
	if login == "" {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, hs := range h.sessions {
		if strings.EqualFold(hs.login, login) {
			return hs
		}
	}
	return nil
}

// handleTargetStream handles a player's frameSYNTarget request: the player's
// local relay wants to reach a service on another player's PC (identified by
// the target login). The host verifies that the port was actually announced by
// that player, opens a stream on the target player's session and pumps bytes
// between the two streams. It never dials arbitrary services on players' PCs.
func (h *Host) handleTargetStream(origin *hostSession, st *Stream, port uint16, target string) {
	target = strings.TrimSpace(target)
	if target == "" || strings.EqualFold(target, h.login) {
		h.handleStream(st, port)
		return
	}
	h.lanMu.Lock()
	owner, ok := h.lanOwners[port]
	h.lanMu.Unlock()
	if !ok || owner == "" || !strings.EqualFold(owner, target) {
		h.log("LAN-relay: отклонено подключение к %s:%d — этот порт не объявлялся игроком", target, port)
		st.Abort()
		return
	}
	targetHS := h.findSessionByLogin(owner)
	if targetHS == nil || targetHS == origin || targetHS.mux == nil {
		st.Abort()
		return
	}
	remote, err := targetHS.mux.OpenStream(port)
	if err != nil {
		st.Abort()
		return
	}
	h.log("LAN-relay: %s → %s:%d (через хост)", origin.login, targetHS.login, port)
	PumpStreams(st, remote)
}

func (h *Host) maintenanceLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.closeCh:
			return
		case <-ticker.C:
			now := time.Now()
			h.mu.Lock()
			for k, ph := range h.pending {
				if now.After(ph.expires) {
					delete(h.pending, k)
				}
			}
			for k, acc := range h.accepted {
				if now.After(acc.expires) || acc.session == nil || acc.session.sess.isClosed() {
					delete(h.accepted, k)
				}
			}
			h.mu.Unlock()
			h.guard.Purge()
		}
	}
}

// stunRefreshLoop periodically re-queries the Russian STUN servers over the
// live socket (responses are routed by the read loop) so the host's NAT
// mapping stays open and the invite endpoint follows mapping changes.
func (h *Host) stunRefreshLoop() {
	if h.cfg.LANOnly {
		return
	}
	ticker := time.NewTicker(hostSTUNRefreshPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-h.closeCh:
			return
		case <-ticker.C:
			if mapped, err := h.querySTUNActive(); err == nil {
				h.updateMapped(mapped)
			}
		}
	}
}

func (h *Host) querySTUNActive() (*net.UDPAddr, error) {
	var lastErr error
	for _, srv := range h.stunServers {
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(strings.Trim(srv, "[]"), "3478")
		}
		srvAddr, err := net.ResolveUDPAddr("udp4", srv)
		if err != nil {
			lastErr = err
			continue
		}
		txid, req, err := stun.NewBindingRequest()
		if err != nil {
			lastErr = err
			continue
		}
		ch := make(chan *net.UDPAddr, 1)
		h.stunMu.Lock()
		h.stunWait[txid] = ch
		h.stunMu.Unlock()
		_, err = h.udp.WriteToUDP(req, srvAddr)
		if err != nil {
			h.stunMu.Lock()
			delete(h.stunWait, txid)
			h.stunMu.Unlock()
			lastErr = err
			continue
		}
		timer := time.NewTimer(h.stunTimeout)
		var mapped *net.UDPAddr
		select {
		case mapped = <-ch:
		case <-timer.C:
			lastErr = errors.New("stun refresh timeout")
		case <-h.closeCh:
			timer.Stop()
			h.stunMu.Lock()
			delete(h.stunWait, txid)
			h.stunMu.Unlock()
			return nil, errors.New("host closed")
		}
		timer.Stop()
		h.stunMu.Lock()
		delete(h.stunWait, txid)
		h.stunMu.Unlock()
		if mapped != nil {
			return mapped, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("stun refresh failed")
	}
	return nil, lastErr
}

func (h *Host) updateMapped(mapped *net.UDPAddr) {
	if mapped == nil || mapped.IP == nil || mapped.Port == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	prev := ""
	if h.stunRes != nil && h.stunRes.Mapped != nil {
		prev = h.stunRes.Mapped.String()
	}
	if prev != "" && prev != mapped.String() {
		h.log("STUN refresh: внешний адрес изменился %s -> %s", prev, mapped)
	}
	newEps := make([]stun.Endpoint, 0, len(h.endpoints)+1)
	newEps = append(newEps, stun.Endpoint{Kind: stun.EndpointSTUN, Addr: mapped})
	for _, ep := range h.endpoints {
		if ep.Kind == stun.EndpointSTUN {
			continue
		}
		newEps = append(newEps, ep)
	}
	h.endpoints = dedupeEndpoints(newEps)
	if token, err := h.signInviteLocked(); err == nil {
		h.invite = token
	}
	h.stunRes = &stun.Result{Mapped: mapped, Server: "refresh"}
	h.stunErr = nil
}
