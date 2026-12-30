package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"runet/internal/crypto"
	"runet/internal/netlog"
	"runet/internal/stun"
)

const (
	// defaultClientSTUNTimeout must tolerate slow STUN answers (bad Wi-Fi, WARP,
	// carrier NAT); a fast server still returns in ~1.3 s thanks to the idle
	// grace period in stun.QueryMulti.
	defaultClientSTUNTimeout = 4 * time.Second
	defaultHandshakeTimeout  = 120 * time.Second
	proofRetryTimeout        = 15 * time.Second
	punchSlowInterval        = 500 * time.Millisecond
	replyCodeDelay           = 4 * time.Second
)

// ClientState is the lifecycle state of a player tunnel.
type ClientState int

const (
	StateIdle ClientState = iota
	StateSTUN
	StatePunching
	StateAuthenticating
	StateConnected
	StateFailed
)

// String returns the Russian label shown while connecting.
func (s ClientState) String() string {
	switch s {
	case StateSTUN:
		return "Определение внешнего адреса…"
	case StatePunching:
		return "Пробитие NAT…"
	case StateAuthenticating:
		return "Аутентификация…"
	case StateConnected:
		return "Подключено"
	case StateFailed:
		return "Ошибка подключения"
	default:
		return "Отключено"
	}
}

// ClientStatus is a thread-safe snapshot for the UI and tests.
type ClientStatus struct {
	State      ClientState
	Detail     string
	PingMs     int
	HintCode   string // reply code ("Ответный код"); valid when STUN succeeded
	STUNMapped string
	RemoteAddr string
	BytesSent  uint64
	BytesRecv  uint64
	// NeedReplyCode becomes true when the host has no UPnP/direct port and the
	// one-way punch did not succeed within 4 seconds (or immediately when the
	// invite says CGNAT: forced two-way code exchange). The UI shows HintCode.
	NeedReplyCode bool
	Transport     string // "UDP" or "TCP" once connected
	// Kicked is true when the session ended because the host excluded this
	// player (the UI must not auto-reconnect after a kick).
	Kicked bool
}

// ClientConfig configures StartClient.
type ClientConfig struct {
	Invite             string
	Login              string
	Password           string
	Ports              []int  // local ports to relay (TCP+UDP); nil = DefaultPorts
	NoLANRelay         bool   // disable LAN discovery re-broadcast (enabled by default)
	LANOnly            bool   // local mode: no STUN, only LAN/manual endpoints and no hint STUN
	PreferredLocalPort int    // try to bind this local UDP port (saved reconnect); 0 = ephemeral
	DisableTCPFallback bool   // do not use the TCP simultaneous-open fallback channel
	DialIP             net.IP // where this PC's own local services listen (default 127.0.0.1; tests may use 127.0.0.2)
	LANBindIP          net.IP // bind address for LAN relay listeners (default 0.0.0.0; tests use a loopback alias)
	STUNServers        []string
	STUNTimeout        time.Duration
	IdleTimeout        time.Duration
	HandshakeTimeout   time.Duration
	Logf               func(format string, args ...any)
	Diag               *netlog.Logger // detailed diagnostic log file (./logs/net_*.log)
}

// Client is a player-side node: a single UDP socket doing STUN / hole punching
// / KCP session (plus a TCP simultaneous-open fallback), and local TCP/UDP port
// relays on 127.0.0.1 for every mapped game port.
type Client struct {
	cfg    ClientConfig
	invite *stun.Invite
	udp    *net.UDPConn
	nonce  [stun.PunchNonceSz]byte

	// Preferred local port outcome (for reconnect diagnostics).
	wantPort int
	wantErr  error

	// Cancels the current connection attempt (STUN/handshake/TCP fallback)
	// immediately when Close is called, so closing the app during
	// "Переподключение…" never waits for handshake timeouts.
	attemptCancel context.CancelFunc

	mu            sync.RWMutex
	state         ClientState
	detail        string
	hintCode      string
	stunMapped    string
	remoteAddr    string
	transport     string
	needReplyCode bool
	kicked        bool
	natInfo       stun.NATInfo
	keepAlive     *stun.KeepAlive
	mux           *Mux
	sess          *kcpSession       // UDP/KCP transport (nil when connected over TCP fallback)
	tcp           *tcpSecureSession // TCP fallback transport (nil when connected over UDP)
	relay         *clientRelay

	fwMu     sync.Mutex
	firewall netlog.FirewallStatus

	rosterMu sync.RWMutex
	roster   []Member

	// Host addresses learned from incoming PUNCH / PUNCH-ACK packets: the real
	// external mapping of the host's socket towards us, which may differ from
	// the STUN address in the invite (CGNAT / symmetric NAT on the host side).
	learnedMu sync.Mutex
	learned   map[string]*net.UDPAddr

	// Inbound UDP diagnostics (counters used in per-second punch logs / timeout reasons).
	rxTotal     atomic.Int64
	rxSTUN      atomic.Int64
	rxPunch     atomic.Int64
	rxChallenge atomic.Int64
	rxAccept    atomic.Int64
	rxReject    atomic.Int64
	rxUnknown   atomic.Int64

	hsCh chan hsPacket

	closeCh   chan struct{}
	closeOnce sync.Once
	tearOnce  sync.Once
	wg        sync.WaitGroup
}

type hsPacket struct {
	from *net.UDPAddr
	raw  []byte
}

// StartClient validates the invite, binds the UDP socket and starts
// connecting in the background. Progress is reported through Status().
func StartClient(cfg ClientConfig) (*Client, error) {
	cfg.Invite = strings.TrimSpace(cfg.Invite)
	cfg.Login = strings.TrimSpace(cfg.Login)
	if cfg.Login == "" {
		return nil, errors.New("укажите логин")
	}
	if cfg.Password == "" {
		return nil, errors.New("укажите пароль")
	}
	inv, err := stun.ParseInvite(cfg.Invite)
	if err != nil {
		return nil, errors.New("неверный код подключения сети")
	}
	if len(cfg.STUNServers) == 0 {
		cfg.STUNServers = stun.DefaultServers
	}
	if cfg.STUNTimeout <= 0 {
		cfg.STUNTimeout = defaultClientSTUNTimeout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}

	// Reconnect uses the same local UDP port as the previous successful
	// session: NAT then usually keeps the same external mapping, which is the
	// address the host remembers from the reply code and keeps punching.
	wantPort := cfg.PreferredLocalPort
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: wantPort})
	wantErr := err
	if err != nil && wantPort != 0 {
		cfg.PreferredLocalPort = 0
		udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	}
	if err != nil {
		return nil, errors.New("не удалось открыть UDP-сокет: " + err.Error())
	}
	c := &Client{
		cfg:      cfg,
		invite:   inv,
		udp:      udp,
		state:    StateIdle,
		hsCh:     make(chan hsPacket, 64),
		closeCh:  make(chan struct{}),
		wantPort: wantPort,
		wantErr:  wantErr,
	}
	if err := crypto.FillRandom(c.nonce[:]); err != nil {
		_ = udp.Close()
		return nil, err
	}
	c.wg.Add(1)
	go func() { defer c.wg.Done(); c.run() }()
	return c, nil
}

// log writes to the in-app console (Logf) and the diagnostic log file (Diag).
func (c *Client) log(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
	if c.cfg.Diag != nil {
		c.cfg.Diag.Printf(format, args...)
	}
}

func (c *Client) isClosing() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

func (c *Client) setState(st ClientState, detail string) {
	c.mu.Lock()
	c.state = st
	c.detail = detail
	c.mu.Unlock()
}

func (c *Client) fail(detail string) {
	if c.isClosing() {
		return
	}
	c.mu.Lock()
	c.state = StateFailed
	c.detail = detail
	c.needReplyCode = false
	c.mu.Unlock()
}

func (c *Client) effectivePorts() []int {
	if len(c.cfg.Ports) == 0 {
		return DefaultPorts
	}
	return NormalizePorts(c.cfg.Ports)
}

// notePunchSource remembers the source address of a valid PUNCH / PUNCH-ACK
// packet from the host. During two-way punching the host sends packets from the
// external mapping that its NAT opened towards us; this mapping can differ
// from the host's STUN endpoint in the invite (symmetric NAT / CGNAT), so the
// client sends its HELLO to this learned address as well.
func (c *Client) notePunchSource(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	key := addr.String()
	c.learnedMu.Lock()
	if c.learned == nil {
		c.learned = make(map[string]*net.UDPAddr)
	}
	if _, exists := c.learned[key]; !exists && len(c.learned) >= 16 {
		for k := range c.learned {
			delete(c.learned, k)
			break
		}
	}
	c.learned[key] = &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
	c.learnedMu.Unlock()
}

// learnedTargets returns a snapshot of host addresses learned from PUNCH /
// PUNCH-ACK packets.
func (c *Client) learnedTargets() []*net.UDPAddr {
	c.learnedMu.Lock()
	defer c.learnedMu.Unlock()
	out := make([]*net.UDPAddr, 0, len(c.learned))
	for _, a := range c.learned {
		out = append(out, a)
	}
	return out
}

// FirewallStatus returns the Windows Firewall check result for this executable.
func (c *Client) FirewallStatus() netlog.FirewallStatus {
	c.fwMu.Lock()
	defer c.fwMu.Unlock()
	return c.firewall
}

// FirewallWarning returns a user-facing firewall warning, or "".
func (c *Client) FirewallWarning() string { return c.FirewallStatus().Warning }

// Status returns a snapshot for the UI and tests.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	st := ClientStatus{
		State:         c.state,
		Detail:        c.detail,
		HintCode:      c.hintCode,
		STUNMapped:    c.stunMapped,
		RemoteAddr:    c.remoteAddr,
		NeedReplyCode: c.needReplyCode,
		Transport:     c.transport,
		Kicked:        c.kicked,
	}
	mux, sess, tcpSess := c.mux, c.sess, c.tcp
	c.mu.RUnlock()
	if mux != nil {
		st.PingMs = mux.PingMs()
	}
	if sess != nil {
		st.BytesSent, st.BytesRecv = sess.Stats()
	} else if tcpSess != nil {
		st.BytesSent, st.BytesRecv = tcpSess.Stats()
	}
	return st
}

// LocalPort returns the local UDP port bound by this client (the single tunnel
// socket), or 0 if the client is nil/closed.
func (c *Client) LocalPort() int {
	if c == nil || c.udp == nil {
		return 0
	}
	if a, ok := c.udp.LocalAddr().(*net.UDPAddr); ok {
		return a.Port
	}
	return 0
}

// NATInfo returns the NAT classification discovered by STUN.
func (c *Client) NATInfo() stun.NATInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.natInfo
}

// Members returns the network roster received from the host (host first, then
// all players). Before the first roster arrives it contains only this player.
func (c *Client) Members() []Member {
	c.rosterMu.RLock()
	if len(c.roster) > 0 {
		out := append([]Member(nil), c.roster...)
		c.rosterMu.RUnlock()
		return out
	}
	c.rosterMu.RUnlock()
	c.mu.RLock()
	mux := c.mux
	c.mu.RUnlock()
	ping := 0
	if mux != nil {
		ping = mux.PingMs()
	}
	return []Member{{Login: c.cfg.Login, PingMs: ping}}
}

func (c *Client) handleRoster(data []byte) {
	members, err := unmarshalRoster(data)
	if err != nil {
		return
	}
	c.rosterMu.Lock()
	c.roster = members
	c.rosterMu.Unlock()
}

// handleHostStream serves a stream opened by the host to a local service on
// this PC (used when other players or the host connect to a LAN server that
// this player announced). Only ports announced on the local LAN are reachable.
func (c *Client) handleHostStream(st *Stream, port uint16) {
	c.mu.RLock()
	relay := c.relay
	c.mu.RUnlock()
	if relay == nil {
		st.Abort()
		return
	}
	relay.handleIncomingStream(st, port)
}

// RelayLocalLAN forwards a LAN discovery announcement captured on this PC's
// local network (for example a Minecraft "Open to LAN" server started on the
// player's computer) to the host, which relays it to the other players and to
// its own LAN. It returns false before the connection is established, when LAN
// relay is disabled, or when the announcement is a recent echo of one relayed
// from the host.
func (c *Client) RelayLocalLAN(data []byte) bool {
	c.mu.RLock()
	relay := c.relay
	c.mu.RUnlock()
	if relay == nil {
		return false
	}
	return relay.relayLocalLAN(data)
}

// AddPort maps one more local port on 127.0.0.1 while already connected.
func (c *Client) AddPort(port uint16) bool {
	c.mu.RLock()
	relay := c.relay
	c.mu.RUnlock()
	if relay == nil {
		return false
	}
	return relay.AddPort(port)
}

// Close disconnects, stops all goroutines and releases all local relay ports.
func (c *Client) Close() error {
	c.teardown()
	c.wg.Wait()
	c.mu.Lock()
	if c.state != StateFailed {
		c.state = StateIdle
		c.detail = ""
	}
	c.hintCode = ""
	c.needReplyCode = false
	c.kicked = false
	c.keepAlive = nil
	c.mux = nil
	c.sess = nil
	c.tcp = nil
	c.relay = nil
	c.transport = ""
	c.mu.Unlock()
	c.learnedMu.Lock()
	c.learned = nil
	c.learnedMu.Unlock()
	c.rosterMu.Lock()
	c.roster = nil
	c.rosterMu.Unlock()
	return nil
}

func (c *Client) teardown() {
	c.tearOnce.Do(func() {
		// Abort an in-flight connection attempt (handshake, TCP fallback) first:
		// otherwise run() could keep waiting for a handshake/TCP result for the
		// whole timeout and Close would block the UI thread.
		c.mu.Lock()
		cancelAttempt := c.attemptCancel
		c.attemptCancel = nil
		c.mu.Unlock()
		if cancelAttempt != nil {
			cancelAttempt()
		}
		// Best-effort graceful goodbye over the still-open UDP session.
		c.mu.RLock()
		mux, sess, tcpSess, relay, ka := c.mux, c.sess, c.tcp, c.relay, c.keepAlive
		c.mu.RUnlock()
		if ka != nil {
			ka.Stop()
		}
		if sess != nil && !sess.isClosed() {
			_ = sess.SendBye()
		}
		c.closeOnce.Do(func() { close(c.closeCh) })
		if relay != nil {
			relay.close()
		}
		_ = c.udp.Close()
		if tcpSess != nil {
			_ = tcpSess.Close()
		}
		if mux != nil {
			_ = mux.Close()
		}
	})
}

func (c *Client) writeUDP(pkt []byte, addr *net.UDPAddr) error {
	if addr == nil {
		return errors.New("tunnel: nil UDP address")
	}
	_, err := c.udp.WriteToUDP(pkt, addr)
	return err
}

type acceptedSession struct {
	conv      uint32
	keys      *HandshakeKeys
	remote    *net.UDPAddr // UDP path
	remoteStr string       // both paths
	transport string       // "udp" or "tcp"
	tcpConn   *net.TCPConn // TCP path
}

func (a *acceptedSession) remoteString() string {
	if a.remoteStr != "" {
		return a.remoteStr
	}
	if a.remote != nil {
		return a.remote.String()
	}
	return ""
}

type hsOutcome struct {
	acc *acceptedSession
	err error
}

// abandonSession tears down a session that lost the UDP/TCP race: a TCP
// connection is simply closed, while an orphan UDP session gets an
// authenticated Bye so the host removes it from the roster immediately.
func (c *Client) abandonSession(acc *acceptedSession) {
	if acc == nil {
		return
	}
	if acc.tcpConn != nil {
		_ = acc.tcpConn.Close()
		return
	}
	if acc.remote == nil || acc.keys == nil {
		return
	}
	c.log("UDP-канал подключился одновременно с TCP-резервом — отправляем Bye, закрываем лишнюю сессию")
	sess := newKCPSession(acc.conv, acc.keys.C2SKey, acc.keys.S2CKey, acc.remote, c.writeUDP, c.cfg.IdleTimeout)
	_ = sess.SendBye()
	_ = sess.Close()
}

func (c *Client) run() {
	defer c.teardown()
	if c.cfg.Diag != nil {
		netlog.LogEnvironment(c.cfg.Diag)
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			st := netlog.EnsureFirewall(c.cfg.Diag, "")
			c.fwMu.Lock()
			c.firewall = st
			c.fwMu.Unlock()
			if st.Warning != "" {
				c.log("Брандмауэр: %s", st.Warning)
			}
		}()
	}
	c.log("Единый UDP-сокет клиента: %s (STUN 0x00/0x01, PUNCH 0xFE/0xFD, рукопожатие 0x10-0x14, KCP/AEAD 0x03-0x06)", c.udp.LocalAddr())

	endpoints := dedupeEndpoints(c.invite.Endpoints)
	if c.cfg.LANOnly {
		// Local mode: never touch STUN or public endpoints from the invite.
		filtered := endpoints[:0]
		for _, ep := range endpoints {
			if ep.Kind == stun.EndpointLAN || ep.Kind == stun.EndpointManual {
				filtered = append(filtered, ep)
			}
		}
		endpoints = filtered
		if len(endpoints) == 0 {
			c.fail("в коде нет локальных адресов для локального режима")
			return
		}
	}
	hasSTUN := false
	for _, ep := range endpoints {
		if ep.Kind == stun.EndpointSTUN {
			hasSTUN = true
			break
		}
	}
	// 1. Multi-server STUN discovery on the tunnel socket: determines our
	// external mapping, NAT type (cone/symmetric) and the reply code.
	var natInfo stun.NATInfo
	if hasSTUN && !c.cfg.LANOnly {
		c.setState(StateSTUN, "")
		c.log("STUN: локальный сокет %s, опрос серверов %v…", c.udp.LocalAddr(), c.cfg.STUNServers)
		info, err := stun.QueryMulti(c.udp, c.cfg.STUNServers, c.cfg.STUNTimeout)
		if c.isClosing() {
			return
		}
		for _, a := range info.Attempts {
			if a.Mapped != nil {
				c.log("STUN %s: MappedAddress=%s, RTT=%v, LocalAddr=%s", a.Server, a.Mapped, a.RTT.Round(time.Millisecond), c.udp.LocalAddr())
			} else {
				c.log("STUN %s: нет ответа (%v), LocalAddr=%s", a.Server, a.Err, c.udp.LocalAddr())
			}
		}
		if err != nil {
			c.log("STUN: не удалось определить внешний адрес: %v", err)
		} else {
			natInfo = info
			switch info.Kind {
			case stun.NATCone:
				c.log("Тип NAT клиента: Cone (внешний порт %d одинаков для всех STUN-серверов)", info.Port1)
			case stun.NATSymmetric:
				c.log("Тип NAT клиента: Symmetric (Port1=%d, Port2=%d, delta=%d, прогноз следующего порта %d)",
					info.Port1, info.Port2, info.Delta, stun.PredictNextPort(info.Port2, info.Delta))
			default:
				c.log("Тип NAT клиента: не определён (ответил один STUN-сервер, порт %d)", info.Port1)
			}
			if mapped := info.Mapped(); mapped != nil {
				if cgnat, reason := netlog.ClassifyCGNAT(nil, mapped.IP); cgnat {
					c.log("CGNAT_DETECTED (клиент): %s — ответный код и двусторонний Hole Punching обязательны", reason)
				}
				code, _ := (&stun.ClientHint{
					RoomID:    c.invite.RoomID,
					Nonce:     c.nonce,
					Addr:      mapped,
					Symmetric: info.Symmetric(),
					Port1:     uint16(info.Port1),
					Port2:     uint16(info.Port2),
					Delta:     int16(info.Delta),
				}).Encode()
				c.mu.Lock()
				c.stunMapped = mapped.String()
				c.hintCode = code
				c.mu.Unlock()
				c.log("Ответный код игрока готов (%d символов): %s", len(code), code)
			}
		}
		// Keep the NAT mapping alive while punching / waiting for the host.
		ka := stun.NewKeepAlive(c.udp, c.cfg.STUNServers, stun.DefaultKeepAliveInterval)
		c.mu.Lock()
		c.keepAlive = ka
		c.mu.Unlock()
		ka.Start()
		c.log("Keep-Alive: STUN Binding Request каждые %v с того же UDP-порта %s", stun.DefaultKeepAliveInterval, c.udp.LocalAddr().String())
	}
	c.mu.Lock()
	c.natInfo = natInfo
	c.mu.Unlock()

	// LAN-only invite analysis: a host in local mode (LAN) puts only local
	// addresses into the invite, so it can never work from another network.
	// Detect that up front, log it in detail and fail fast with a clear,
	// actionable message instead of waiting the full two-minute timeout.
	lanInfo := analyzeInviteLAN(endpoints)
	lanOnlyInvite := c.invite.LANOnly || (lanInfo.HasLAN && !lanInfo.HasPublic)
	lanLocalMatch := true
	if lanOnlyInvite {
		lanLocalMatch = lanInfo.LocalMatch
	}
	if lanOnlyInvite && (lanInfo.HasLAN || !lanLocalMatch) {
		c.log("Анализ приглашения: в приглашении только локальные адреса (%d) — LAN-режим хоста или STUN хоста недоступен; публичных STUN/UPnP/TCP адресов нет", len(lanInfo.Targets))
		c.log("  LAN-адреса приглашения: %s", strings.Join(lanInfo.Targets, ", "))
		if len(lanInfo.LocalNets) > 0 {
			c.log("  активные подсети этого ПК: %s", strings.Join(lanInfo.LocalNets, ", "))
		} else {
			c.log("  активные подсети этого ПК: не найдено (нет подключённых IPv4-интерфейсов)")
		}
		if lanLocalMatch {
			c.log("  совпадение по подсети: %s — пробуем локальное подключение (таймаут %v)", strings.Join(lanInfo.Matched, ", "), minDuration(c.cfg.HandshakeTimeout, lanInviteHandshakeTimeout))
		} else {
			c.log("ВНИМАНИЕ: ни один LAN-адрес из приглашения не принадлежит подсетям этого ПК — вы в ДРУГОЙ сети. Приглашение только с локальными адресами в другой сети не работает: хост должен выключить «Локальный режим (LAN тест без STUN)» в настройках (шестерёнка), проверить STUN и создать сеть заново.")
		}
	}

	// 2. Serve UDP responses, then punch / authenticate (UDP in parallel with
	// the TCP simultaneous-open fallback when the host offers it).
	c.wg.Add(1)
	go func() { defer c.wg.Done(); c.readLoop() }()
	c.setState(StatePunching, "")

	hsTimeout := c.cfg.HandshakeTimeout
	if lanOnlyInvite && hsTimeout > lanInviteHandshakeTimeout {
		hsTimeout = lanInviteHandshakeTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), hsTimeout+3*time.Second)
	c.mu.Lock()
	c.attemptCancel = cancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.attemptCancel = nil
		c.mu.Unlock()
		cancel()
	}()
	// Unbuffered result channels: when one channel wins, cancel() unblocks the
	// losing goroutine, which then aborts its just-established session (a TCP
	// connection is closed, a UDP session gets an authenticated Bye), so the
	// host never keeps two sessions for the same player.
	launch := func(fn func(context.Context) (*acceptedSession, error)) <-chan hsOutcome {
		ch := make(chan hsOutcome)
		go func() {
			acc, err := fn(ctx)
			if acc == nil {
				select {
				case ch <- hsOutcome{err: err}:
				case <-ctx.Done():
				}
				return
			}
			select {
			case ch <- hsOutcome{acc: acc}:
			case <-ctx.Done():
				c.abandonSession(acc)
			}
		}()
		return ch
	}
	udpCh := launch(func(ctx context.Context) (*acceptedSession, error) {
		return c.handshake(ctx, endpoints, natInfo, handshakeOpts{
			timeout:       hsTimeout,
			lanOnlyInvite: lanOnlyInvite,
			lanLocalMatch: lanLocalMatch,
			lanTargets:    strings.Join(lanInfo.Targets, ", "),
		})
	})
	var tcpCh <-chan hsOutcome
	// Local (LAN) mode has no NAT to bypass: UDP on the local network is the
	// primary channel and a parallel TCP connection would only create a second
	// session for the same player. A LAN-only invite that does not match any
	// local subnet cannot work over TCP either (its addresses are foreign).
	if c.invite.TCPFallback && !c.cfg.DisableTCPFallback && !c.cfg.LANOnly && !(lanOnlyInvite && !lanLocalMatch) {
		c.log("Хост предлагает TCP-резерв (Simultaneous Open) — TCP-попытки начнутся через %v, если UDP не подключится раньше", tcpFallbackStartDelay)
		tcpCh = launch(func(ctx context.Context) (*acceptedSession, error) {
			return c.tcpFallbackLoop(ctx, endpoints)
		})
	} else if c.invite.TCPFallback && c.cfg.LANOnly {
		c.log("Локальный режим (LAN): TCP-резерв не используется, подключаемся по UDP")
	} else if c.invite.TCPFallback && lanOnlyInvite && !lanLocalMatch {
		c.log("LAN-приглашение не из этой сети: TCP-резерв не запускаем (адреса хоста недоступны)")
	}

	var acc *acceptedSession
	var udpErr, tcpErr error
	closedEarly := false
	if tcpCh != nil {
		// Every wait also watches closeCh and ctx.Done(): Close during an
		// attempt must return at once even if the other channel (e.g. the TCP
		// fallback) is still waiting for its grace period or handshake timeout.
		select {
		case r := <-udpCh:
			if r.acc != nil {
				acc = r.acc
				cancel()
			} else {
				udpErr = r.err
				if c.isClosing() || ctx.Err() != nil {
					closedEarly = true
					break
				}
				c.log("UDP-пробитие не удалось (%v) — ждём результат TCP-резерва…", r.err)
				select {
				case r2 := <-tcpCh:
					if r2.acc != nil {
						acc = r2.acc
					} else {
						tcpErr = r2.err
					}
				case <-c.closeCh:
					closedEarly = true
				case <-ctx.Done():
					tcpErr = ctx.Err()
				}
			}
		case r := <-tcpCh:
			if r.acc != nil {
				acc = r.acc
				cancel()
			} else {
				tcpErr = r.err
				if c.isClosing() || ctx.Err() != nil {
					closedEarly = true
					break
				}
				if r.err != nil {
					c.log("TCP-резерв не сработал: %v — продолжаем UDP-пробитие", r.err)
				}
				select {
				case r2 := <-udpCh:
					acc = r2.acc
					udpErr = r2.err
				case <-c.closeCh:
					closedEarly = true
				case <-ctx.Done():
					udpErr = ctx.Err()
				}
			}
		case <-c.closeCh:
			closedEarly = true
		case <-ctx.Done():
			udpErr = ctx.Err()
		}
	} else {
		select {
		case r := <-udpCh:
			acc = r.acc
			udpErr = r.err
		case <-c.closeCh:
			closedEarly = true
		case <-ctx.Done():
			udpErr = ctx.Err()
		}
	}
	cancel()
	if closedEarly {
		if acc != nil {
			c.abandonSession(acc)
		}
		return
	}

	// Session traffic keeps NAT mappings open once connected.
	c.mu.RLock()
	ka := c.keepAlive
	c.mu.RUnlock()
	if ka != nil {
		ka.Stop()
	}
	if acc == nil {
		if udpErr == nil {
			udpErr = errors.New("не удалось подключиться")
		}
		if tcpErr != nil {
			c.log("Итог: UDP: %v; TCP-резерв: %v", udpErr, tcpErr)
		}
		c.fail(udpErr.Error())
		return
	}
	if c.isClosing() {
		c.abandonSession(acc)
		return
	}

	// 3. Authenticated: create the encrypted transport, mux and port relay.
	var sess *kcpSession
	var tcpSess *tcpSecureSession
	var mux *Mux
	onHostStream := func(st *Stream, port uint16) { c.handleHostStream(st, port) }
	if acc.transport == "tcp" {
		tcpSess = newTCPSecureSession(acc.tcpConn, acc.keys.C2SKey, acc.keys.S2CKey, c.log)
		mux = NewMux(tcpSess, true, onHostStream)
	} else {
		sess = newKCPSession(acc.conv, acc.keys.C2SKey, acc.keys.S2CKey, acc.remote, c.writeUDP, c.cfg.IdleTimeout)
		mux = NewMux(sess, true, onHostStream)
	}
	relay := newClientRelay(mux, nil, !c.cfg.NoLANRelay)
	relay.setLocalConfig(c.cfg.Login, c.cfg.DialIP, c.cfg.LANBindIP, c.log)
	mux.SetUDPHandler(relay.handleUDPFromHost)
	mux.SetLANHandler(relay.handleLANAnnounce)
	mux.SetRosterHandler(c.handleRoster)
	c.mu.Lock()
	if c.isClosing() {
		c.mu.Unlock()
		relay.close()
		_ = mux.Close()
		return
	}
	c.sess = sess
	c.tcp = tcpSess
	c.mux = mux
	c.relay = relay
	c.remoteAddr = acc.remoteString()
	c.state = StateConnected
	c.detail = ""
	c.needReplyCode = false
	via := "UDP"
	if acc.transport == "tcp" {
		c.transport = "TCP"
		via = "TCP-резерв (Simultaneous Open)"
	} else {
		c.transport = "UDP"
	}
	c.mu.Unlock()
	for _, p := range c.effectivePorts() {
		if relay.AddPort(uint16(p)) {
			c.log("Проброшен локальный порт 127.0.0.1:%d (TCP+UDP)", p)
		}
	}
	c.log("Подключено к сети (%s): хост %s", via, c.remoteAddr)

	select {
	case <-c.closeCh:
		return
	case <-mux.Done():
	}
	if c.isClosing() {
		return
	}
	kicked := false
	if sess != nil {
		kicked = sess.Kicked()
	}
	if kicked {
		c.mu.Lock()
		c.kicked = true
		c.mu.Unlock()
		c.log("Хост отключил вас (кик)")
		c.fail("Хост отключил вас (кик)")
	} else {
		c.log("Соединение потеряно")
		c.fail("Соединение потеряно")
	}
}

// handshakeOpts carries the handshake timeout and LAN-only invite diagnostics
// into handshake.
type handshakeOpts struct {
	timeout       time.Duration
	lanOnlyInvite bool
	lanLocalMatch bool
	lanTargets    string
}

// handshake performs UDP hole punching and the Hello/Challenge/Proof/Accept
// exchange.
//
// Schedule: 10 packets per second for the first 15 seconds; if the host
// announced a symmetric NAT, one extra packet per tick is sprayed over the
// predicted port range (Port2+Delta ± 50). If the host has no direct port (no
// UPnP) and no Challenge arrived within 4 seconds, NeedReplyCode is raised so
// the UI can show the player's reply code; for CGNAT hosts (invite.CGNAT) the
// two-way code exchange is forced and the reply code is shown immediately.
//
// For a LAN-only invite (host in local mode) that does not match any local
// subnet the handshake gives up after lanInviteFailFast with a clear error:
// such an invite can only work inside the host's own LAN.
func (c *Client) handshake(ctx context.Context, endpoints []stun.Endpoint, natInfo stun.NATInfo, opts handshakeOpts) (*acceptedSession, error) {
	conv, err := randomConv()
	if err != nil {
		return nil, errors.New("внутренняя ошибка: нет случайных данных")
	}
	clientPriv, err := crypto.GenerateX25519Key(nil)
	if err != nil {
		return nil, errors.New("внутренняя ошибка: не удалось создать ключ X25519")
	}
	var clientNonce [8]byte
	if err := crypto.FillRandom(clientNonce[:]); err != nil {
		return nil, errors.New("внутренняя ошибка: нет случайных данных")
	}
	hello := &Hello{
		Conv:        conv,
		RoomID:      c.invite.RoomID,
		ClientNonce: clientNonce,
		Username:    c.cfg.Login,
	}
	copy(hello.ClientPub[:], clientPriv.PublicKey().Bytes())
	helloRaw, err := hello.Marshal()
	if err != nil {
		return nil, errors.New("некорректный логин")
	}
	punch := stun.BuildPunch(stun.PktPunch, c.invite.RoomID, c.nonce)

	// Spray targets for a symmetric-NAT host: predicted ports around Port2+Delta.
	var spray []*net.UDPAddr
	if c.invite.Symmetric && c.invite.Port2 != 0 {
		used := make(map[string]bool, len(endpoints))
		for _, ep := range endpoints {
			if ep.Addr != nil {
				used[ep.Addr.String()] = true
			}
		}
		seenIP := make(map[string]bool)
		sprayPorts := stun.SprayPorts(int(c.invite.Port2), int(c.invite.Delta), stun.SprayRadius)
		for _, ep := range endpoints {
			if ep.Kind != stun.EndpointSTUN || ep.Addr == nil {
				continue
			}
			ip4 := ep.Addr.IP.To4()
			if ip4 == nil || seenIP[ip4.String()] {
				continue
			}
			seenIP[ip4.String()] = true
			for _, p := range sprayPorts {
				addr := &net.UDPAddr{IP: ip4, Port: p}
				if used[addr.String()] {
					continue
				}
				spray = append(spray, addr)
			}
		}
	}
	// Log the reconnect-port outcome early (the user may not be on the console
	// screen during an automatic reconnect).
	if c.wantPort > 0 {
		if local := c.udp.LocalAddr().(*net.UDPAddr).Port; local == c.wantPort {
			c.log("Локальный UDP-порт сохранён: %d — внешний маппинг для автопереподключения остаётся прежним", local)
		} else {
			c.log("Сохранённый локальный UDP-порт %d занять не удалось (%v) — выбран порт %d; внешний маппинг может измениться", c.wantPort, c.wantErr, local)
		}
	}

	// Addresses already covered by invite endpoints / spray; learned addresses
	// equal to them are not sent twice.
	knownTargets := make(map[string]bool, len(endpoints)+len(spray))
	for _, ep := range endpoints {
		if ep.Addr != nil {
			knownTargets[ep.Addr.String()] = true
		}
	}
	for _, a := range spray {
		knownTargets[a.String()] = true
	}
	learnedLogged := make(map[string]bool)
	learnedPairs := 0

	directPort := c.invite.DirectPort
	forceReply := !directPort && c.invite.CGNAT
	c.log("Пробитие NAT: целей %d, веер %d, directPort=%v, CGNAT=%v; серия 10 пакетов/с × %v", len(endpoints), len(spray), directPort, c.invite.CGNAT, punchBurstDuration)
	for _, ep := range endpoints {
		c.log("  цель [%s]: %s", ep.Kind, ep.Addr)
	}
	if len(spray) > 0 {
		c.log("  веерное пробитие (хост Symmetric NAT, Port1=%d, Port2=%d, delta=%d): веер ±%d по %d портам вокруг %d (от %s до %s)",
			c.invite.Port1, c.invite.Port2, c.invite.Delta, stun.SprayRadius, len(spray),
			stun.PredictNextPort(int(c.invite.Port2), int(c.invite.Delta)), spray[0], spray[len(spray)-1])
	}

	// CGNAT: forced two-way exchange — show the reply code right away.
	replyShown := false
	if forceReply {
		replyShown = true
		c.mu.Lock()
		c.needReplyCode = true
		code := c.hintCode
		c.mu.Unlock()
		if code != "" {
			c.log("Хост за CGNAT: принудительный двусторонний обмен кодами — ответный код показан сразу (%d символов)", len(code))
		} else {
			c.log("Хост за CGNAT: нужен ответный код, но STUN недоступен — создать код нельзя")
		}
	}

	var (
		proof             []byte
		keys              *HandshakeKeys
		expectedHostProof [32]byte
		handshakeID       [8]byte
		remote            *net.UDPAddr
	)
	sendTo := func(addr *net.UDPAddr) {
		_ = c.writeUDP(punch, addr)
		_ = c.writeUDP(helloRaw, addr)
	}
	sendDirect := func() int {
		n := 0
		for _, ep := range endpoints {
			if ep.Addr != nil {
				sendTo(ep.Addr)
				n++
			}
		}
		return n
	}

	start := time.Now()
	localPort := c.udp.LocalAddr().(*net.UDPAddr).Port
	replyAt := start.Add(replyCodeDelay)
	burstEnd := start.Add(punchBurstDuration)
	burstDone := false
	nextSecLog := start.Add(time.Second)
	directPairs, sprayPairs, proofSent := 0, 0, 0
	sprayIdx := 0

	ticker := time.NewTicker(punchInterval) // 10 ticks/s during the burst
	defer ticker.Stop()
	if opts.timeout <= 0 {
		opts.timeout = defaultHandshakeTimeout
	}
	deadline := time.NewTimer(opts.timeout)
	defer deadline.Stop()
	directPairs += sendDirect()

	perSecondLog := func(now time.Time) {
		c.log("Hole Punching [t=%2.0f с]: TX direct=%d пар PUNCH+HELLO, spray=%d, learned=%d, proof=%d (локальный порт %d) | RX всего=%d (STUN=%d, PUNCH=%d, CHALLENGE=%d, ACCEPT=%d, REJECT=%d, неизвестных=%d)",
			now.Sub(start).Seconds(), directPairs, sprayPairs, learnedPairs, proofSent, localPort,
			c.rxTotal.Load(), c.rxSTUN.Load(), c.rxPunch.Load(), c.rxChallenge.Load(), c.rxAccept.Load(), c.rxReject.Load(), c.rxUnknown.Load())
		// Exact current destinations and the local source port of the punch packets.
		targets := make([]string, 0, len(endpoints)+8)
		seen := make(map[string]bool, len(endpoints)+8)
		for _, ep := range endpoints {
			if ep.Addr != nil && !seen[ep.Addr.String()] {
				seen[ep.Addr.String()] = true
				targets = append(targets, "["+ep.Kind.String()+"] "+ep.Addr.String())
			}
		}
		for _, la := range c.learnedTargets() {
			if !seen[la.String()] {
				seen[la.String()] = true
				targets = append(targets, "[изучен] "+la.String())
			}
		}
		extra := ""
		if len(spray) > 0 {
			extra = fmt.Sprintf("; веерное пробитие ±%d: следующая цель %s (отправлено %d, прогноз %d)",
				stun.SprayRadius, spray[sprayIdx%len(spray)], sprayIdx, stun.PredictNextPort(int(c.invite.Port2), int(c.invite.Delta)))
		}
		c.log("  PUNCH+HELLO: локальный порт %d -> %s%s", localPort, strings.Join(targets, ", "), extra)
	}

	for {
		select {
		case <-c.closeCh:
			return nil, errors.New("отключено")
		case <-ctx.Done():
			return nil, errors.New("отменено")
		case <-deadline.C:
			elapsed := time.Since(start).Round(time.Second)
			rx := c.rxTotal.Load()
			stunRx, punchRx, chRx, accRx, rejRx, unkRx := c.rxSTUN.Load(), c.rxPunch.Load(), c.rxChallenge.Load(), c.rxAccept.Load(), c.rxReject.Load(), c.rxUnknown.Load()
			if proof == nil {
				var detail string
				switch {
				case rx == 0 && opts.lanOnlyInvite:
					detail = fmt.Sprintf("сеть не отвечает: 0 входящих UDP-пакетов за %v (LAN-адреса: %s; локальный порт %d) — приглашение создано в локальном режиме (LAN) или у хоста не определился внешний адрес по STUN, в приглашении только локальные адреса. Проверьте, что оба ПК в одной локальной сети и брандмауэр не блокирует runet.exe; для игры через интернет хост должен выключить «Локальный режим», проверить STUN и создать сеть заново", elapsed, opts.lanTargets, localPort)
				case rx == 0:
					detail = fmt.Sprintf("сеть не отвечает: 0 входящих UDP-пакетов за %v (локальный порт %d, отправлено %d пар PUNCH+HELLO, spray=%d) — входящий UDP блокируется (брандмауэр Windows / NAT / провайдер) или хосту недоступен ваш адрес", elapsed, localPort, directPairs, sprayPairs)
				case chRx == 0:
					detail = fmt.Sprintf("сеть не отвечает: входящие пакеты есть (%d: STUN=%d, PUNCH=%d, ACCEPT=%d, REJECT=%d, неизвестных=%d), но Challenge от хоста не получен — пакеты идут не от хоста / с другого порта", rx, stunRx, punchRx, accRx, rejRx, unkRx)
				default:
					detail = fmt.Sprintf("ошибка рукопожатия: Challenge получен (%d), но обработка не завершилась", chRx)
				}
				c.log("ТАЙМАУТ ПРОБИТИЯ: %s", detail)
				return nil, errors.New(detail)
			}
			detail := fmt.Sprintf("хост не подтвердил подключение: Challenge получен, но Accept не пришёл за %v (Proof отправлен %d раз, входящих пакетов %d) — ошибка рукопожатия/расшифровки или обратный путь закрыт", proofRetryTimeout, proofSent, rx)
			c.log("ТАЙМАУТ РУКОПОЖАТИЯ: %s", detail)
			return nil, errors.New("хост не подтвердил подключение: проверьте пароль и брандмауэр (подробности в логе)")
		case <-ticker.C:
			now := time.Now()
			if proof != nil {
				if remote != nil {
					_ = c.writeUDP(proof, remote)
					proofSent++
				}
				continue
			}
			// LAN-only invite from a foreign network: there is no public
			// endpoint and none of the LAN subnets match, so give up quickly
			// with an actionable error instead of waiting the full timeout.
			if opts.lanOnlyInvite && !opts.lanLocalMatch && c.rxTotal.Load() == 0 && now.Sub(start) >= lanInviteFailFast {
				c.log("ОТКАЗ (быстро, t=%.1f с): %s", now.Sub(start).Seconds(), errLANInviteWrongNetwork)
				return nil, errors.New(errLANInviteWrongNetwork)
			}
			// After the 15-second burst continue at a calm 2 packets/second.
			if !burstDone && !now.Before(burstEnd) {
				burstDone = true
				ticker.Reset(punchSlowInterval)
				c.log("Пробитие NAT: серия 15 с завершена, продолжаем в фоне (2 пакета/с)")
			}
			directPairs += sendDirect()
			if len(spray) > 0 && !burstDone {
				sendTo(spray[sprayIdx%len(spray)])
				sprayIdx++
				sprayPairs++
			}
			// Two-way punching: the host's reply code made it send PUNCH-ACK
			// packets from its real external mapping, which may differ from the
			// STUN port in the invite. Send PUNCH+HELLO to every learned source.
			for _, la := range c.learnedTargets() {
				if knownTargets[la.String()] {
					continue
				}
				sendTo(la)
				learnedPairs++
				if !learnedLogged[la.String()] {
					learnedLogged[la.String()] = true
					c.log("Изучен реальный адрес хоста %s (из входящего PUNCH/PUNCH-ACK, отличается от адреса в приглашении) — шлём PUNCH+HELLO туда", la)
				}
			}
			if !directPort && !replyShown && !now.Before(replyAt) {
				replyShown = true
				c.mu.Lock()
				c.needReplyCode = true
				code := c.hintCode
				c.mu.Unlock()
				if code != "" {
					c.log("Односторонний пробой не удался за 4 с — показан ответный код для хоста (%d символов)", len(code))
				} else {
					c.log("Односторонний пробой не удался за 4 с, но STUN недоступен: ответный код недоступен")
				}
			}
			if !now.Before(nextSecLog) {
				perSecondLog(now)
				nextSecLog = nextSecLog.Add(time.Second)
			}
		case msg := <-c.hsCh:
			raw := msg.raw
			if len(raw) < 6 {
				continue
			}
			switch raw[0] {
			case PktChallenge:
				if proof != nil {
					continue // already answering the first valid challenge
				}
				ch, err := UnmarshalChallenge(raw)
				if err != nil || ch.Conv != conv {
					c.log("RX CHALLENGE от %s отклонён: неверный формат/conv (%v)", msg.from, err)
					continue
				}
				// The challenge must be signed by the room identity from the
				// invite token; unsigned or foreign challenges are ignored.
				if !VerifyChallenge(c.invite.IdentityPub[:], helloRaw, raw) {
					c.log("RX CHALLENGE от %s отклонён: неверная подпись хоста (не тот хост или MITM)", msg.from)
					continue
				}
				shared, err := crypto.X25519Shared(clientPriv, ch.HostPub[:])
				if err != nil {
					c.log("RX CHALLENGE: ошибка X25519: %v", err)
					continue
				}
				passwordKey := crypto.DeriveArgon2id(c.cfg.Password, ch.Salt[:], ch.Argon)
				k, err := DeriveHandshakeKeys(shared, passwordKey, clientNonce[:], ch.ServerNonce[:])
				crypto.ZeroBytes(shared)
				crypto.ZeroBytes(passwordKey)
				if err != nil {
					return nil, errors.New("внутренняя ошибка криптографии")
				}
				keys = k
				th := TranscriptHash(helloRaw, raw)
				clientProof := ComputeClientProof(keys, th)
				expectedHostProof = ComputeHostProof(keys, th, clientProof)
				handshakeID = ch.HandshakeID
				remote = msg.from
				proof = (&Proof{Conv: conv, HandshakeID: handshakeID, Proof: clientProof}).Marshal()
				c.mu.Lock()
				c.needReplyCode = false
				c.mu.Unlock()
				c.setState(StateAuthenticating, "")
				c.log("Challenge получен от %s — отправляем Proof (серия 10 пакетов/с)", remote)
				_ = c.writeUDP(proof, remote)
				proofSent++
				// Waiting for Accept is bounded by a shorter timeout; Proof is
				// retransmitted at 10 packets/second (ticker = 100 ms).
				deadline.Reset(proofRetryTimeout)
				ticker.Reset(punchInterval)
			case PktReject:
				r, err := ParseReject(raw)
				if err != nil || r.Conv != conv {
					continue
				}
				if proof == nil {
					if r.HandshakeID != ([8]byte{}) {
						continue
					}
					c.log("REJECT от хоста (%s): %s", msg.from, RejectReasonText(r.Reason))
					return nil, errors.New(RejectReasonText(r.Reason))
				}
				if r.HandshakeID != handshakeID {
					continue
				}
				c.log("REJECT от хоста (%s): %s — ошибка рукопожатия/аутентификации", msg.from, RejectReasonText(r.Reason))
				return nil, errors.New(RejectReasonText(r.Reason))
			case PktAccept:
				if proof == nil {
					continue
				}
				a, err := ParseAccept(raw)
				if err != nil || a.Conv != conv || a.HandshakeID != handshakeID {
					continue
				}
				// Forged Accepts are ignored (the real one is retransmitted
				// in response to our repeated Proof).
				if !ProofsEqual(a.HostProof, expectedHostProof) {
					c.log("RX ACCEPT от %s отклонён: неверное подтверждение хоста (ошибка расшифровки/ключей)", msg.from)
					continue
				}
				c.log("ACCEPT получен от %s — рукопожатие завершено (UDP)", msg.from)
				return &acceptedSession{conv: conv, keys: keys, remote: msg.from, remoteStr: msg.from.String(), transport: "udp"}, nil
			}
		}
	}
}

func randomConv() (uint32, error) {
	for {
		b, err := crypto.RandomBytes(4)
		if err != nil {
			return 0, err
		}
		conv := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		if conv != 0 {
			return conv, nil
		}
	}
}

func (c *Client) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.udp.ReadFromUDP(buf)
		if err != nil {
			if c.isClosing() {
				return
			}
			c.log("UDP: ошибка чтения сокета: %v", err)
			continue
		}
		if n == 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if len(pkt) > 0 {
			c.logIncomingUDP(pkt, from)
		}
		switch pkt[0] {
		case stun.PktPunch:
			// The host is punching towards us; answer so it learns our mapping
			// and remember its real source address for our HELLO packets.
			if typ, room, nonce, ok := stun.ParsePunch(pkt); ok && typ == stun.PktPunch && room == c.invite.RoomID {
				c.notePunchSource(from)
				_, _ = c.udp.WriteToUDP(stun.BuildPunch(stun.PktPunchAck, room, nonce), from)
			}
		case stun.PktPunchAck:
			// Punch acknowledgement from the host (its reply code admitted us):
			// learn the host's actual external mapping towards us.
			if typ, room, _, ok := stun.ParsePunch(pkt); ok && typ == stun.PktPunchAck && room == c.invite.RoomID {
				c.notePunchSource(from)
			}
		case PktChallenge, PktAccept, PktReject:
			select {
			case c.hsCh <- hsPacket{from: from, raw: pkt}:
			default:
			}
		case PktData, PktKeepAlive, PktBye, PktKick:
			c.mu.RLock()
			sess := c.sess
			c.mu.RUnlock()
			if sess != nil {
				sess.HandleDatagram(pkt)
			}
		}
	}
}

// logIncomingUDP logs every inbound UDP packet during punching (and non-bulk
// packets after connecting) and updates the RX counters used in diagnostics.
func (c *Client) logIncomingUDP(pkt []byte, from *net.UDPAddr) {
	if len(pkt) == 0 {
		return
	}
	if pkt[0] == 0x00 {
		return // our own outgoing STUN request echoed back is not interesting
	}
	c.rxTotal.Add(1)
	switch pkt[0] {
	case 0x01:
		c.rxSTUN.Add(1)
	case stun.PktPunch, stun.PktPunchAck:
		c.rxPunch.Add(1)
	case PktChallenge:
		c.rxChallenge.Add(1)
	case PktAccept:
		c.rxAccept.Add(1)
	case PktReject:
		c.rxReject.Add(1)
	case PktData, PktKeepAlive, PktBye, PktKick:
		c.mu.RLock()
		connected := c.state == StateConnected
		c.mu.RUnlock()
		if connected {
			return // do not spam the log with KCP/AEAD bulk traffic after connecting
		}
	default:
		c.rxUnknown.Add(1)
	}
	c.log("RX UDP от %s: %d байт, класс=%s, тип=%s, заголовок=%s", from, len(pkt), PacketClass(pkt), PacketTypeName(pkt), PacketHeaderHex(pkt, 16))
}
