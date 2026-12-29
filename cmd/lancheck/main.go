// Command lancheck is a two-PC LAN verification helper for RuNET.
//
// On the host PC (direct LAN mode, no STUN, binds all interfaces):
//
//	lancheck host -server-port 0 -wait 60s -login Alice -password secret123
//
// It starts an embedded TCP echo server (the "Minecraft server"), starts the
// real tunnel Host and prints "INVITE=<token>" on stdout. When the player
// connects, echoes data and disconnects gracefully it prints "RESULT: HOST OK".
//
// On the player's PC:
//
//	lancheck client -invite <token> -login Alice -password secret123
//
// It starts the real tunnel Client, waits for the authenticated P2P session,
// checks PING/PONG, sends 1 MiB of random data through 127.0.0.1:<local port>
// to the host's echo server and verifies SHA-256.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"runet/internal/auth"
	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "host":
		code = runHost(os.Args[2:])
	case "client":
		code = runClient(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown role %q\n", os.Args[1])
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  lancheck host   [-server-port 0] [-udp-port 0] [-login Alice] [-password secret123] [-wait 60s]")
	fmt.Fprintln(os.Stderr, "  lancheck client -invite TOKEN -login Alice -password secret123 -port 25565 [-size 1048576] [-timeout 20s]")
}

func logf(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
	_ = os.Stdout.Sync()
}

func startEchoServer(port int) (int, func(), error) {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						if tc, ok := c.(*net.TCPConn); ok {
							_ = tc.CloseWrite()
						}
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }, nil
}

func runHost(args []string) int {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	serverPort := fs.Int("server-port", 0, "local TCP echo port (0 = random free port)")
	udpPort := fs.Int("udp-port", 0, "local UDP tunnel port (0 = random free port)")
	login := fs.String("login", "Alice", "test account login")
	password := fs.String("password", "secret123", "test account password")
	wait := fs.Duration("wait", 60*time.Second, "max total wait time")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	echoPort, stopEcho, err := startEchoServer(*serverPort)
	if err != nil {
		logf("RESULT: HOST FAIL (echo server: %v)", err)
		return 1
	}
	defer stopEcho()
	logf("ECHO_PORT=%d", echoPort)

	users, err := auth.AddUser(nil, *login, *password, time.Now())
	if err != nil {
		logf("RESULT: HOST FAIL (add user: %v)", err)
		return 1
	}
	_, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		logf("RESULT: HOST FAIL (%v)", err)
		return 1
	}
	host, err := tunnel.StartHost(tunnel.HostConfig{
		Login:        "Host",
		UDPPort:      *udpPort,
		LANOnly:      true, // direct LAN mode: no STUN, only local addresses
		IdentitySeed: seed,
		Users:        users,
		AllowedPorts: []int{echoPort},
		NoLANRelay:   true,
		IdleTimeout:  12 * time.Second,
	})
	if err != nil {
		logf("RESULT: HOST FAIL (start host: %v)", err)
		return 1
	}
	defer host.Close()
	logf("UDP_PORT=%d", host.UDPPort())
	var eps []string
	for _, ep := range host.Endpoints() {
		eps = append(eps, ep.Addr.String())
	}
	logf("ENDPOINTS=%s", strings.Join(eps, ","))
	logf("INVITE=%s", host.InviteToken())

	deadline := time.Now().Add(*wait)
	sawSession := false
	sessionGone := false
	var lastPing int
	for time.Now().Before(deadline) {
		sessions := host.Sessions()
		if !sawSession && len(sessions) > 0 {
			sawSession = true
			s := sessions[0]
			logf("SESSION login=%s ip=%s addr=%s connected_at=%s", s.Login, s.IP, s.Addr, s.ConnectedAt.Format(time.RFC3339))
		}
		if sawSession && len(sessions) == 1 && sessions[0].PingMs > 0 && sessions[0].PingMs != lastPing {
			lastPing = sessions[0].PingMs
			logf("PING host_sees_ms=%d login=%s", lastPing, sessions[0].Login)
		}
		if sawSession && len(sessions) == 0 {
			sessionGone = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	switch {
	case sawSession && sessionGone && lastPing > 0:
		logf("RESULT: HOST OK (authenticated player connected, ping measured, clean disconnect)")
		return 0
	case sawSession && sessionGone:
		logf("RESULT: HOST FAIL (player connected and disconnected, but no PING/PONG was measured)")
		return 1
	case sawSession:
		logf("RESULT: HOST FAIL (player connected but did not disconnect cleanly before timeout)")
		return 1
	default:
		logf("RESULT: HOST FAIL (no player connected within %v)", *wait)
		return 1
	}
}

func runClient(args []string) int {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	invite := fs.String("invite", "", "host invite token (MCP2P1....)")
	login := fs.String("login", "Alice", "account login")
	password := fs.String("password", "secret123", "account password")
	port := fs.Int("port", 25565, "game port to map locally (127.0.0.1:<port> -> host 127.0.0.1:<port>)")
	size := fs.Int("size", 1<<20, "echo payload size in bytes")
	timeout := fs.Duration("timeout", 20*time.Second, "connection timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*invite) == "" {
		logf("RESULT: CLIENT FAIL (missing -invite)")
		return 2
	}
	inv, err := stun.ParseInvite(*invite)
	if err != nil {
		logf("RESULT: CLIENT FAIL (bad invite: %v)", err)
		return 1
	}
	var eps []string
	for _, ep := range inv.Endpoints {
		eps = append(eps, fmt.Sprintf("[%s]%s", ep.Kind, ep.Addr))
	}
	logf("INVITE_ENDPOINTS=%s", strings.Join(eps, " "))

	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:           *invite,
		Login:            *login,
		Password:         *password,
		Ports:            []int{*port},
		NoLANRelay:       true,
		LANOnly:          true,
		HandshakeTimeout: *timeout,
		IdleTimeout:      12 * time.Second,
	})
	if err != nil {
		logf("RESULT: CLIENT FAIL (start client: %v)", err)
		return 1
	}

	deadline := time.Now().Add(*timeout + 3*time.Second)
	var st tunnel.ClientStatus
	lastState := tunnel.ClientState(-1)
	for time.Now().Before(deadline) {
		st = client.Status()
		if st.State != lastState {
			lastState = st.State
			logf("STATE %s%s", st.State.String(), detailSuffix(st.Detail))
		}
		if st.State == tunnel.StateConnected || st.State == tunnel.StateFailed {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.State != tunnel.StateConnected {
		_ = client.Close()
		if st.Detail == "" {
			st.Detail = "timeout"
		}
		logf("RESULT: CLIENT FAIL (%s)", st.Detail)
		return 1
	}
	logf("CONNECTED local_port=%d remote=%s", *port, st.RemoteAddr)
	if st.HintCode != "" {
		logf("HINT=%s", st.HintCode)
	}

	// Wait for PING/PONG on both ends.
	pingDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(pingDeadline) {
		st = client.Status()
		if st.PingMs > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	logf("PING client_sees_ms=%d", st.PingMs)

	// Echo payload through the local Minecraft port.
	payload := make([]byte, *size)
	if err := crypto.FillRandom(payload); err != nil {
		_ = client.Close()
		logf("RESULT: CLIENT FAIL (random: %v)", err)
		return 1
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", *port), 3*time.Second)
	if err != nil {
		_ = client.Close()
		logf("RESULT: CLIENT FAIL (dial local port: %v)", err)
		return 1
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	writeErr := make(chan error, 1)
	go func() {
		if _, err := conn.Write(payload); err != nil {
			writeErr <- err
			return
		}
		writeErr <- conn.(*net.TCPConn).CloseWrite()
	}()
	got, rerr := io.ReadAll(conn)
	_ = conn.Close()
	werr := <-writeErr
	elapsed := time.Since(start)
	if rerr != nil {
		_ = client.Close()
		logf("RESULT: CLIENT FAIL (echo read: %v after %d bytes)", rerr, len(got))
		return 1
	}
	if werr != nil {
		_ = client.Close()
		logf("RESULT: CLIENT FAIL (echo write: %v)", werr)
		return 1
	}
	if len(got) != len(payload) || sha256.Sum256(got) != sha256.Sum256(payload) {
		_ = client.Close()
		logf("RESULT: CLIENT FAIL (echo mismatch: got %d of %d bytes)", len(got), len(payload))
		return 1
	}
	logf("ECHO size=%d time=%v sha256=%x", len(payload), elapsed.Round(time.Millisecond), sha256.Sum256(got))
	st = client.Status()
	logf("TRAFFIC sent=%d recv=%d", st.BytesSent, st.BytesRecv)

	// Graceful disconnect so the host can verify the Bye handling.
	if err := client.Close(); err != nil {
		logf("RESULT: CLIENT FAIL (close: %v)", err)
		return 1
	}
	time.Sleep(300 * time.Millisecond)
	logf("RESULT: CLIENT OK")
	return 0
}

func detailSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}
