// Command nettest is a console end-to-end check of the real network path on a
// single PC: Russian STUN discovery on the host and player sockets, a signed
// invite, the authenticated handshake, and a 1 MiB echo through the encrypted
// P2P tunnel. Run with: go run ./cmd/nettest
package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"runet/internal/auth"
	"runet/internal/crypto"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

func main() {
	fmt.Println("== RuNET real network end-to-end check (STUN + tunnel + echo) ==")
	failed := false
	fail := func(format string, args ...any) {
		failed = true
		fmt.Printf("  FAIL: "+format+"\n", args...)
	}
	ok := func(format string, args ...any) {
		fmt.Printf("  OK  : "+format+"\n", args...)
	}

	// 1. Local echo server acting as the game server. It listens on 127.0.0.2
	// so that the client-side relay can bind the same port number on 127.0.0.1
	// on this single PC.
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		fmt.Println("FATAL: echo listen:", err)
		os.Exit(1)
	}
	defer ln.Close()
	echoPort := ln.Addr().(*net.TCPAddr).Port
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
	fmt.Printf("Echo TCP server         : 127.0.0.2:%d (relayed on 127.0.0.1:%d)\n", echoPort, echoPort)

	// 2. Host with real STUN.
	_, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		fmt.Println("FATAL:", err)
		os.Exit(1)
	}
	users, err := auth.AddUser(nil, "Alice", "net-test-pass-1", time.Now())
	if err != nil {
		fmt.Println("FATAL:", err)
		os.Exit(1)
	}
	host, err := tunnel.StartHost(tunnel.HostConfig{
		Login:        "Host",
		UDPPort:      0,
		IdentitySeed: seed,
		Users:        users,
		AllowedPorts: []int{echoPort},
		DialIP:       net.IPv4(127, 0, 0, 2),
		STUNTimeout:  2 * time.Second,
		NoLANRelay:   true,
		Logf:         func(format string, args ...any) { fmt.Printf("  [host] "+format+"\n", args...) },
	})
	if err != nil {
		fmt.Println("FATAL: start host:", err)
		os.Exit(1)
	}
	defer host.Close()
	if res := host.STUNResult(); res != nil {
		ok("host STUN mapping: %s via %s (%v)", res.Mapped, res.Server, res.RTT.Round(time.Millisecond))
	} else {
		fail("host STUN failed: %v (LAN endpoints still usable)", host.STUNError())
	}
	fmt.Printf("Host endpoints:\n")
	for _, ep := range host.Endpoints() {
		fmt.Printf("  [%-6s] %s\n", ep.Kind, ep.Addr)
	}
	invite := host.InviteToken()
	fmt.Printf("Invite token            : %d chars\n", len(invite))
	if _, err := stun.ParseInvite(invite); err != nil {
		fmt.Println("FATAL: generated invite does not parse:", err)
		os.Exit(1)
	}

	// 3. Player: real STUN on its own socket + handshake.
	client, err := tunnel.StartClient(tunnel.ClientConfig{
		Invite:           invite,
		Login:            "Alice",
		Password:         "net-test-pass-1",
		Ports:            []int{echoPort},
		NoLANRelay:       true,
		STUNTimeout:      2 * time.Second,
		HandshakeTimeout: 20 * time.Second,
		Logf:             func(format string, args ...any) { fmt.Printf("  [player] "+format+"\n", args...) },
	})
	if err != nil {
		fmt.Println("FATAL: start client:", err)
		os.Exit(1)
	}
	defer client.Close()

	deadline := time.Now().Add(22 * time.Second)
	var st tunnel.ClientStatus
	var hintSeen string
	for time.Now().Before(deadline) {
		st = client.Status()
		if st.HintCode != "" && hintSeen == "" {
			hintSeen = st.HintCode
			ok("player STUN mapping: %s, hint code issued (%d chars)", st.STUNMapped, len(st.HintCode))
			if err := host.AddPunchHint(st.HintCode); err != nil {
				fail("host rejected player hint code: %v", err)
			} else {
				ok("host accepted player hint code and is punching towards the player (strict-NAT path)")
			}
		}
		if st.State == tunnel.StateConnected || st.State == tunnel.StateFailed {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.State != tunnel.StateConnected {
		fail("client did not connect: state=%v detail=%q", st.State, st.Detail)
		fmt.Println("RESULT: FAILED")
		os.Exit(1)
	}
	ok("player connected: remote=%s, local relay on 127.0.0.1:%d", st.RemoteAddr, echoPort)

	// 4. Wait for host-side view and ping.
	for i := 0; i < 60; i++ {
		if s := host.Sessions(); len(s) == 1 && s[0].PingMs > 0 && client.Status().PingMs > 0 {
			ok("host session: login=%s ip=%s ping=%d ms, player ping=%d ms", s[0].Login, s[0].IP, s[0].PingMs, client.Status().PingMs)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s := host.Sessions(); len(s) != 1 {
		fail("host sessions = %d, want 1", len(s))
	}

	// 5. Echo 1 MiB through the tunnel.
	payload := make([]byte, 1<<20)
	if err := crypto.FillRandom(payload); err != nil {
		fmt.Println("FATAL:", err)
		os.Exit(1)
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", echoPort), 3*time.Second)
	if err != nil {
		fmt.Println("FATAL: dial local relay port:", err)
		os.Exit(1)
	}
	conn.SetDeadline(time.Now().Add(25 * time.Second))
	writeErr := make(chan error, 1)
	go func() {
		if _, err := conn.Write(payload); err != nil {
			writeErr <- err
			return
		}
		writeErr <- conn.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(conn)
	conn.Close()
	if err != nil {
		fail("echo read: %v", err)
	} else if werr := <-writeErr; werr != nil {
		fail("echo write: %v", werr)
	} else if sha256.Sum256(got) != sha256.Sum256(payload) {
		fail("echo data corrupted: got %d bytes, want %d", len(got), len(payload))
	} else {
		ok("1 MiB echoed through the encrypted P2P tunnel in %v (SHA-256 match)", time.Since(start).Round(time.Millisecond))
	}
	stAfter := client.Status()
	ok("tunnel wire traffic on the player: sent=%d bytes, received=%d bytes", stAfter.BytesSent, stAfter.BytesRecv)

	fmt.Println("\nRESULT: PASSED")
	if failed {
		fmt.Println("RESULT: FAILED")
		os.Exit(1)
	}
}
