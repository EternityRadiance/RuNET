package tunnel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// LAN server detection fallback: some virtual/tethering network adapters do
// not deliver multicast to additional sockets, so the UDP 224.0.2.60:4445
// capture loop may see nothing even though Minecraft "Open to LAN" is running.
// We therefore also look for TCP LISTEN sockets owned by Java processes
// (Minecraft's integrated server) and synthesize a standard LAN announcement
// for them, which is relayed exactly like a captured one.

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	afInet                   = 2
	tcpTableOwnerPidListener = 3
	mibTcpStateListen        = 2
	errorInsufficientBuffer  = 122
	tcpRowOwnerPidSize       = 24
	maxTcpListenerRows       = 4096
)

// localJavaListenPorts returns TCP ports in LISTEN state owned by java.exe or
// javaw.exe (Minecraft's "Open to LAN" integrated server listens on a random
// TCP port in the ephemeral range).
func localJavaListenPorts() []uint16 {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidListener, 0)
	if r != errorInsufficientBuffer || size == 0 {
		return nil
	}
	for attempt := 0; attempt < 3 && size > 0 && size < 4<<20; attempt++ {
		buf := make([]byte, size)
		r, _, _ = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidListener, 0)
		if r == errorInsufficientBuffer {
			continue
		}
		if r != 0 || len(buf) < 4 {
			return nil
		}
		n := int(binary.LittleEndian.Uint32(buf[0:4]))
		if n > maxTcpListenerRows {
			n = maxTcpListenerRows
		}
		javaCache := make(map[uint32]bool)
		seen := make(map[uint16]bool)
		var ports []uint16
		for i := 0; i < n; i++ {
			off := 4 + i*tcpRowOwnerPidSize
			if off+tcpRowOwnerPidSize > len(buf) {
				break
			}
			state := binary.LittleEndian.Uint32(buf[off : off+4])
			if state != mibTcpStateListen {
				continue
			}
			rawPort := binary.LittleEndian.Uint32(buf[off+8 : off+12])
			// dwLocalPort is in network byte order in the low 16 bits.
			port := uint16(rawPort>>8&0xFF) | uint16((rawPort&0xFF)<<8)
			pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
			if port < 1024 || port == lanDiscoveryPort || pid == 0 || seen[port] {
				continue
			}
			isJava, cached := javaCache[pid]
			if !cached {
				isJava = isJavaProcess(pid)
				javaCache[pid] = isJava
			}
			if !isJava {
				continue
			}
			seen[port] = true
			ports = append(ports, port)
		}
		return ports
	}
	return nil
}

const syntheticLANPrefix = "[MOTD]RuNET LAN[/MOTD]"

func syntheticLANAnnouncement(port uint16) []byte {
	return []byte(fmt.Sprintf("%s[AD]%d[/AD]", syntheticLANPrefix, port))
}

func isSyntheticLAN(data []byte) bool {
	return bytes.HasPrefix(data, []byte(syntheticLANPrefix))
}

// localServerDetectLoop periodically scans TCP LISTEN sockets of Java processes
// and announces newly opened Minecraft "Open to LAN" servers when no real
// multicast announcement for that port has been captured. This makes LAN
// discovery work even on adapters/VPNs that do not deliver multicast to our
// capture socket.
func (r *clientRelay) localServerDetectLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.closeCh:
			return
		case <-ticker.C:
			r.scanLocalServers()
		}
	}
}

func (r *clientRelay) scanLocalServers() {
	r.mu.Lock()
	if r.closed || r.noLAN || r.mux == nil {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	ports := localJavaListenPorts()
	active := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		active[p] = true
	}
	r.mu.Lock()
	if r.realPorts == nil {
		r.realPorts = make(map[uint16]time.Time)
	}
	if r.synthSent == nil {
		r.synthSent = make(map[uint16]bool)
	}
	// Forget ports whose listener has gone away so a later server on the same
	// port is detected again.
	for p := range r.realPorts {
		if !active[p] {
			delete(r.realPorts, p)
		}
	}
	for p := range r.synthSent {
		if !active[p] {
			delete(r.synthSent, p)
		}
	}
	todo := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if _, real := r.realPorts[p]; real {
			continue
		}
		todo = append(todo, p)
	}
	r.mu.Unlock()
	for _, p := range todo {
		r.sendSyntheticLAN(p)
	}
}

// sendSyntheticLAN relays a generated LAN announcement for a local Java
// (Minecraft) TCP server, unless a real multicast announcement is known.
func (r *clientRelay) sendSyntheticLAN(port uint16) {
	data := syntheticLANAnnouncement(port)
	r.mu.Lock()
	if r.closed || r.mux == nil {
		r.mu.Unlock()
		return
	}
	if r.exposed == nil {
		r.exposed = make(map[uint16]bool)
	}
	r.exposed[port] = true
	if r.synthSent == nil {
		r.synthSent = make(map[uint16]bool)
	}
	first := !r.synthSent[port]
	r.synthSent[port] = true
	mux := r.mux
	logf := r.logf
	r.mu.Unlock()
	if err := mux.SendLAN(data); err == nil && first && logf != nil {
		logf("LAN: обнаружен локальный TCP-сервер (Java/Minecraft) на порту %d — анонс отправлен хосту и остальным игрокам", port)
	}
}

// isJavaProcess reports whether pid belongs to java.exe or javaw.exe.
func isJavaProcess(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 520)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return false
	}
	base := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:size])))
	return base == "javaw.exe" || base == "java.exe"
}
