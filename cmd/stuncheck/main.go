// Command stuncheck is a console diagnostic utility for the current PC's
// network environment: it checks the Windows Firewall rule for runet.exe,
// queries all Russian STUN servers from one UDP socket (mapped address, RTT,
// NAT type, port comparison between stun.yandex.ru and stun.sipnet.ru), tries
// UPnP / NAT-PMP on the same local port, compares the router's WAN address
// with the STUN-observed address and reports whether the PC is behind CGNAT
// (where UPnP is useless and strictly two-way hole punching is required).
//
// Everything is also written to ./logs/net_YYYY-MM-DD_HH-MM-SS.log.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"runet/internal/netlog"
	"runet/internal/stun"
)

const (
	yandexServer = "stun.yandex.ru:3478"
	sipnetServer = "stun.sipnet.ru:3478"
)

func main() {
	fmt.Println("== RuNET: диагностика NAT / STUN / UPnP ==")

	logsDir := "logs"
	if env := os.Getenv("RUNET_LOG_DIR"); env != "" {
		logsDir = env
	} else if env := os.Getenv("MCP2P_LOG_DIR"); env != "" {
		logsDir = env
	}
	if abs, err := filepath.Abs(logsDir); err == nil {
		logsDir = abs
	}
	diag, err := netlog.New(logsDir)
	if err != nil {
		fmt.Println("Не удалось создать лог диагностики:", err)
		os.Exit(1)
	}
	defer diag.Close()
	logf := func(format string, args ...any) {
		fmt.Println("  " + fmt.Sprintf(format, args...))
		diag.Printf(format, args...)
	}
	fmt.Println("Лог диагностики:", diag.Path())

	// 1) Network environment: interfaces, IPs, gateway, default route.
	fmt.Println("\n--- Сетевое окружение ---")
	diag.Section("Сетевое окружение")
	gws := netlog.LogEnvironment(diag)
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		var list []string
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				list = append(list, ipn.String())
			}
		}
		fmt.Printf("  Интерфейс %q: IPv4=%v\n", ifi.Name, list)
	}
	if len(gws) == 0 {
		fmt.Println("  Шлюз по умолчанию: не найден")
	} else {
		for _, gw := range gws {
			fmt.Printf("  Шлюз по умолчанию: %s\n", gw)
		}
	}

	// 2) Windows Firewall for runet.exe next to the current directory.
	exeForFW := "runet.exe"
	if abs, err := filepath.Abs(exeForFW); err == nil {
		exeForFW = abs
	}
	if _, err := os.Stat(exeForFW); err != nil {
		exeForFW, _ = os.Executable()
	}
	fmt.Println("\n--- Брандмауэр Windows ---")
	diag.Section("Брандмауэр Windows")
	fw := netlog.CheckFirewall(diag, exeForFW)
	fmt.Printf("  Проверено приложение: %s\n", exeForFW)
	fmt.Printf("  Права администратора: %v; разрешающие входящие правила: Private=%v, Public=%v (найдено правил: %d)\n",
		fw.Admin, fw.AllowedPrivate, fw.AllowedPublic, len(fw.Rules))
	for _, r := range fw.Rules {
		fmt.Printf("    правило: %s\n", r)
	}
	if fw.Warning != "" {
		fmt.Println("  ПРЕДУПРЕЖДЕНИЕ:", fw.Warning)
	} else {
		fmt.Println("  FIREWALL_OK: входящие подключения разрешены для Private и Public профилей")
	}

	// 3) STUN from a single UDP socket (the same socket design as the app).
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	check(err)
	defer conn.Close()
	localAddr := conn.LocalAddr().(*net.UDPAddr)

	fmt.Printf("\n--- STUN (единый UDP-сокет %s) ---\n", localAddr)
	diag.Section("STUN")
	info, qerr := stun.QueryMulti(conn, stun.DefaultServers, 4*time.Second)
	diag.Printf("STUN: локальный сокет %s, опрошено серверов: %d", localAddr, len(info.Attempts))
	byServer := make(map[string]stun.ServerMapping, len(info.Attempts))
	for _, a := range info.Attempts {
		byServer[a.Server] = a
		if a.Mapped != nil {
			fmt.Printf("  %-24s OK    MappedAddress=%s  RTT=%v  LocalAddr=%s\n", a.Server, a.Mapped, a.RTT.Round(time.Millisecond), localAddr)
			diag.Printf("STUN %s: MappedAddress=%s, RTT=%v, LocalAddr=%s", a.Server, a.Mapped, a.RTT.Round(time.Millisecond), localAddr)
		} else {
			fmt.Printf("  %-24s НЕТ ОТВЕТА (%v)  LocalAddr=%s\n", a.Server, a.Err, localAddr)
			diag.Printf("STUN %s: нет ответа (%v), LocalAddr=%s", a.Server, a.Err, localAddr)
		}
	}
	fmt.Printf("  Ответило серверов: %d из %d\n", len(info.Results), len(stun.DefaultServers))
	if qerr != nil {
		fmt.Println("  STUN недоступен:", qerr)
		diag.Printf("STUN: не удалось определить внешний адрес: %v", qerr)
	}

	// Explicit port comparison between stun.yandex.ru and stun.sipnet.ru.
	yp, yok := byServer[yandexServer]
	sp, sok := byServer[sipnetServer]
	switch {
	case yok && sok && yp.Mapped != nil && sp.Mapped != nil:
		same := yp.Mapped.Port == sp.Mapped.Port
		verdict := "РАЗЛИЧАЮТСЯ (Symmetric NAT)"
		if same {
			verdict = "СОВПАДАЮТ (Cone NAT / endpoint-independent mapping)"
		}
		line := fmt.Sprintf("stun.yandex.ru -> %s; stun.sipnet.ru -> %s; порты %s", yp.Mapped, sp.Mapped, verdict)
		fmt.Println("  Сравнение:", line)
		diag.Printf("Сравнение портов: %s", line)
	case yok && yp.Mapped == nil:
		fmt.Println("  Сравнение: stun.yandex.ru не ответил — сравнить порты невозможно")
	case sok && sp.Mapped == nil:
		fmt.Println("  Сравнение: stun.sipnet.ru не ответил — сравнить порты невозможно")
	default:
		fmt.Println("  Сравнение: ответил только один из пары yandex/sipnet — порты сравнить невозможно")
	}

	// NAT type.
	switch info.Kind {
	case stun.NATCone:
		fmt.Printf("  Тип NAT: Cone (внешний порт %d одинаков для всех ответивших STUN-серверов)\n", info.Port1)
		diag.Printf("Тип NAT: Cone (внешний порт %d одинаков для всех STUN-серверов)", info.Port1)
	case stun.NATSymmetric:
		line := fmt.Sprintf("Тип NAT: Symmetric (Port1=%d, Port2=%d, delta=%d, прогноз следующего порта %d)",
			info.Port1, info.Port2, info.Delta, stun.PredictNextPort(info.Port2, info.Delta))
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	default:
		line := "Тип NAT: не определён (ответил меньше двух STUN-серверов)"
		if len(info.Results) == 1 {
			line = fmt.Sprintf("Тип NAT: не определён (ответил один STUN-сервер, внешний порт %d)", info.Port1)
		}
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	}

	// 4) UPnP / NAT-PMP on the same local port.
	fmt.Println("\n--- UPnP / NAT-PMP ---")
	diag.Section("UPnP / NAT-PMP")
	var routerIP net.IP
	pm, perr := stun.MapUDPPort(context.Background(), localAddr.Port, 2*time.Hour, logf)
	if perr != nil {
		fmt.Printf("  Проброс порта недоступен: %v\n", perr)
		diag.Printf("UPnP/NAT-PMP: недоступен (%v)", perr)
	} else {
		routerIP = pm.ExternalIP
		fmt.Printf("  Шлюз найден (%s): WAN IP роутера = %s, UDP %d -> %s:%d (снимаем проброс после проверки)\n",
			pm.Method, pm.ExternalIP, localAddr.Port, pm.ExternalIP, pm.ExternalPort)
		diag.Printf("UPnP/NAT-PMP: %s, WAN IP роутера = %s, UDP %d -> %s:%d", pm.Method, pm.ExternalIP, localAddr.Port, pm.ExternalIP, pm.ExternalPort)
		defer pm.Release()
	}

	// 5) CGNAT verdict.
	var stunIP net.IP
	if mapped := info.Mapped(); mapped != nil {
		stunIP = mapped.IP
	}
	fmt.Println("\n--- Итог: CGNAT / двойной NAT ---")
	diag.Section("Итог: CGNAT / двойной NAT")
	if stunIP != nil {
		line := fmt.Sprintf("Внешний IP по STUN: %s (публичный: %v, диапазон CGNAT 100.64.0.0/10: %v)",
			stunIP, stun.IsPublicIPv4(stunIP), stun.IsCGNAT(stunIP))
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	} else {
		fmt.Println("  Внешний IP по STUN: не определён")
		diag.Printf("Внешний IP по STUN: не определён")
	}
	if routerIP != nil {
		line := fmt.Sprintf("WAN IP роутера (UPnP/NAT-PMP): %s (публичный: %v, диапазон CGNAT: %v)",
			routerIP, stun.IsPublicIPv4(routerIP), stun.IsCGNAT(routerIP))
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	}
	cgnat, reason := netlog.ClassifyCGNAT(routerIP, stunIP)
	switch {
	case cgnat:
		line := fmt.Sprintf("CGNAT_DETECTED: UPnP бесполезен, нужен строго двусторонний Hole Punching (%s)", reason)
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	case routerIP != nil:
		line := fmt.Sprintf("CGNAT не обнаружен: WAN IP роутера %s совпадает с внешним IP по STUN", routerIP)
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	default:
		line := "UPnP/NAT-PMP недоступен: WAN IP роутера сравнить со STUN невозможно; " +
			"если внешний IP по STUN публичный, CGNAT по STUN не виден — проверьте WAN IP в веб-интерфейсе роутера"
		fmt.Println(" ", line)
		diag.Printf("%s", line)
	}

	if qerr != nil && len(info.Results) == 0 {
		diag.Printf("RESULT: STUN недоступен (нет ответов от российских STUN-серверов)")
		os.Exit(2)
	}
	diag.Printf("RESULT: диагностика завершена")
}

func check(err error) {
	if err != nil {
		fmt.Println("FATAL:", err)
		os.Exit(1)
	}
}
