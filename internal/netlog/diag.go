package netlog

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackpal/gateway"

	"runet/internal/stun"
)

// FirewallStatus is the result of the Windows Firewall check for the current
// executable.
type FirewallStatus struct {
	Checked        bool
	Admin          bool
	AllowedPrivate bool
	AllowedPublic  bool
	Rules          []string
	AddAttempted   bool
	AddOutput      string
	Added          bool
	Warning        string
}

// Allowed reports whether inbound connections are allowed on both private and
// public profiles.
func (f FirewallStatus) Allowed() bool { return f.AllowedPrivate && f.AllowedPublic }

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("timeout after %v", timeout)
	}
	return string(out), err
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

func isAdmin() bool {
	_, err := runCmd(3*time.Second, "net", "session")
	return err == nil
}

// LogEnvironment writes OS/user info, all network interfaces with their local
// IP addresses and the default gateway(s) to the log.
func LogEnvironment(l *Logger) (gateways []net.IP) {
	if l == nil {
		return nil
	}
	exe, _ := os.Executable()
	l.Printf("ОС: %s %s, пользователь: %s, процесс: %s (PID %d)", runtime.GOOS, runtime.GOARCH, os.Getenv("USERNAME"), exe, os.Getpid())
	l.Printf("exe для правил брандмауэра: %s", exe)

	l.Printf("--- Сетевые интерфейсы ---")
	ifaces, err := net.Interfaces()
	if err != nil {
		l.Printf("Не удалось перечислить интерфейсы: %v", err)
	}
	for _, ifi := range ifaces {
		addrs, _ := ifi.Addrs()
		var v4, v6 []string
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ipn.IP.To4() != nil {
					v4 = append(v4, ipn.String())
				} else if ipn.IP.To16() != nil {
					v6 = append(v6, ipn.String())
				}
			}
		}
		state := "DOWN"
		if ifi.Flags&net.FlagUp != 0 {
			state = "UP"
		}
		l.Printf("Интерфейс %d %q: %s flags=[%s] mtu=%d mac=%s ipv4=[%s] ipv6=[%s]",
			ifi.Index, ifi.Name, state, ifi.Flags.String(), ifi.MTU, ifi.HardwareAddr, strings.Join(v4, ", "), strings.Join(v6, ", "))
	}

	l.Printf("--- Шлюз по умолчанию ---")
	gws, err := gateway.DiscoverGateways()
	if err != nil {
		l.Printf("Не удалось определить шлюз по умолчанию: %v", err)
	}
	for _, gw := range gws {
		l.Printf("Шлюз по умолчанию: %s", gw)
	}
	if len(gws) == 0 {
		l.Printf("Шлюз по умолчанию: не найден")
	}

	l.Printf("--- Маршрут по умолчанию (route print -4) ---")
	if out, err := runCmd(4*time.Second, "route", "print", "-4"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "0.0.0.0") {
				l.Printf("%s", strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return gws
}

func parseProfile(profile string) (private, public bool) {
	p := strings.ToLower(strings.TrimSpace(profile))
	if p == "" {
		return false, false
	}
	if strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyz") {
		if strings.Contains(p, "any") || strings.Contains(p, "private") {
			private = true
		}
		if strings.Contains(p, "any") || strings.Contains(p, "public") {
			public = true
		}
		return
	}
	if n, err := strconv.ParseUint(p, 10, 64); err == nil {
		if n == 0x7fffffff || n == 0x7fff { // Any
			return true, true
		}
		return n&2 != 0, n&4 != 0
	}
	return false, false
}

// queryFirewallRulesPS finds inbound allow rules for exePath using PowerShell
// (locale-independent property names), because netsh output is localized.
func queryFirewallRulesPS(l *Logger, exePath string) (rules []string, hasPrivate, hasPublic bool) {
	psExe, err := exec.LookPath("powershell.exe")
	if err != nil {
		l.Printf("PowerShell недоступен (%v) — проверка правил по программе пропущена", err)
		return nil, false, false
	}
	escaped := strings.ReplaceAll(exePath, "'", "''")
	script := "$ErrorActionPreference='SilentlyContinue'; $exe='" + escaped + "'; " +
		"Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | Where-Object { $_.Program -and ($_.Program -ieq $exe) } | " +
		"Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' } | " +
		"ForEach-Object { 'MCP2PFW|' + $_.DisplayName + '|' + $_.Profile }"
	out, err := runCmd(15*time.Second, psExe, "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		l.Printf("Проверка правил брандмауэра через PowerShell не удалась: %v (%s)", err, firstLine(out))
		return nil, false, false
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "MCP2PFW|") {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			continue
		}
		pr, pub := parseProfile(parts[2])
		rules = append(rules, fmt.Sprintf("%s [профили: %s]", parts[1], parts[2]))
		hasPrivate = hasPrivate || pr
		hasPublic = hasPublic || pub
	}
	return rules, hasPrivate, hasPublic
}

func firewallMissingText(st FirewallStatus) string {
	missing := "Private и Public"
	if st.AllowedPrivate && !st.AllowedPublic {
		missing = "Public (общедоступные сети)"
	} else if !st.AllowedPrivate && st.AllowedPublic {
		missing = "Private (частные сети)"
	}
	return missing
}

func firewallWarningText(abs string, st FirewallStatus, afterAdd bool) string {
	missing := firewallMissingText(st)
	name := filepath.Base(abs)
	if afterAdd && st.Admin {
		return fmt.Sprintf("Брандмауэр Windows: не удалось добавить разрешающее входящее правило для %s (%s). Разрешите приложение в брандмауэре вручную.", name, missing)
	}
	if st.Admin {
		return fmt.Sprintf("Брандмауэр Windows: нет разрешающего входящего правила для %s (%s). Разрешите приложение в брандмауэре или запустите %s от имени администратора.", name, missing, name)
	}
	return fmt.Sprintf("Брандмауэр Windows: нет разрешающего входящего правила для %s (%s), а без прав администратора добавить его автоматически нельзя. Входящие подключения могут блокироваться — разрешите приложение в брандмауэре или запустите %s от имени администратора.", name, missing, name)
}

// CheckFirewall inspects Windows Firewall rules for exePath without changing
// anything: it runs "netsh advfirewall firewall show rule" for our named rules
// and an exact per-program check via PowerShell (independent of OS language).
// Everything is written to the log; a clear Warning is set when the Private or
// Public profile lacks an inbound allow rule.
func CheckFirewall(l *Logger, exePath string) FirewallStatus {
	abs := exePath
	if abs == "" {
		abs, _ = os.Executable()
	}
	if a, err := filepath.Abs(abs); err == nil {
		abs = a
	}
	st := FirewallStatus{Checked: true, Admin: isAdmin()}
	l.Printf("--- Брандмауэр Windows ---")
	l.Printf("Права администратора: %v", st.Admin)

	// 1) netsh show rule for our named rules (as required for diagnostics).
	ruleName := fmt.Sprintf("RuNET (%s)", filepath.Base(abs))
	for _, nm := range []string{"runet", ruleName} {
		out, err := runCmd(5*time.Second, "netsh", "advfirewall", "firewall", "show", "rule", "name="+nm)
		trimmed := strings.TrimSpace(out)
		if len(trimmed) > 1200 {
			trimmed = trimmed[:1200] + "\n…"
		}
		if err == nil {
			l.Printf("netsh advfirewall firewall show rule name=%q (есть правило):\n%s", nm, trimmed)
		} else {
			l.Printf("netsh advfirewall firewall show rule name=%q: правило не найдено (%s)", nm, firstLine(trimmed))
		}
	}

	// 2) Exact per-program check via PowerShell (independent of OS language).
	st.Rules, st.AllowedPrivate, st.AllowedPublic = queryFirewallRulesPS(l, abs)
	l.Printf("Правила для %s: разрешающих входящих=%d, Private=%v, Public=%v", abs, len(st.Rules), st.AllowedPrivate, st.AllowedPublic)
	for _, r := range st.Rules {
		l.Printf("  правило: %s", r)
	}
	if st.AllowedPrivate && st.AllowedPublic {
		l.Printf("FIREWALL_OK: входящие подключения разрешены для Private и Public профилей")
		return st
	}
	st.Warning = firewallWarningText(abs, st, false)
	l.Printf("FIREWALL_WARNING: %s", st.Warning)
	return st
}

// EnsureFirewall checks whether Windows Firewall has allow rules for exePath
// on Private and Public profiles. If not, it tries to add such a rule
// automatically via netsh (requires administrator rights); otherwise it
// returns a clear Warning. Everything is written to the log.
func EnsureFirewall(l *Logger, exePath string) FirewallStatus {
	if exePath == "" {
		exePath, _ = os.Executable()
	}
	abs := exePath
	if a, err := filepath.Abs(abs); err == nil {
		abs = a
	}
	st := CheckFirewall(l, abs)
	if st.Allowed() {
		return st
	}

	// Try to add the rule automatically (works only with admin rights).
	ruleName := fmt.Sprintf("RuNET (%s)", filepath.Base(abs))
	st.AddAttempted = true
	out, addErr := runCmd(10*time.Second, "netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName, "dir=in", "action=allow", "program="+abs, "enable=yes", "profile=private,public")
	st.AddOutput = firstLine(out)
	l.Printf("Попытка добавить правило: netsh advfirewall firewall add rule name=%q dir=in action=allow program=%q enable=yes profile=private,public -> ошибка=%v, ответ=%q",
		ruleName, abs, addErr, st.AddOutput)
	if addErr == nil {
		rules, p, pub := queryFirewallRulesPS(l, abs)
		if len(rules) > 0 {
			st.Rules = rules
			st.AllowedPrivate = p
			st.AllowedPublic = pub
		} else {
			// netsh returned success: trust it.
			st.AllowedPrivate, st.AllowedPublic = true, true
		}
		if st.AllowedPrivate && st.AllowedPublic {
			st.Added = true
			st.Warning = ""
			l.Printf("FIREWALL_ADDED: разрешающее правило для %s успешно добавлено автоматически", abs)
			return st
		}
	}

	// Still not allowed: build a clear warning for UI and log.
	st.Warning = firewallWarningText(abs, st, true)
	l.Printf("FIREWALL_WARNING: %s", st.Warning)
	return st
}

// PrepareEnvironment logs the network environment and checks/ensures the
// firewall rule for exePath (empty exePath = current executable).
func PrepareEnvironment(l *Logger, exePath string) FirewallStatus {
	if exePath == "" {
		exePath, _ = os.Executable()
	}
	LogEnvironment(l)
	return EnsureFirewall(l, exePath)
}

// ClassifyCGNAT compares the router's WAN address (UPnP/NAT-PMP) with the
// STUN-observed external address. It returns cgnat=true with a human-readable
// reason when UPnP cannot give a directly reachable port.
func ClassifyCGNAT(routerIP, stunIP net.IP) (bool, string) {
	if routerIP != nil {
		if stun.IsCGNAT(routerIP) {
			return true, fmt.Sprintf("внешний IP роутера %s находится в диапазоне CGNAT 100.64.0.0/10", routerIP)
		}
		if !stun.IsPublicIPv4(routerIP) {
			return true, fmt.Sprintf("внешний IP роутера %s не является публичным (двойной NAT)", routerIP)
		}
		if stunIP != nil && !routerIP.Equal(stunIP) {
			return true, fmt.Sprintf("внешний IP роутера %s не совпадает с внешним IP по STUN %s (CGNAT/двойной NAT)", routerIP, stunIP)
		}
		return false, ""
	}
	if stunIP != nil {
		if stun.IsCGNAT(stunIP) {
			return true, fmt.Sprintf("внешний IP по STUN %s находится в диапазоне CGNAT 100.64.0.0/10", stunIP)
		}
		if !stun.IsPublicIPv4(stunIP) {
			return true, fmt.Sprintf("внешний IP по STUN %s не является публичным", stunIP)
		}
	}
	return false, ""
}
