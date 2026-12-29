package ui

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"runet/internal/auth"
	"runet/internal/crypto"
	"runet/internal/netlog"
	"runet/internal/stun"
	"runet/internal/tunnel"
)

// Text colours tuned for the dark theme.
const (
	redColor      = uint32(0x007171F8) // RGB(248,113,113)
	greenColor    = uint32(0x0080DE4A) // RGB(74,222,128)
	blueColor     = uint32(0x00FAA560) // RGB(96,165,250)
	grayColor     = uint32(0x00AFA39C) // RGB(156,163,175)
	hintGrayColor = uint32(0x00A1938B) // RGB(139,147,161)
	warnColor     = uint32(0x0024BFFB) // RGB(251,191,36)

	// autoReconnectTimeout is the handshake timeout of one automatic reconnect
	// attempt (the host punches saved reply-code addresses every second, so a
	// shorter cycle reconnects much faster than the 120 s manual timeout).
	autoReconnectTimeout = 20 * time.Second
	// autoRetryDelay is the pause between failed automatic reconnect attempts.
	autoRetryDelay = 2 * time.Second
)

func isActiveClientState(s tunnel.ClientState) bool {
	switch s {
	case tunnel.StateSTUN, tunnel.StatePunching, tunnel.StateAuthenticating, tunnel.StateConnected:
		return true
	}
	return false
}

// logf appends a timestamped line to the in-app console buffer. It is safe to
// call from any goroutine (tunnel callbacks, UI thread).
func (a *application) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	a.logMu.Lock()
	a.logLines = append(a.logLines, line)
	if len(a.logLines) > 300 {
		a.logLines = append([]string(nil), a.logLines[len(a.logLines)-300:]...)
	}
	a.logDirty = true
	a.logMu.Unlock()
}

// logBoth writes a line to the in-app console and, if a diagnostic log is
// open, to that file as well (used for persistent-connection milestones).
func (a *application) logBoth(format string, args ...any) {
	a.logf(format, args...)
	if a.diag != nil {
		a.diag.Printf(format, args...)
	}
}

// newDiag creates a fresh diagnostic log file in ./logs for a new host/client
// attempt (after closing the previous one and logging its full path to the
// in-app console). Returns nil if the log file cannot be created.
func (a *application) newDiag(what string) *netlog.Logger {
	a.closeDiag()
	l, err := netlog.NewDefault()
	if err != nil {
		a.logf("Диагностический лог недоступен: %v", err)
		return nil
	}
	a.diag = l
	l.Printf("Попытка: %s (пользователь %s)", what, a.profileLogin)
	a.logf("Диагностический лог: %s", l.Path())
	return l
}

// closeDiag closes the current diagnostic log (nil-safe, idempotent).
func (a *application) closeDiag() {
	if a.diag != nil {
		_ = a.diag.Close()
		a.diag = nil
	}
}

// closeClient stops the current tunnel client and closes its diagnostic log.
func (a *application) closeClient() {
	if a.client != nil {
		_ = a.client.Close()
		a.client = nil
	}
	a.closeDiag()
}

// openLogsFolder opens the ./logs directory (next to runet.exe) in Windows
// Explorer, creating it if it does not exist yet.
func (a *application) openLogsFolder() {
	dir, err := netlog.DefaultLogsDir()
	if err != nil {
		messageBox(a.hwnd, appTitle, "Не удалось открыть папку логов:\n"+err.Error(), mbOK|mbIconWarning)
		a.logf("Не удалось открыть папку логов: %v", err)
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		messageBox(a.hwnd, appTitle, "Не удалось открыть папку логов:\n"+err.Error(), mbOK|mbIconWarning)
		return
	}
	if err := exec.Command("explorer.exe", dir).Start(); err != nil {
		messageBox(a.hwnd, appTitle, "Не удалось открыть папку логов:\n"+err.Error(), mbOK|mbIconWarning)
		a.logf("Не удалось открыть папку логов %s: %v", dir, err)
		return
	}
	a.logf("Открыта папка логов: %s", dir)
}

// firewallShort returns a compact UI warning for Windows Firewall, or "".
func firewallShort(st netlog.FirewallStatus) string {
	if !st.Checked || st.Warning == "" {
		return ""
	}
	return "⚠ Брандмауэр Windows: входящие могут блокироваться (подробности в логе)"
}

// ---------------------------------------------------------------------------
// Persistent links (saved host room and saved client connection)
// ---------------------------------------------------------------------------

func cloneHostLink(l crypto.HostLink) crypto.HostLink {
	l.RoomID = append([]byte(nil), l.RoomID...)
	l.Admitted = append([]crypto.AdmittedLink(nil), l.Admitted...)
	return l
}

func sameAdmitted(a, b []crypto.AdmittedLink) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Login != b[i].Login || a[i].ReplyCode != b[i].ReplyCode {
			return false
		}
	}
	return true
}

func hostLinkToHints(links []crypto.AdmittedLink) []tunnel.AdmittedHint {
	out := make([]tunnel.AdmittedHint, 0, len(links))
	for _, l := range links {
		if l.ReplyCode != "" {
			out = append(out, tunnel.AdmittedHint{Login: l.Login, Code: l.ReplyCode})
		}
	}
	return out
}

func admittedToConfig(hints []tunnel.AdmittedHint) []crypto.AdmittedLink {
	out := make([]crypto.AdmittedLink, 0, len(hints))
	for _, h := range hints {
		out = append(out, crypto.AdmittedLink{Login: h.Login, ReplyCode: h.Code})
	}
	return out
}

// saveHostLink persists the current saved host room into config.dat.
func (a *application) saveHostLink() {
	link := cloneHostLink(a.hostLink)
	if err := a.store.Update(func(c *crypto.AppConfig) error {
		c.HostLink = link
		return nil
	}); err != nil {
		a.logf("Не удалось сохранить состояние хоста: %v", err)
	}
}

// saveClientLink persists the saved client connection into config.dat.
func (a *application) saveClientLink() {
	link := a.clientLink
	if err := a.store.Update(func(c *crypto.AppConfig) error {
		c.ClientLink = link
		return nil
	}); err != nil {
		a.logf("Не удалось сохранить подключение: %v", err)
	}
}

// clearHostAuto turns off auto-start of the host room (without forgetting the
// saved room, port and admitted reply codes).
func (a *application) clearHostAuto() {
	if !a.hostLink.AutoStart {
		return
	}
	a.hostLink.AutoStart = false
	a.saveHostLink()
}

// clearClientAuto pauses automatic reconnect of the saved client link.
func (a *application) clearClientAuto() {
	if !a.clientLink.AutoReconnect {
		return
	}
	a.clientLink.AutoReconnect = false
	a.saveClientLink()
}

// syncHostAdmitted copies newly remembered reply codes from the running host
// into config.dat (the host links a code with a login once that player
// connects). Called from the UI timer while the host screen is active.
func (a *application) syncHostAdmitted() {
	if a.host == nil {
		return
	}
	cur := admittedToConfig(a.host.AdmittedHints())
	if sameAdmitted(cur, a.hostLink.Admitted) {
		return
	}
	a.hostLink.Admitted = cur
	a.saveHostLink()
	a.logBoth("Ответные коды друзей сохранены: %d — после обрыва или перезапуска хост сам пробит их адреса, повторный код не нужен", len(cur))
}

// resumeSavedLinks restores the persistent role after login: either the host
// room (if the network was running when the app was closed) or the saved
// client connection (automatic reconnect). Only one role is resumed.
func (a *application) resumeSavedLinks() {
	if !a.loggedIn || a.screen != scrChoice {
		return
	}
	if a.hostLink.AutoStart && len(a.hostLink.RoomID) == 8 {
		a.logf("Автозапуск сохранённой сети (хост): комната, порт и ответные коды друзей восстанавливаются…")
		a.startHost()
		return
	}
	if a.clientLink.AutoReconnect && a.clientLink.Invite != "" {
		a.beginAutoReconnect(false)
	}
}

// flushConsole updates the console edit when new log lines are available and
// keeps the caret at the end. Called from the UI timer.
func (a *application) flushConsole() {
	if !a.consoleVisible || a.edConsole == 0 {
		return
	}
	a.logMu.Lock()
	if !a.logDirty {
		a.logMu.Unlock()
		return
	}
	text := strings.Join(a.logLines, "\r\n")
	a.logDirty = false
	a.logMu.Unlock()
	a.setTextForce(a.edConsole, text)
	call(procSendMessageW, a.edConsole, emSetSel, 0x7FFFFFFF, 0x7FFFFFFF)
	call(procSendMessageW, a.edConsole, emScrollCaret, 0, 0)
}

// applyConsole shows or hides the in-app console and resizes the window.
func (a *application) applyConsole(show bool) {
	if a.edConsole == 0 {
		return
	}
	a.consoleVisible = show
	v := uintptr(swHide)
	if show {
		v = swShow
	}
	call(procShowWindow, a.edConsole, v)
	a.resizeMainForConsole(show)
	if show {
		a.flushConsole()
	}
}

func (a *application) resizeMainForConsole(show bool) {
	if a.hwnd == 0 {
		return
	}
	logicalH := logicalClientH
	if show {
		logicalH += consoleExtraH
	}
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	rc := rect{0, 0, a.sx(logicalClientW), a.sy(logicalH)}
	call(procAdjustWindowRectEx, uip(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
	outerW := int(rc.Right - rc.Left)
	outerH := int(rc.Bottom - rc.Top)
	var wr, work rect
	call(procGetWindowRect, a.hwnd, uip(unsafe.Pointer(&wr)))
	x, y := int(wr.Left), int(wr.Top)
	if call(procSystemParametersInfoW, spiGetWorkArea, 0, uip(unsafe.Pointer(&work)), 0) != 0 {
		if y+outerH > int(work.Bottom) {
			y = int(work.Bottom) - outerH
		}
		if y < int(work.Top) {
			y = int(work.Top)
		}
		if x+outerW > int(work.Right) {
			x = int(work.Right) - outerW
		}
		if x < int(work.Left) {
			x = int(work.Left)
		}
	}
	call(procSetWindowPos, a.hwnd, 0, uintptr(x), uintptr(y), uintptr(outerW), uintptr(outerH), swpNoZOrder|swpNoActivate)
	call(procInvalidateRect, a.hwnd, 0, 1)
}

// loadFromConfig fills the UI from config.dat and decides whether the login
// screen is skipped ("Запомнить меня").
func (a *application) loadFromConfig() {
	cfg := a.store.Snapshot()
	a.accessUsers = append([]crypto.UserRecord(nil), cfg.AccessList...)
	a.extraPorts = append([]int(nil), cfg.Settings.ExtraPorts...)
	a.lanOnly = cfg.Settings.LANOnly
	a.hostLink = cloneHostLink(cfg.HostLink)
	a.clientLink = cfg.ClientLink
	a.refreshPortsLabel()
	a.refreshAccessInfo()
	a.setTextForce(a.edLogin, cfg.Profile.Login)
	a.setTextForce(a.edPassword, "")

	if cfg.Profile.Remember && cfg.Profile.Login != "" && cfg.Profile.Password != "" {
		// "Запомнить меня": skip the login screen and open the main screen.
		a.profileLogin = cfg.Profile.Login
		a.profilePassword = cfg.Profile.Password
		a.loggedIn = true
		a.setChecked(a.chkRemember, true)
		a.setTextForce(a.edLogin, cfg.Profile.Login)
		a.setTextForce(a.edPassword, cfg.Profile.Password)
		a.applyScreen(scrChoice)
		a.setChecked(a.chkConsole, cfg.Settings.ShowConsole)
		a.applyConsole(cfg.Settings.ShowConsole)
		a.logf("Вход выполнен автоматически (Запомнить меня): %s", cfg.Profile.Login)
		a.resumeSavedLinks()
		return
	}
	a.loggedIn = false
	a.setChecked(a.chkRemember, false)
	a.applyScreen(scrLogin)
	a.setChecked(a.chkConsole, cfg.Settings.ShowConsole)
	a.applyConsole(cfg.Settings.ShowConsole)
	a.logf("RuNET готов к работе")
}

// applyScreen shows the controls of exactly one screen and positions the
// shared member list for the host/member layouts.
func (a *application) applyScreen(s screenID) {
	a.screen = s
	login := s == scrLogin
	a.paneShow(a.loginCtrls, login)
	a.paneShow(a.headerCtrls, !login)
	a.paneShow(a.choiceCtrls, s == scrChoice)
	// "Вернуться в сохранённую сеть" is shown on the choice screen once a
	// successful connection has been saved (invite stored in config.dat).
	a.paneShow([]uintptr{a.btnResume}, s == scrChoice && a.clientLink.Invite != "")
	a.paneShow(a.hostCtrls, s == scrHost)
	a.paneShow(a.hostFriendCtrls, false)
	a.friendRowShown = false
	a.paneShow(a.replyCtrls, false)
	a.replyShown = false
	a.paneShow(a.joinCtrls, s == scrJoin)
	a.paneShow([]uintptr{a.lblMembersCaption, a.lvMembers, a.btnLeave}, s == scrMember || s == scrHost)
	a.paneShow(a.footerCtrls, s != scrLogin)

	switch s {
	case scrHost:
		a.setColorIfChanged(a.lblConnType, grayColor)
		a.setText(a.lblConnType, "Проверка сети…")
		a.moveCtrl(a.lblMembersCaption, 16, 162, 200, 16)
		a.moveCtrl(a.lvMembers, 16, 178, 388, 220)
		a.moveCtrl(a.btnLeave, 244, 408, 160, 30)
		a.setText(a.btnLeave, "Отключить сеть")
		a.setTextForce(a.edFriendCode, "")
	case scrMember:
		a.moveCtrl(a.lblMembersCaption, 16, 74, 200, 16)
		a.moveCtrl(a.lvMembers, 16, 92, 388, 306)
		a.moveCtrl(a.btnLeave, 244, 408, 160, 30)
		a.setText(a.btnLeave, "Отключиться")
	}
	if s != scrHost && s != scrMember {
		a.membersSig = ""
		a.memberConvs = nil
		a.lvSetRows(a.lvMembers, nil)
	}
	switch s {
	case scrLogin:
		a.setFocus(a.edLogin)
	case scrChoice:
		a.setFocus(a.btnCreate)
	case scrJoin:
		a.setFocus(a.edJoinInvite)
	}
	a.updateHeader()
	a.updateControlStates()
	call(procInvalidateRect, a.hwnd, 0, 1)
}

// setHostFriendRow shows or hides the "Код от друга" row and shifts the member
// list accordingly.
func (a *application) setHostFriendRow(show bool) {
	if a.friendRowShown == show {
		return
	}
	a.friendRowShown = show
	a.paneShow(a.hostFriendCtrls, show)
	if show {
		a.moveCtrl(a.lblMembersCaption, 16, 192, 200, 16)
		a.moveCtrl(a.lvMembers, 16, 208, 388, 162)
	} else {
		a.moveCtrl(a.lblMembersCaption, 16, 162, 200, 16)
		a.moveCtrl(a.lvMembers, 16, 178, 388, 192)
	}
}

func (a *application) setScreen(s screenID) {
	if a.screen == s {
		return
	}
	a.applyScreen(s)
}

func (a *application) updateHeader() {
	if !a.loggedIn || a.screen == scrLogin {
		return
	}
	a.setText(a.lblUser, "В сети: "+a.profileLogin)
	text, color := "● Офлайн", grayColor
	switch {
	case a.screen == scrHost && a.hostStarting:
		text, color = "● Создание сети…", blueColor
	case a.screen == scrHost && a.host != nil:
		text, color = "● Онлайн", greenColor
		if a.host.STUNResult() == nil && !a.host.DirectPort() && a.host.STUNError() != nil {
			text, color = "● Онлайн (только LAN)", warnColor
		}
	case a.clientAuto && a.screen == scrJoin:
		text, color = "● Переподключение…", blueColor
	case a.client != nil:
		switch a.client.Status().State {
		case tunnel.StateConnected:
			text, color = "● Онлайн", greenColor
		case tunnel.StateFailed:
			text, color = "● Офлайн", grayColor
		default:
			text, color = "● Подключение…", blueColor
		}
	}
	a.setColorIfChanged(a.lblStatus, color)
	a.setText(a.lblStatus, text)
}

func (a *application) setJoinDetail(text string, color uint32) {
	a.setColorIfChanged(a.lblJoinDetail, color)
	a.setText(a.lblJoinDetail, text)
}

func (a *application) setChoiceMsg(text string, isErr bool) {
	if isErr {
		a.setColorIfChanged(a.lblChoiceMsg, redColor)
	} else {
		a.setColorIfChanged(a.lblChoiceMsg, grayColor)
	}
	a.setText(a.lblChoiceMsg, text)
}

func (a *application) updateControlStates() {
	switch a.screen {
	case scrLogin:
		a.enable(a.btnLogin, true)
	case scrChoice:
		a.enable(a.btnCreate, true)
		a.enable(a.btnJoin, true)
	case scrHost:
		starting := a.hostStarting
		running := a.host != nil
		direct := running && a.host.DirectPort()
		a.enable(a.btnCopyInvite, running)
		a.enable(a.btnAccess, !starting)
		a.enable(a.lvMembers, running)
		a.enable(a.btnKick, running)
		a.enable(a.btnLeave, !starting)
		a.enable(a.edFriendCode, !starting && running && !direct && a.friendRowShown)
		a.enable(a.btnAdmit, !starting && running && !direct && a.friendRowShown)
	case scrJoin:
		active := a.clientAuto // includes the pause between automatic retries
		if a.client != nil {
			active = active || isActiveClientState(a.client.Status().State)
		}
		a.enable(a.edJoinInvite, !active)
		a.enable(a.btnJoinPaste, !active)
		a.enable(a.btnJoinConnect, !active)
		a.enable(a.btnJoinBack, true)
		a.enable(a.btnCopyReply, a.replyShown)
		if active {
			a.setText(a.btnJoinBack, "Отмена")
		} else {
			a.setText(a.btnJoinBack, "Назад")
		}
	case scrMember:
		a.enable(a.btnLeave, true)
	}
	a.enable(a.btnAddPort, !(a.screen == scrHost && a.hostStarting))
}

// ---------------------------------------------------------------------------
// Login / logout
// ---------------------------------------------------------------------------

func (a *application) doLogin() {
	login := strings.TrimSpace(a.getText(a.edLogin))
	password := a.getText(a.edPassword)
	if err := auth.ValidateUsername(login); err != nil {
		a.setText(a.lblLoginErr, "Логин: латинские буквы, цифры, «_», «-», «.» (до 32 символов)")
		return
	}
	if err := auth.ValidatePassword(password); err != nil {
		a.setText(a.lblLoginErr, "Пароль должен содержать от 4 до 128 символов")
		return
	}
	a.profileLogin = login
	a.profilePassword = password
	a.loggedIn = true
	remember := a.checked(a.chkRemember)
	err := a.store.Update(func(c *crypto.AppConfig) error {
		c.Profile.Login = login
		c.Profile.Remember = remember
		if remember {
			c.Profile.Password = password
		} else {
			c.Profile.Password = ""
		}
		return nil
	})
	if err != nil {
		a.setText(a.lblLoginErr, "Не удалось сохранить настройки: "+err.Error())
		return
	}
	a.setText(a.lblLoginErr, "")
	a.setText(a.lblChoiceMsg, "")
	a.applyScreen(scrChoice)
	if remember {
		a.logf("Вход выполнен: %s (Запомнить меня — вход при следующем запуске будет пропущен)", login)
	} else {
		a.logf("Вход выполнен: %s", login)
	}
	a.resumeSavedLinks()
}

func (a *application) cancelHostStart() {
	if !a.hostStarting {
		return
	}
	ch := a.hostResultCh
	a.hostStarting = false
	a.hostRestart = false
	a.hostResultCh = nil
	go func() {
		res := <-ch
		if res.host != nil {
			_ = res.host.Close()
		}
		if res.diag != nil {
			_ = res.diag.Close()
		}
	}()
}

func (a *application) doLogout() {
	a.cancelHostStart()
	a.syncHostAdmitted()
	if a.host != nil {
		_ = a.host.Close()
		a.host = nil
	}
	a.closeDiag()
	a.closeClient()
	// Explicit logout: nothing auto-starts when logging in again, but the saved
	// room (invite), reply codes and client link are kept for manual resume.
	a.clearHostAuto()
	a.clearClientAuto()
	a.clientAuto = false
	a.autoWaiting = false
	a.autoAttempt = 0
	lastLogin := a.profileLogin
	a.logf("Выход из аккаунта: %s", lastLogin)
	a.loggedIn = false
	a.profilePassword = ""
	a.profileLogin = ""
	_ = a.store.Update(func(c *crypto.AppConfig) error {
		c.Profile.Remember = false
		c.Profile.Password = ""
		if lastLogin != "" {
			c.Profile.Login = lastLogin
		}
		return nil
	})
	a.setChecked(a.chkRemember, false)
	a.setTextForce(a.edLogin, lastLogin)
	a.setTextForce(a.edPassword, "")
	a.setText(a.lblLoginErr, "")
	a.setText(a.lblChoiceMsg, "")
	a.applyScreen(scrLogin)
}

// ---------------------------------------------------------------------------
// Host: create / stop network
// ---------------------------------------------------------------------------

// applyLanModeChange applies a changed "Локальный режим (LAN)" setting
// immediately, without restarting the application: a running (or still
// starting) host network is recreated with the new mode, so the host window
// updates its invite, connection indicator and warnings right away.
func (a *application) applyLanModeChange() {
	if a.hostStarting {
		a.hostRestart = true
		a.logf("Настройки изменены — сеть будет перезапущена с новым режимом сразу после завершения создания…")
		return
	}
	if a.host == nil {
		a.updateHeader()
		a.updateControlStates()
		return
	}
	mode := "STUN/UPnP (интернет)"
	if a.lanOnly {
		mode = "Локальный режим (LAN)"
	}
	a.logBoth("Настройки изменены — перезапуск сети с новым режимом (%s)…", mode)
	a.syncHostAdmitted()
	a.membersSig = ""
	_ = a.host.Close()
	a.host = nil
	a.closeDiag()
	a.startHost()
}

func (a *application) startHost() {
	if a.hostStarting || a.host != nil {
		return
	}
	a.setText(a.lblChoiceMsg, "")
	a.applyScreen(scrHost)
	a.hostStarting = true
	ch := make(chan hostResult, 1)
	a.hostResultCh = ch
	a.membersSig = ""
	a.setText(a.lblInviteCaption, "Хэш-приглашение сети (создание…)")
	a.setText(a.edInviteCode, "")
	a.lvSetRows(a.lvMembers, nil)
	snap := a.store.Snapshot()
	lanOnly := snap.Settings.LANOnly
	if lanOnly {
		a.logf("Создание сети в ЛОКАЛЬНОМ РЕЖИМЕ (LAN): STUN и UPnP/NAT-PMP отключены — сеть будет доступна только в одной локальной сети!")
	} else {
		a.logf("Создание сети: выбираем UDP-порт, проверяем UPnP/NAT-PMP и STUN…")
	}
	// Host role is now active: pause the saved client auto-reconnect and mark
	// the room for auto-start on the next launch (kept on regular app close,
	// cleared on explicit "Отключить сеть" / logout).
	a.clearClientAuto()
	a.hostLink.AutoStart = true
	a.saveHostLink()
	diag := a.newDiag("создание сети")
	a.updateHeader()
	a.updateControlStates()

	users := append([]crypto.UserRecord(nil), snap.AccessList...)
	ports := tunnel.NormalizePorts(snap.Settings.ExtraPorts)
	seed := append([]byte(nil), snap.IdentitySeed...)
	roomID := append([]byte(nil), a.hostLink.RoomID...)
	preferredPort := a.hostLink.Port
	admitted := hostLinkToHints(a.hostLink.Admitted)
	if len(roomID) == 8 {
		a.logf("Восстановление сохранённой комнаты: roomID %x, UDP-порт %d, сохранённых ответных кодов: %d — прежнее приглашение остаётся действительным", roomID, preferredPort, len(admitted))
	}
	login := a.profileLogin
	go func() {
		if len(seed) != 32 {
			_, s, _ := crypto.GenerateIdentity(nil)
			seed = s
		}
		h, err := tunnel.StartHost(tunnel.HostConfig{
			Login:         login,
			UDPPort:       0,
			PreferredPort: preferredPort,
			RoomID:        roomID,
			AdmittedHints: admitted,
			LANOnly:       lanOnly,
			IdentitySeed:  seed,
			Users:         users,
			AllowedPorts:  ports,
			Logf:          a.logf,
			Diag:          diag,
		})
		ch <- hostResult{host: h, diag: diag, err: err}
	}()
}

func (a *application) pollHostStart() {
	if !a.hostStarting || a.hostResultCh == nil {
		return
	}
	select {
	case res := <-a.hostResultCh:
		a.hostStarting = false
		a.hostResultCh = nil
		if a.hostRestart {
			// Settings changed while the network was starting: drop this
			// result and recreate the network with the new mode.
			a.hostRestart = false
			if res.host != nil {
				_ = res.host.Close()
			}
			if res.diag != nil {
				_ = res.diag.Close()
				if a.diag == res.diag {
					a.diag = nil
				}
			}
			if a.loggedIn && a.screen == scrHost {
				a.logf("Перезапуск сети с новыми настройками…")
				a.startHost()
			}
			return
		}
		if res.err != nil {
			if res.host != nil {
				_ = res.host.Close()
			}
			if res.diag != nil {
				_ = res.diag.Close()
				if a.diag == res.diag {
					a.diag = nil
				}
			}
			a.hostLink.AutoStart = false
			a.saveHostLink()
			a.logf("Не удалось создать сеть: %v", res.err)
			a.applyScreen(scrChoice)
			a.setChoiceMsg("Не удалось создать сеть: "+res.err.Error(), true)
			return
		}
		if !a.loggedIn || a.screen != scrHost {
			_ = res.host.Close()
			if res.diag != nil {
				_ = res.diag.Close()
				if a.diag == res.diag {
					a.diag = nil
				}
			}
			return
		}
		a.host = res.host
		// Remember the room ID, UDP port and admitted reply codes so the same
		// invite and the same incoming punch targets survive a restart.
		room := a.host.RoomID()
		a.hostLink.RoomID = append([]byte(nil), room[:]...)
		a.hostLink.Port = a.host.UDPPort()
		a.hostLink.Admitted = admittedToConfig(a.host.AdmittedHints())
		a.hostLink.AutoStart = true
		a.saveHostLink()
		// Pick up access-list / port changes made while the network was starting.
		snap := a.store.Snapshot()
		_ = a.host.SetUsers(snap.AccessList)
		a.host.SetAllowedPorts(tunnel.NormalizePorts(snap.Settings.ExtraPorts))
		a.setText(a.lblInviteCaption, "Хэш-приглашение сети")
		a.setText(a.edInviteCode, a.host.InviteToken())
		a.membersSig = ""
		a.refreshHostMembers()
		a.updateHeader()
		a.updateControlStates()
	default:
	}
}

func (a *application) stopHostToChoice() {
	a.cancelHostStart()
	a.syncHostAdmitted()
	if a.host != nil {
		_ = a.host.Close()
		a.host = nil
	}
	a.closeDiag()
	// Explicit stop: do not auto-start on the next launch, but keep the room
	// (same invite), its UDP port and admitted reply codes for the next start.
	a.clearHostAuto()
	a.membersSig = ""
	a.setText(a.lblInviteCaption, "Хэш-приглашение сети")
	a.setText(a.edInviteCode, "")
	a.applyScreen(scrChoice)
	a.setChoiceMsg("", false)
}

func (a *application) refreshHostMembers() {
	if a.host == nil {
		return
	}
	// Preserve the selected player across list rebuilds.
	selConv := uint32(0)
	if idx := a.lvSelectedIndex(a.lvMembers); idx >= 1 && idx-1 < len(a.memberConvs) {
		selConv = a.memberConvs[idx-1]
	}
	sessions := a.host.Sessions()
	rows := make([][]string, 0, len(sessions)+1)
	rows = append(rows, []string{a.host.Login() + " (хост)", "Хост", "—"})
	convs := make([]uint32, len(sessions))
	var sig strings.Builder
	fmt.Fprintf(&sig, "H:%s|", a.host.Login())
	for i, s := range sessions {
		ping := "…"
		if s.PingMs > 0 {
			ping = strconv.Itoa(s.PingMs) + " мс"
		}
		rows = append(rows, []string{s.Login, "Онлайн", ping})
		convs[i] = s.Conv
		fmt.Fprintf(&sig, "%d:%s:%s|", s.Conv, s.Login, ping)
	}
	if sig.String() == a.membersSig {
		return
	}
	a.membersSig = sig.String()
	a.memberConvs = convs
	a.lvSetRows(a.lvMembers, rows)
	if selConv != 0 {
		for i, c := range convs {
			if c == selConv {
				a.lvSelectRow(a.lvMembers, i+1)
				break
			}
		}
	}
}

func (a *application) kickSelected() {
	if a.host == nil {
		return
	}
	idx := a.lvSelectedIndex(a.lvMembers)
	if idx < 0 {
		messageBox(a.hwnd, "Участники сети", "Выберите участника в списке.", mbOK|mbIconInfo)
		return
	}
	if idx == 0 {
		messageBox(a.hwnd, "Участники сети", "Нельзя исключить хоста сети.", mbOK|mbIconInfo)
		return
	}
	player := idx - 1
	if player >= len(a.memberConvs) {
		return
	}
	a.host.Kick(a.memberConvs[player])
	a.refreshHostMembers()
}

// ---------------------------------------------------------------------------
// Access control dialog (allowed users: login + password, max 20)
// ---------------------------------------------------------------------------

func (a *application) refreshAccessList() {
	users := a.accessUsers
	rows := make([][]string, len(users))
	for i, u := range users {
		created := "—"
		if !u.CreatedAt.IsZero() {
			created = u.CreatedAt.Local().Format("02.01.2006 15:04")
		}
		rows[i] = []string{u.Username, created}
	}
	a.lvSetRows(a.lvAcc, rows)
	a.setText(a.lblAccTitle, fmt.Sprintf("Разрешённые пользователи (%d / %d)", len(users), auth.MaxUsers))
}

func (a *application) refreshAccessInfo() {
	a.setText(a.lblAccessCount, fmt.Sprintf("Разрешено: %d / %d", len(a.accessUsers), auth.MaxUsers))
}

func (a *application) openAccessDialog() {
	if a.dlgAccess == 0 {
		return
	}
	a.refreshAccessList()
	a.setText(a.lblAccDetail, "")
	a.centerOnMain(a.dlgAccess)
	call(procEnableWindow, a.hwnd, 0)
	call(procShowWindow, a.dlgAccess, swShow)
	call(procSetForegroundWindow, a.dlgAccess)
	a.setFocus(a.edAccLogin)
}

func (a *application) closeAccessDialog() {
	call(procShowWindow, a.dlgAccess, swHide)
	call(procEnableWindow, a.hwnd, 1)
	call(procSetForegroundWindow, a.hwnd)
	a.refreshAccessInfo()
	a.updateControlStates()
}

func (a *application) accessAdd() {
	login := strings.TrimSpace(a.getText(a.edAccLogin))
	pass := a.getText(a.edAccPass)
	newUsers, err := auth.AddUser(a.accessUsers, login, pass, time.Now())
	if err != nil {
		a.setColorIfChanged(a.lblAccDetail, redColor)
		a.setText(a.lblAccDetail, err.Error())
		return
	}
	if err := a.store.Update(func(c *crypto.AppConfig) error {
		c.AccessList = newUsers
		return nil
	}); err != nil {
		a.setColorIfChanged(a.lblAccDetail, redColor)
		a.setText(a.lblAccDetail, "Не удалось сохранить: "+err.Error())
		return
	}
	a.accessUsers = newUsers
	if a.host != nil {
		_ = a.host.SetUsers(newUsers)
	}
	a.logf("Доступ разрешён: %s (учётных записей: %d / %d)", login, len(newUsers), auth.MaxUsers)
	a.refreshAccessList()
	a.refreshAccessInfo()
	a.setTextForce(a.edAccLogin, "")
	a.setTextForce(a.edAccPass, "")
	a.setColorIfChanged(a.lblAccDetail, grayColor)
	a.setText(a.lblAccDetail, "Пользователь «"+login+"» добавлен")
	a.setFocus(a.edAccLogin)
}

func (a *application) accessRemove() {
	idx := a.lvSelectedIndex(a.lvAcc)
	if idx < 0 || idx >= len(a.accessUsers) {
		a.setColorIfChanged(a.lblAccDetail, redColor)
		a.setText(a.lblAccDetail, "Выберите пользователя в списке")
		return
	}
	name := a.accessUsers[idx].Username
	newUsers, removed := auth.RemoveUser(a.accessUsers, name)
	if !removed {
		return
	}
	if err := a.store.Update(func(c *crypto.AppConfig) error {
		c.AccessList = newUsers
		return nil
	}); err != nil {
		a.setColorIfChanged(a.lblAccDetail, redColor)
		a.setText(a.lblAccDetail, "Не удалось сохранить: "+err.Error())
		return
	}
	a.accessUsers = newUsers
	if a.host != nil {
		_ = a.host.SetUsers(newUsers)
	}
	a.logf("Доступ отозван: %s (учётных записей: %d / %d)", name, len(newUsers), auth.MaxUsers)
	a.refreshAccessList()
	a.refreshAccessInfo()
	a.setColorIfChanged(a.lblAccDetail, grayColor)
	a.setText(a.lblAccDetail, "Пользователь «"+name+"» удалён")
}

// ---------------------------------------------------------------------------
// Join / member screens
// ---------------------------------------------------------------------------

func (a *application) openJoinScreen() {
	a.setText(a.lblChoiceMsg, "")
	a.closeClient()
	a.clientAuto = false
	a.autoWaiting = false
	a.autoAttempt = 0
	a.attemptManual = false
	a.setTextForce(a.edJoinInvite, "")
	a.setJoinDetail("", hintGrayColor)
	a.applyScreen(scrJoin)
}

func (a *application) pasteInvite() {
	txt, err := clipboardGetText(a.hwnd)
	if err != nil {
		a.setJoinDetail("Не удалось вставить из буфера обмена: "+err.Error(), redColor)
		return
	}
	txt = strings.TrimSpace(txt)
	if txt == "" {
		a.setJoinDetail("Буфер обмена пуст", redColor)
		return
	}
	a.setTextForce(a.edJoinInvite, txt)
	a.setJoinDetail("", hintGrayColor)
}

func (a *application) joinConnect() {
	invite := strings.TrimSpace(a.getText(a.edJoinInvite))
	if invite == "" {
		a.setJoinDetail("Вставьте хэш-приглашение сети", redColor)
		return
	}
	// Manual attempt: its reply code is the one to remember if the connection
	// succeeds. Player role becomes active, so the host room must not
	// auto-start on the next launch.
	a.attemptManual = true
	a.clientAuto = false
	a.autoWaiting = false
	a.autoNextAt = time.Time{}
	a.autoAttempt = 0
	a.clearHostAuto()
	a.startClientAttempt(invite, false)
}

// startClientAttempt closes any previous client and starts one connection
// attempt. For auto=true (automatic reconnect) the saved local UDP port is
// reused, the saved reply code is kept, and failures are retried by onTimer.
func (a *application) startClientAttempt(invite string, auto bool) {
	invite = strings.TrimSpace(invite)
	if invite == "" {
		return
	}
	a.closeClient()
	snap := a.store.Snapshot()
	ports := tunnel.NormalizePorts(snap.Settings.ExtraPorts)
	a.clientAuto = auto
	a.attemptInvite = invite
	a.autoAttempt++
	a.autoWaiting = false
	a.autoNextAt = time.Time{}
	a.replyShown = false
	a.paneShow(a.replyCtrls, false)
	if !auto {
		a.logf("Подключение к сети: вход %s, портов для проброса: %d…", a.profileLogin, len(ports))
	}
	diag := a.newDiag("подключение к сети")
	if auto {
		if a.autoAttempt == 1 {
			a.logBoth("Автоподключение к сохранённой сети (приглашение, ответный код и локальный порт сохранены)…")
		}
		a.logBoth("Подключение к сохранённой сети: попытка %d (локальный порт %d, сохранённый ответный код: %v)", a.autoAttempt, a.clientLink.LocalPort, a.clientLink.ReplyCode != "")
	}
	cfg := tunnel.ClientConfig{
		Invite:   invite,
		Login:    a.profileLogin,
		Password: a.profilePassword,
		Ports:    ports,
		LANOnly:  snap.Settings.LANOnly,
		Logf:     a.logf,
		Diag:     diag,
	}
	if auto {
		cfg.PreferredLocalPort = a.clientLink.LocalPort
		cfg.HandshakeTimeout = autoReconnectTimeout
	}
	c, err := tunnel.StartClient(cfg)
	if err != nil {
		a.closeDiag()
		a.logf("Не удалось запустить подключение: %v", err)
		a.setJoinDetail(err.Error(), redColor)
		if auto {
			// The saved invite is unusable: stop the automatic loop.
			a.clientAuto = false
			a.autoWaiting = false
			a.clearClientAuto()
			a.updateControlStates()
		}
		return
	}
	a.client = c
	a.lastState = tunnel.StateIdle
	a.setJoinDetail("", hintGrayColor)
	a.updateControlStates()
}

// beginAutoReconnect starts the automatic reconnect flow with the saved invite.
// It is used on app start (saved AutoReconnect) and by the "Вернуться в
// сохранённую сеть" button.
func (a *application) beginAutoReconnect(fromButton bool) {
	if a.clientLink.Invite == "" || !a.loggedIn {
		return
	}
	if fromButton || a.screen != scrJoin {
		a.setText(a.lblChoiceMsg, "")
		a.closeClient()
		a.applyScreen(scrJoin)
	}
	a.setTextForce(a.edJoinInvite, a.clientLink.Invite)
	a.setJoinDetail("", hintGrayColor)
	a.attemptManual = false
	a.clientAuto = true
	a.autoAttempt = 0
	a.autoWaiting = false
	a.clearHostAuto()
	if !a.clientLink.AutoReconnect {
		a.clientLink.AutoReconnect = true
		a.saveClientLink()
	}
	a.logf("Автоподключение к сохранённой сети (хост и ответный код сохранены)…")
	a.autoAttempt = 0
	a.startClientAttempt(a.clientLink.Invite, true)
}

// resumeSavedClient is the "Вернуться в сохранённую сеть" button handler.
func (a *application) resumeSavedClient() {
	if a.clientLink.Invite == "" {
		return
	}
	a.beginAutoReconnect(true)
}

// onClientConnected persists the successful connection: the invite, the reply
// code of the manual attempt and the local UDP port. From now on a connection
// loss or app restart reconnects automatically.
func (a *application) onClientConnected(st tunnel.ClientStatus) {
	link := a.clientLink
	link.AutoReconnect = true
	if a.attemptInvite != "" {
		link.Invite = a.attemptInvite
	}
	if lp := a.client.LocalPort(); lp > 0 {
		link.LocalPort = lp
	}
	if a.attemptManual {
		// The code of the manual attempt is the one the host may have admitted;
		// automatic attempts keep the already saved reply code.
		link.ReplyCode = st.HintCode
	}
	a.clientLink = link
	a.saveClientLink()
	a.clearHostAuto()
	a.clientAuto = false
	a.autoWaiting = false
	a.autoAttempt = 0
	a.logBoth("Подключение сохранено (приглашение, ответный код, локальный UDP-порт %d): при обрыве или перезапуске приложение переподключится автоматически", link.LocalPort)
	if link.ReplyCode != "" {
		a.logBoth("Сохранённый ответный код: %s", link.ReplyCode)
	}
}

func (a *application) joinBack() {
	if a.client != nil {
		a.closeClient()
		a.logf("Подключение отменено")
	}
	if a.clientAuto {
		a.clientAuto = false
		a.autoWaiting = false
		a.autoNextAt = time.Time{}
		a.clearClientAuto()
		a.logf("Автоподключение остановлено; сохранённая сеть доступна кнопкой «Вернуться в сохранённую сеть»")
	}
	a.autoWaiting = false
	a.autoNextAt = time.Time{}
	a.applyScreen(scrChoice)
	a.setChoiceMsg("", false)
}

func (a *application) disconnectMember() {
	if a.client != nil {
		a.closeClient()
		a.logf("Отключение от сети")
	}
	a.clientAuto = false
	a.autoWaiting = false
	a.autoAttempt = 0
	// Explicit disconnect: keep the saved link for "Вернуться в сохранённую
	// сеть", but do not reconnect automatically.
	if a.clientLink.AutoReconnect {
		a.clearClientAuto()
		a.logf("Автоподключение выключено; сеть останется в «Вернуться в сохранённую сеть»")
	}
	a.applyScreen(scrChoice)
	a.setChoiceMsg("", false)
}

// admitFriend handles the host's "Впустить" button: the reply code of a player
// starts a 15-second punch series (10 packets/s + port spraying for symmetric
// NAT players) towards the player's address.
func (a *application) admitFriend() {
	if a.host == nil {
		return
	}
	code := strings.TrimSpace(a.getText(a.edFriendCode))
	if code == "" {
		messageBox(a.hwnd, "Код от друга", "Вставьте ответный код игрока.", mbOK|mbIconInfo)
		return
	}
	if err := a.host.AddPunchHint(code); err != nil {
		msg := "Неверный код. Скопируйте «Ответный код» из окна игрока целиком."
		if strings.Contains(err.Error(), "different room") {
			msg = "Код относится к другой сети (хост был перезапущен — попросите игрока заново нажать «Подключиться»)."
		}
		a.logf("Код от друга отклонён: %v", err)
		messageBox(a.hwnd, "Код от друга", msg, mbOK|mbIconInfo)
		return
	}
	a.setTextForce(a.edFriendCode, "")
	a.logf("Код от друга принят — впускаем игрока (серия 10 пакетов/с в течение 15 с)")
}

func (a *application) refreshMemberList() {
	if a.client == nil {
		return
	}
	members := a.client.Members()
	rows := make([][]string, 0, len(members))
	var sig strings.Builder
	selfMarked := false
	for _, m := range members {
		name := m.Login
		status := "Онлайн"
		ping := "…"
		if m.Host {
			name += " (хост)"
			status = "Хост"
			ping = "—"
		} else {
			if !selfMarked && m.Login == a.profileLogin {
				name += " (вы)"
				selfMarked = true
			}
			if m.PingMs > 0 {
				ping = strconv.Itoa(m.PingMs) + " мс"
			}
		}
		rows = append(rows, []string{name, status, ping})
		fmt.Fprintf(&sig, "%s:%s:%s|", name, status, ping)
	}
	if sig.String() == a.membersSig {
		return
	}
	a.membersSig = sig.String()
	a.lvSetRows(a.lvMembers, rows)
}

// ---------------------------------------------------------------------------
// Settings (gear) dialog and "Добавить порт игры" dialog
// ---------------------------------------------------------------------------

func (a *application) openSettingsDialog() {
	if a.dlgSettings == 0 {
		return
	}
	snap := a.store.Snapshot()
	a.setChecked(a.chkLANOnly, snap.Settings.LANOnly)
	a.setChecked(a.chkConsole, snap.Settings.ShowConsole)
	a.centerOnMain(a.dlgSettings)
	call(procEnableWindow, a.hwnd, 0)
	call(procShowWindow, a.dlgSettings, swShow)
	call(procSetForegroundWindow, a.dlgSettings)
}

func (a *application) closeSettingsDialog() {
	call(procShowWindow, a.dlgSettings, swHide)
	call(procEnableWindow, a.hwnd, 1)
	call(procSetForegroundWindow, a.hwnd)
}

func (a *application) ports() []int {
	return tunnel.NormalizePorts(a.extraPorts)
}

func (a *application) refreshPortsLabel() {
	ports := a.ports()
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	a.setText(a.lblPorts, "Порты игр: "+strings.Join(parts, ", "))
}

func (a *application) openPortDialog() {
	if a.dlgPort == 0 {
		return
	}
	a.setTextForce(a.edPort, "")
	a.setText(a.lblPortDetail, "")
	a.centerOnMain(a.dlgPort)
	call(procEnableWindow, a.hwnd, 0)
	call(procShowWindow, a.dlgPort, swShow)
	call(procSetForegroundWindow, a.dlgPort)
	a.setFocus(a.edPort)
}

func (a *application) closePortDialog() {
	call(procShowWindow, a.dlgPort, swHide)
	call(procEnableWindow, a.hwnd, 1)
	call(procSetForegroundWindow, a.hwnd)
}

func (a *application) portAdd() {
	raw := strings.TrimSpace(a.getText(a.edPort))
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		a.setText(a.lblPortDetail, "Введите порт от 1 до 65535")
		return
	}
	for _, existing := range a.ports() {
		if existing == p {
			a.setText(a.lblPortDetail, "Этот порт уже добавлен")
			return
		}
	}
	newExtra := append(append([]int(nil), a.extraPorts...), p)
	if err := a.store.Update(func(c *crypto.AppConfig) error {
		c.Settings.ExtraPorts = append([]int(nil), newExtra...)
		return nil
	}); err != nil {
		a.setText(a.lblPortDetail, "Ошибка сохранения: "+err.Error())
		return
	}
	a.extraPorts = newExtra
	a.refreshPortsLabel()
	if a.host != nil {
		a.host.AddAllowedPort(uint16(p))
	}
	if a.client != nil {
		a.client.AddPort(uint16(p))
	}
	a.logf("Добавлен порт игры %d (проброшенных портов: %d)", p, len(tunnel.NormalizePorts(newExtra)))
	a.closePortDialog()
}

// ---------------------------------------------------------------------------
// Clipboard / commands / timer / shutdown
// ---------------------------------------------------------------------------

func (a *application) copyFeedback(btn uintptr, text, okMsg string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if err := clipboardSetText(a.hwnd, text); err != nil {
		messageBox(a.hwnd, appTitle, "Не удалось скопировать в буфер обмена:\n"+err.Error(), mbOK|mbIconWarning)
		return
	}
	if _, active := a.copyUntil[btn]; !active {
		a.copyOldText[btn] = a.getText(btn)
	}
	a.copyUntil[btn] = time.Now().Add(1500 * time.Millisecond)
	a.setText(btn, okMsg)
}

func (a *application) onCommand(wParam uintptr) bool {
	id := int(wParam & 0xFFFF)
	code := (wParam >> 16) & 0xFFFF
	if code != bnClicked {
		return false
	}
	switch id {
	case idRemember:
		// Owner-drawn checkbox: toggle here; the value is read by "Войти".
		a.toggleCheck(a.chkRemember)
	case idLoginBtn:
		a.doLogin()
	case idLogout:
		a.doLogout()
	case idGear:
		a.openSettingsDialog()
	case idCreate:
		a.startHost()
	case idJoin:
		a.openJoinScreen()
	case idResume:
		a.resumeSavedClient()
	case idCopyInvite:
		if a.host != nil {
			a.copyFeedback(a.btnCopyInvite, a.host.InviteToken(), "Скопировано!")
		}
	case idAccessBtn:
		a.openAccessDialog()
	case idKick:
		a.kickSelected()
	case idAdmit:
		a.admitFriend()
	case idCopyReply:
		a.copyFeedback(a.btnCopyReply, a.getText(a.edReplyCode), "Скопировано!")
	case idLeave:
		if a.screen == scrHost {
			a.stopHostToChoice()
		} else if a.screen == scrMember {
			a.disconnectMember()
		}
	case idJoinPaste:
		a.pasteInvite()
	case idJoinConnect:
		a.joinConnect()
	case idJoinBack:
		a.joinBack()
	case idAddPort:
		a.openPortDialog()
	case idOpenLogs:
		a.openLogsFolder()
	case idAccAdd:
		a.accessAdd()
	case idAccRemove:
		a.accessRemove()
	case idAccClose:
		a.closeAccessDialog()
	case idSetLAN:
		a.toggleCheck(a.chkLANOnly)
		a.lanOnly = a.checked(a.chkLANOnly)
		_ = a.store.Update(func(c *crypto.AppConfig) error {
			c.Settings.LANOnly = a.lanOnly
			return nil
		})
		if a.lanOnly {
			a.logf("Настройки: локальный режим (LAN тест без STUN) включён")
		} else {
			a.logf("Настройки: локальный режим (LAN тест без STUN) выключен")
		}
		// Apply immediately to a running host: recreate the network with the
		// new mode so the host window (invite, indicator, warnings) updates
		// right away, without restarting the app.
		a.applyLanModeChange()
	case idSetConsole:
		a.toggleCheck(a.chkConsole)
		show := a.checked(a.chkConsole)
		_ = a.store.Update(func(c *crypto.AppConfig) error {
			c.Settings.ShowConsole = show
			return nil
		})
		a.applyConsole(show)
		if show {
			a.logf("Консоль включена")
		} else {
			a.logf("Консоль выключена")
		}
	case idSetDone:
		a.closeSettingsDialog()
	case idPortAdd:
		a.portAdd()
	case idPortCancel:
		a.closePortDialog()
	default:
		return false
	}
	return true
}

func (a *application) onTimer() {
	if a.closing {
		return
	}
	now := time.Now()
	a.pollHostStart()
	a.updateHover()

	// Automatic reconnect: start the next attempt after the retry delay.
	if a.clientAuto && a.autoWaiting && a.client == nil && a.screen == scrJoin && !now.Before(a.autoNextAt) {
		a.autoWaiting = false
		a.startClientAttempt(a.clientLink.Invite, true)
	}

	if a.client != nil {
		st := a.client.Status()
		switch a.screen {
		case scrJoin:
			a.lastState = st.State
			// Level 4: after 4 seconds of unsuccessful one-way punching against
			// a host without UPnP, show the player's reply code block.
			needReply := st.NeedReplyCode && st.HintCode != "" &&
				(st.State == tunnel.StatePunching || st.State == tunnel.StateAuthenticating)
			if needReply != a.replyShown {
				a.replyShown = needReply
				a.paneShow(a.replyCtrls, needReply)
			}
			if needReply {
				a.setText(a.edReplyCode, st.HintCode)
			}
			fwWarn := firewallShort(a.client.FirewallStatus())
			withFW := func(text string) string {
				if fwWarn == "" {
					return text
				}
				return text + "\n" + fwWarn
			}
			prefix := ""
			if a.clientAuto {
				prefix = "Переподключение: "
			}
			switch st.State {
			case tunnel.StateSTUN, tunnel.StatePunching, tunnel.StateAuthenticating:
				if st.NeedReplyCode && st.HintCode == "" && st.State != tunnel.StateSTUN {
					a.setJoinDetail(withFW(prefix+"STUN недоступен: не удалось определить внешний адрес для ответного кода"), redColor)
				} else {
					a.setJoinDetail(withFW(prefix+st.State.String()), blueColor)
				}
			case tunnel.StateConnected:
				a.lastState = tunnel.StateConnected
				a.onClientConnected(st)
				a.membersSig = ""
				a.lvSetRows(a.lvMembers, nil)
				a.applyScreen(scrMember)
				a.refreshMemberList()
			case tunnel.StateFailed:
				detail := st.Detail
				if detail == "" {
					detail = "Не удалось подключиться"
				}
				if a.clientAuto {
					// Keep retrying automatically: the host keeps punching the
					// saved reply-code address, so the next attempt may succeed
					// even if the network path changed.
					a.logBoth("Автоподключение: попытка %d не удалась (%s) — повтор через %v", a.autoAttempt, detail, autoRetryDelay)
					a.closeClient()
					a.autoWaiting = true
					a.autoNextAt = now.Add(autoRetryDelay)
					a.replyShown = false
					a.paneShow(a.replyCtrls, false)
					a.setJoinDetail(fmt.Sprintf("Переподключение к сети… (попытка %d)", a.autoAttempt+1), blueColor)
				} else {
					a.setJoinDetail(withFW(detail), redColor)
				}
			}
		case scrMember:
			if st.State == tunnel.StateFailed {
				detail := st.Detail
				if detail == "" {
					detail = "Соединение потеряно"
				}
				kicked := st.Kicked || strings.Contains(detail, "кик")
				a.closeClient()
				if kicked {
					// The host explicitly excluded this player: never auto-reconnect.
					if a.clientLink.AutoReconnect {
						a.clearClientAuto()
						a.logf("Хост исключил вас — автоподключение к этой сети отключено")
					}
					a.applyScreen(scrChoice)
					a.setChoiceMsg(detail, true)
					a.logf("Сеть: %s", detail)
				} else if a.clientLink.AutoReconnect && a.clientLink.Invite != "" {
					// Persistent connection: switch to automatic reconnect
					// instead of returning to the main screen with an error.
					a.logf("Соединение потеряно (%s) — автопереподключение к сохранённой сети…", detail)
					a.applyScreen(scrJoin)
					a.setTextForce(a.edJoinInvite, a.clientLink.Invite)
					a.setJoinDetail("Соединение потеряно — переподключение…", warnColor)
					a.attemptManual = false
					a.attemptInvite = a.clientLink.Invite
					a.clientAuto = true
					a.autoAttempt = 0
					a.autoWaiting = false
					a.clearHostAuto()
					a.startClientAttempt(a.clientLink.Invite, true)
				} else {
					a.applyScreen(scrChoice)
					a.setChoiceMsg(detail, true)
					a.logf("Сеть: %s", detail)
				}
			} else {
				a.refreshMemberList()
			}
		default:
			a.lastState = st.State
		}
	}

	if a.screen == scrHost {
		a.refreshHostScreen()
		a.syncHostAdmitted()
	}

	for btn, until := range a.copyUntil {
		if now.After(until) {
			old := a.copyOldText[btn]
			delete(a.copyUntil, btn)
			delete(a.copyOldText, btn)
			a.setText(btn, old)
		}
	}

	a.flushConsole()
	a.updateHeader()
	a.updateControlStates()
}

// refreshHostScreen updates the connection-type indicator ("Прямой порт
// (UPnP)" / "За NAT (нужен ответный код)"), the "Код от друга" row and the
// invite/member list while the host screen is visible.
func (a *application) refreshHostScreen() {
	if a.hostStarting {
		a.setColorIfChanged(a.lblConnType, blueColor)
		if a.lanOnly {
			a.setText(a.lblConnType, "Локальный режим (LAN): создание сети…")
		} else {
			a.setText(a.lblConnType, "Проверка сети: STUN, UPnP/NAT-PMP…")
		}
		a.setHostFriendRow(false)
		a.setText(a.edInviteCode, "")
		return
	}
	h := a.host
	if h == nil {
		return
	}
	pm := h.PortMap()
	direct := h.DirectPort()
	text, color := "За NAT (нужен ответный код)", warnColor
	switch {
	case pm != nil && pm.Method == stun.PortMapUPnP:
		text, color = "Прямой порт (UPnP)", greenColor
	case pm != nil && pm.Method == stun.PortMapNATPM:
		text, color = "Прямой порт (NAT-PMP)", greenColor
	case direct:
		text, color = "Прямой порт (LAN)", greenColor
	}
	a.setColorIfChanged(a.lblConnType, color)
	a.setText(a.lblConnType, text)
	a.setHostFriendRow(!direct)
	a.setText(a.edInviteCode, h.InviteToken())
	// Warning strip: LAN mode is the most common reason an invite fails from
	// another network, so it has priority; otherwise the firewall warning and
	// CGNAT status are shown.
	warn := ""
	switch {
	case h.LANOnly():
		warn = "⚠ Режим LAN: работает только в одной локальной сети! Для интернета выключите «Локальный режим» в настройках (⚙)."
	case h.STUNResult() == nil && !h.DirectPort() && h.STUNError() != nil:
		warn = "⚠ STUN недоступен: в приглашении только локальные адреса — из другой сети не подключиться. Пересоздайте сеть."
	default:
		warn = firewallShort(h.FirewallStatus())
		if warn == "" && h.CGNAT() && !direct {
			warn = "Обнаружен CGNAT/двойной NAT: UPnP бесполезен — включён двусторонний обмен кодами"
		}
	}
	a.setText(a.lblHostWarn, warn)
	a.refreshHostMembers()
}

// shutdown stops the tunnel client/host and destroys the window. It is called
// from WM_CLOSE and is idempotent (also invoked after the message loop ends).
func (a *application) shutdown() {
	if a.shutdownDone {
		return
	}
	a.shutdownDone = true
	a.closing = true
	a.cancelHostStart()
	a.syncHostAdmitted()
	if a.host != nil {
		_ = a.host.Close()
		a.host = nil
	}
	if a.client != nil {
		_ = a.client.Close()
		a.client = nil
	}
	a.closeDiag()
	if a.hwnd != 0 {
		call(procDestroyWindow, a.hwnd)
	}
}
