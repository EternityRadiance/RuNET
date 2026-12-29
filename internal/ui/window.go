package ui

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"runet/internal/crypto"
	"runet/internal/netlog"
	"runet/internal/tunnel"
)

const (
	appTitle = "RuNET — локальная сеть"

	// Logical (96 DPI) main window client area: compact vertical window.
	logicalClientW = 420
	logicalClientH = 520
	consoleExtraH  = 140 // extra client height when the in-app console is open

	dlgAccessW, dlgAccessH     = 380, 330
	dlgSettingsW, dlgSettingsH = 260, 150
	dlgPortW, dlgPortH         = 260, 140

	// Control IDs (unique across the main window and all dialogs).
	idLoginEdit = 101
	idPassword  = 102
	idRemember  = 103
	idLoginBtn  = 104

	idLogout = 110
	idGear   = 111

	idCreate = 120
	idJoin   = 121
	idResume = 122

	idInviteCode  = 130
	idCopyInvite  = 131
	idAccessBtn   = 132
	idKick        = 133
	idLeave       = 134
	idMembersList = 135
	idAdmit       = 136
	idFriendCode  = 137
	idJoinInvite  = 140
	idJoinPaste   = 141
	idJoinConnect = 142
	idJoinBack    = 143
	idReplyCode   = 144
	idCopyReply   = 145
	idAddPort     = 150
	idOpenLogs    = 151
	idConsole     = 160
	idAccList     = 201
	idAccLogin    = 202
	idAccPass     = 203
	idAccAdd      = 204
	idAccRemove   = 205
	idAccClose    = 206
	idSetLAN      = 211
	idSetDone     = 212
	idSetConsole  = 213
	idPortEdit    = 221
	idPortAdd     = 222
	idPortCancel  = 223

	timerID = 1
)

type screenID int

const (
	scrLogin screenID = iota
	scrChoice
	scrHost
	scrJoin
	scrMember
)

type hostResult struct {
	host *tunnel.Host
	diag *netlog.Logger
	err  error
}

var (
	currentApp              *application
	mainProcCallback        uintptr
	dlgAccessProcCallback   uintptr
	dlgSettingsProcCallback uintptr
	dlgPortProcCallback     uintptr
)

// Run starts the GUI application and blocks until the window is closed.
func Run() int {
	runtime.LockOSThread()
	initCommonControls()
	enableProcessDarkMode()

	store, warning, err := openConfigStore()
	if err != nil {
		messageBox(0, appTitle, "Не удалось открыть файл настроек config.dat:\n\n"+err.Error(), mbOK|mbIconError)
		return 1
	}
	if warning != "" {
		messageBox(0, appTitle, warning, mbOK|mbIconWarning)
	}

	app := &application{
		store:       store,
		startTime:   time.Now(),
		textColors:  make(map[uintptr]uint32),
		btnKinds:    make(map[uintptr]buttonKind),
		checks:      make(map[uintptr]bool),
		hdrTitles:   make(map[uintptr][]string),
		lvOrig:      make(map[uintptr]uintptr),
		chkOrig:     make(map[uintptr]uintptr),
		copyUntil:   make(map[uintptr]time.Time),
		copyOldText: make(map[uintptr]string),
		last:        make(map[uintptr]string),
	}
	if err := app.createWindow(); err != nil {
		messageBox(0, appTitle, "Не удалось создать окно:\n\n"+err.Error(), mbOK|mbIconError)
		return 1
	}
	app.loadFromConfig()
	app.show()
	app.messageLoop()
	app.shutdown()
	return 0
}

// openConfigStore opens %APPDATA%\runet\config.dat (or $RUNET_CONFIG_DIR;
// legacy $MCP2P_CONFIG_DIR is still honoured). On first start after the rename
// the old %APPDATA%\mc-p2p\config.dat is copied automatically so profiles,
// access lists, saved invites and admitted reply codes survive.
// A corrupt, tampered or foreign-machine file is preserved as a backup and a
// fresh encrypted file is created, with a warning to the user.
func openConfigStore() (*crypto.ConfigStore, string, error) {
	dir := os.Getenv("RUNET_CONFIG_DIR")
	if dir == "" {
		dir = os.Getenv("MCP2P_CONFIG_DIR")
	}
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil || base == "" {
			base = "."
		}
		dir = filepath.Join(base, "runet")
		migrateLegacyConfig(base, dir)
	}
	path := filepath.Join(dir, "config.dat")
	store, err := crypto.OpenConfigStore(path)
	if err == nil {
		return store, "", nil
	}
	if !errors.Is(err, crypto.ErrConfigDecrypt) {
		return nil, "", err
	}
	backup := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
	_ = os.Rename(path, backup)
	store, err2 := crypto.OpenConfigStore(path)
	if err2 != nil {
		return nil, "", err2
	}
	warning := "Файл config.dat повреждён либо был создан на другом компьютере/под другой учётной записью Windows.\n\n" +
		"Он сохранён как резервная копия:\n" + backup + "\n\nСоздан новый файл настроек."
	return store, warning, nil
}

// migrateLegacyConfig copies the pre-rename config.dat (%APPDATA%\mc-p2p) into
// the new directory once, when no new config exists yet.
func migrateLegacyConfig(base, newDir string) {
	newPath := filepath.Join(newDir, "config.dat")
	if _, err := os.Stat(newPath); err == nil {
		return
	}
	data, err := os.ReadFile(filepath.Join(base, "mc-p2p", "config.dat"))
	if err != nil || len(data) == 0 {
		return
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(newPath, data, 0o600)
}

// application holds the window, all control handles and runtime state. All UI
// methods run on the single UI thread (inside WndProc / timer callbacks).
type application struct {
	hwnd      uintptr
	hInstance uintptr
	store     *crypto.ConfigStore

	scale float64
	dpi   int32

	fontNormal    uintptr
	fontSmall     uintptr
	fontBold      uintptr
	fontBig       uintptr
	fontTitle     uintptr
	fontMono      uintptr
	fontMonoSmall uintptr
	fontSymbol    uintptr

	brushWindow uintptr // kept for compatibility: solid input background
	brushBg     uintptr // dark window background
	brushInput  uintptr // dark edit/list background

	textColors map[uintptr]uint32
	// Owner-drawn controls (modern dark buttons and checkboxes).
	btnKinds map[uintptr]buttonKind
	checks   map[uintptr]bool
	hoverBtn uintptr
	// Column titles per list-view header window (dark custom-drawn header).
	hdrTitles map[uintptr][]string
	lvOrig    map[uintptr]uintptr // original list-view WndProc (subclassing)
	lvProc    uintptr             // shared list-view subclass callback
	chkOrig   map[uintptr]uintptr // original checkbox WndProc (BM_GETCHECK/BM_SETCHECK)
	chkProc   uintptr             // shared checkbox subclass callback

	// Login screen.
	lblLoginTitle, lblLoginSub        uintptr
	lblLoginCap, edLogin, lblPassCap  uintptr
	edPassword, chkRemember, btnLogin uintptr
	lblLoginErr                       uintptr
	loginCtrls                        []uintptr

	// Header (all screens except login).
	lblUser, lblStatus, btnLogout, btnGear uintptr
	headerCtrls                            []uintptr

	// Choice screen.
	btnCreate, btnJoin, btnResume, lblChoiceMsg uintptr
	choiceCtrls                                 []uintptr

	// Host network screen.
	lblInviteCaption, edInviteCode, btnCopyInvite uintptr
	btnAccess, lblAccessCount                     uintptr
	lblConnType                                   uintptr
	lblFriendCode, edFriendCode, btnAdmit         uintptr
	lblMembersCaption, lvMembers                  uintptr
	lblHostWarn                                   uintptr
	btnKick, btnLeave                             uintptr
	hostCtrls                                     []uintptr
	hostFriendCtrls                               []uintptr

	// Join input screen.
	lblJoinCaption, edJoinInvite               uintptr
	btnJoinPaste, btnJoinConnect, btnJoinBack  uintptr
	lblJoinDetail                              uintptr
	lblReplyCaption, edReplyCode, btnCopyReply uintptr
	joinCtrls                                  []uintptr
	replyCtrls                                 []uintptr
	memberCtrls                                []uintptr

	// Footer (ports + logs button) on all logged-in screens.
	lblPorts, btnAddPort, btnLogs uintptr
	footerCtrls                   []uintptr

	// In-app console (shown when "Показывать консоль" is enabled).
	edConsole uintptr

	// Dialogs.
	dlgAccess                                                 uintptr
	lblAccTitle, lvAcc, edAccLogin, edAccPass                 uintptr
	btnAccAdd, btnAccRemove, btnAccClose, lblAccDetail        uintptr
	dlgSettings, chkLANOnly, chkConsole, btnSettingsDone      uintptr
	dlgPort, edPort, btnPortAdd, btnPortCancel, lblPortDetail uintptr

	// Console log buffer (written from any goroutine).
	logMu          sync.Mutex
	logLines       []string
	logDirty       bool
	consoleVisible bool
	friendRowShown bool
	replyShown     bool
	consoleApplied bool

	// Runtime state.
	screen          screenID
	loggedIn        bool
	profileLogin    string
	profilePassword string

	host         *tunnel.Host
	hostStarting bool
	hostRestart  bool // restart the host with new settings once startup finishes
	hostResultCh chan hostResult

	client *tunnel.Client

	// Persistent links (saved in config.dat): the host room (room ID, port,
	// admitted reply codes) and the last successful client connection.
	hostLink   crypto.HostLink
	clientLink crypto.ClientLink

	// Automatic reconnect state of the join screen.
	clientAuto    bool      // automatic reconnect flow is active (retry on failure)
	attemptManual bool      // current attempt was started manually (save its reply code)
	attemptInvite string    // invite used by the current attempt
	autoAttempt   int       // auto-reconnect attempt counter
	autoWaiting   bool      // waiting autoRetryDelay before the next attempt
	autoNextAt    time.Time // when the next automatic attempt should start

	// Diagnostic log of the current host/client attempt (./logs/net_*.log).
	diag *netlog.Logger

	accessUsers []crypto.UserRecord
	extraPorts  []int
	lanOnly     bool

	last        map[uintptr]string
	copyUntil   map[uintptr]time.Time
	copyOldText map[uintptr]string

	membersSig  string
	memberConvs []uint32
	lastState   tunnel.ClientState

	closing      bool
	shutdownDone bool
	startTime    time.Time
}

func (a *application) sx(v int) int32 { return int32(math.Round(float64(v) * a.scale)) }

func (a *application) sy(v int) int32 { return a.sx(v) }

func (a *application) registerClass(name string, proc uintptr) error {
	cls := u16(name)
	icon := call(procLoadIconW, 0, 32512)
	cursor := call(procLoadCursorW, 0, 32512)
	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		Style:         0x0003, // CS_HREDRAW | CS_VREDRAW
		LpfnWndProc:   proc,
		HInstance:     a.hInstance,
		HIcon:         icon,
		HCursor:       cursor,
		HbrBackground: a.brushBg,
		LpszClassName: cls,
		HIconSm:       icon,
	}
	r := call(procRegisterClassExW, uip(unsafe.Pointer(&wc)))
	runtime.KeepAlive(cls)
	if r == 0 {
		return fmt.Errorf("RegisterClassExW(%s) failed", name)
	}
	return nil
}

func (a *application) createWindow() error {
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	scale := float64(systemDPI()) / 96.0
	// Fit into the work area on small or high-DPI screens.
	outer := rect{0, 0, logicalClientW, logicalClientH}
	call(procAdjustWindowRectEx, uip(unsafe.Pointer(&outer)), uintptr(style), 0, 0)
	outerW := float64(outer.Right - outer.Left)
	outerH := float64(outer.Bottom - outer.Top)
	var work rect
	if call(procSystemParametersInfoW, spiGetWorkArea, 0, uip(unsafe.Pointer(&work)), 0) != 0 {
		maxW := float64(work.Right-work.Left) * 0.97 / outerW
		maxH := float64(work.Bottom-work.Top) * 0.95 / outerH
		if scale > maxW {
			scale = maxW
		}
		if scale > maxH {
			scale = maxH
		}
	}
	if scale < 0.6 {
		scale = 0.6
	}
	a.scale = scale
	a.dpi = int32(96*scale + 0.5)
	a.hInstance = call(procGetModuleHandleW, 0)

	a.fontNormal = createFont(a.dpi, 12, fwNormal, "Segoe UI")
	a.fontSmall = createFont(a.dpi, 11, fwNormal, "Segoe UI")
	a.fontBold = createFont(a.dpi, 13, fwSemiBold, "Segoe UI")
	a.fontBig = createFont(a.dpi, 14, fwSemiBold, "Segoe UI")
	a.fontTitle = createFont(a.dpi, 24, fwBold, "Segoe UI")
	a.fontMono = createFont(a.dpi, 12, fwNormal, "Consolas")
	a.fontMonoSmall = createFont(a.dpi, 11, fwNormal, "Consolas")
	a.fontSymbol = createFont(a.dpi, 14, fwNormal, "Segoe UI Symbol")
	a.brushWindow = createSolidBrush(36, 40, 48)
	a.brushBg = createSolidBrush(24, 26, 31)
	a.brushInput = createSolidBrush(36, 40, 48)

	mainProcCallback = syscall.NewCallback(wndProc)
	a.lvProc = syscall.NewCallback(lvSubclassProc)
	a.chkProc = syscall.NewCallback(chkSubclassProc)
	dlgAccessProcCallback = syscall.NewCallback(dlgAccessProc)
	dlgSettingsProcCallback = syscall.NewCallback(dlgSettingsProc)
	dlgPortProcCallback = syscall.NewCallback(dlgPortProc)
	if err := a.registerClass("RunetMain", mainProcCallback); err != nil {
		return err
	}
	if err := a.registerClass("RunetAccessDlg", dlgAccessProcCallback); err != nil {
		return err
	}
	if err := a.registerClass("RunetSettingsDlg", dlgSettingsProcCallback); err != nil {
		return err
	}
	if err := a.registerClass("RunetPortDlg", dlgPortProcCallback); err != nil {
		return err
	}

	rc := rect{0, 0, a.sx(logicalClientW), a.sy(logicalClientH)}
	call(procAdjustWindowRectEx, uip(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
	w := int(rc.Right - rc.Left)
	h := int(rc.Bottom - rc.Top)
	sw := int(call(procGetSystemMetrics, smCxScreen))
	sh := int(call(procGetSystemMetrics, smCyScreen))
	x := (sw - w) / 2
	y := (sh - h) / 2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	currentApp = a
	cls := u16("RunetMain")
	title := u16(appTitle)
	hwnd := call(procCreateWindowExW, 0, uip(unsafe.Pointer(cls)), uip(unsafe.Pointer(title)),
		uintptr(style), uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0, 0, a.hInstance, 0)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(title)
	if hwnd == 0 {
		return errors.New("CreateWindowExW failed")
	}
	a.hwnd = hwnd
	applyWindowChrome(hwnd)

	a.buildLoginScreen()
	a.buildHeader()
	a.buildChoiceScreen()
	a.buildHostScreen()
	a.buildJoinScreen()
	a.buildFooter()
	a.buildConsole()
	a.buildDialogs()
	call(procSetTimer, a.hwnd, timerID, 250, 0)
	return nil
}

func (a *application) buildConsole() {
	m := a.hwnd
	a.edConsole = a.edit(m, "", esMultiline|esReadOnly|esAutoVScroll|wsVScroll, 16, logicalClientH+4, logicalClientW-32, consoleExtraH-12, idConsole, a.fontMonoSmall)
	call(procSendMessageW, a.edConsole, emSetLimitText, 100000, 0)
}

func (a *application) paneShow(ctrls []uintptr, on bool) {
	v := uintptr(swHide)
	if on {
		v = swShow
	}
	for _, h := range ctrls {
		if h != 0 {
			call(procShowWindow, h, v)
		}
	}
}

// ctrl creates a child control with logical (96-DPI) coordinates. Controls are
// created hidden; applyScreen decides which ones are visible.
func (a *application) ctrl(parent uintptr, class, text string, style uint32, exStyle uint32, x, y, w, h int, id int, font uintptr) uintptr {
	cls := u16(class)
	txt := u16(text)
	r := call(procCreateWindowExW, uintptr(exStyle), uip(unsafe.Pointer(cls)), uip(unsafe.Pointer(txt)),
		uintptr(style|wsChild), uintptr(a.sx(x)), uintptr(a.sy(y)), uintptr(a.sx(w)), uintptr(a.sy(h)),
		parent, uintptr(id), a.hInstance, 0)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(txt)
	if r != 0 && font != 0 {
		call(procSendMessageW, r, wmSetFont, font, 1)
	}
	return r
}

func (a *application) label(parent uintptr, text string, style uint32, x, y, w, h int, font uintptr) uintptr {
	return a.ctrl(parent, "STATIC", text, style|ssNoPrefix, 0, x, y, w, h, 0, font)
}

// edit creates a flat dark input field: the bright system border is replaced
// by the contrast between the input background and the window background, and
// a small inner horizontal margin keeps the caret/text away from the edge.
func (a *application) edit(parent uintptr, text string, style uint32, x, y, w, h int, id int, font uintptr) uintptr {
	ed := a.ctrl(parent, "EDIT", text, wsTabStop|style, 0, x, y, w, h, id, font)
	if ed != 0 {
		allowDarkWindow(ed)
		ml := uintptr(a.sx(8))
		call(procSendMessageW, ed, emSetMargins, ecLeftMargin|ecRightMargin, ml|ml<<16)
	}
	return ed
}

// button creates an owner-drawn (modern dark) push button. Its visual style
// (primary / secondary / danger) is derived from the control ID.
func (a *application) button(parent uintptr, text string, x, y, w, h int, id int, font uintptr) uintptr {
	btn := a.ctrl(parent, "BUTTON", text, wsTabStop|bsOwnerDraw|bsNotify, 0, x, y, w, h, id, font)
	if btn != 0 && a.btnKinds != nil {
		a.btnKinds[btn] = defaultButtonKind(id)
	}
	return btn
}

// checkbox creates an owner-drawn dark checkbox. The checked state is kept in
// a.checks and toggled by onCommand (BS_OWNERDRAW does not auto-toggle).
func (a *application) checkbox(parent uintptr, text string, x, y, w, h int, id int, font uintptr) uintptr {
	chk := a.ctrl(parent, "BUTTON", text, wsTabStop|bsOwnerDraw|bsNotify, 0, x, y, w, h, id, font)
	if chk != 0 && a.checks != nil {
		a.checks[chk] = false
	}
	// Subclass the checkbox so BM_GETCHECK / BM_SETCHECK keep working
	// (BS_OWNERDRAW does not store the check state itself).
	if chk != 0 && a.chkProc != 0 && a.chkOrig != nil {
		if orig := call(procGetWindowLongPtrW, chk, gwlpWndProc); orig != 0 {
			a.chkOrig[chk] = orig
			call(procSetWindowLongPtrW, chk, gwlpWndProc, a.chkProc)
		}
	}
	return chk
}

// chkSubclassProc adds classic checkbox behaviour (BM_GETCHECK/BM_SETCHECK) to
// owner-drawn checkboxes; the visual state lives in a.checks.
func chkSubclassProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	if app != nil {
		switch message {
		case bmGetCheck:
			if app.checks[hwnd] {
				return bstChecked
			}
			return bstUnchecked
		case bmSetCheck:
			on := wParam == bstChecked
			if app.checks[hwnd] != on {
				app.checks[hwnd] = on
				call(procInvalidateRect, hwnd, 0, 0)
			}
			return 0
		}
		if orig := app.chkOrig[hwnd]; orig != 0 {
			r, _, _ := procCallWindowProcW.Call(orig, hwnd, uintptr(message), wParam, lParam)
			return r
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func (a *application) listView(parent uintptr, id int, x, y, w, h int) uintptr {
	style := uint32(wsTabStop | lvsReport | lvsSingleSel | lvsShowSelAlways | lvsNoSortHeader)
	lv := a.ctrl(parent, "SysListView32", "", style, 0, x, y, w, h, id, a.fontNormal)
	call(procSendMessageW, lv, lvmSetExtendedStyle, 0, uintptr(lvsExFullRowSelect|lvsExDoubleBuffer))
	// Dark list colours; the header is custom-drawn in onNotify.
	call(procSendMessageW, lv, lvmSetBkColor, 0, uintptr(colListBg))
	call(procSendMessageW, lv, lvmSetTextBkColor, 0, uintptr(colListBg))
	call(procSendMessageW, lv, lvmSetTextColor, 0, uintptr(colText))
	allowDarkWindow(lv)
	if hdr := call(procSendMessageW, lv, lvmGetHeader, 0, 0); hdr != 0 {
		allowDarkWindow(hdr)
	}
	// Subclass the list view to intercept the reflected NM_CUSTOMDRAW of its
	// header (header notifications go to the list view, not to its parent).
	if lv != 0 && a.lvProc != 0 && a.lvOrig != nil {
		orig := call(procGetWindowLongPtrW, lv, gwlpWndProc)
		if orig != 0 {
			a.lvOrig[lv] = orig
			call(procSetWindowLongPtrW, lv, gwlpWndProc, a.lvProc)
		}
	}
	return lv
}

const gwlpWndProc = ^uintptr(3) // GWLP_WNDPROC = -4

// lvSubclassProc forwards list-view messages to the original WndProc and
// handles the dark custom-drawn header (NM_CUSTOMDRAW) itself.
func lvSubclassProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	if app != nil {
		if message == wmNotify {
			if r, ok := app.onNotify(lParam); ok {
				return r
			}
		}
		if orig := app.lvOrig[hwnd]; orig != 0 {
			r, _, _ := procCallWindowProcW.Call(orig, hwnd, uintptr(message), wParam, lParam)
			return r
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func (a *application) lvAddColumn(lv uintptr, idx int, title string, width int) {
	txt := u16(title)
	col := lvColumnW{Mask: lvcfText | lvcfWidth | lvcfFmt, Cx: a.sx(width), PszText: txt}
	call(procSendMessageW, lv, lvmInsertColW, uintptr(idx), uip(unsafe.Pointer(&col)))
	runtime.KeepAlive(txt)
	runtime.KeepAlive(&col)
	// Remember the caption for the dark custom-drawn header.
	if a.hdrTitles != nil {
		if hdr := call(procSendMessageW, lv, lvmGetHeader, 0, 0); hdr != 0 {
			titles := a.hdrTitles[hdr]
			for len(titles) <= idx {
				titles = append(titles, "")
			}
			titles[idx] = title
			a.hdrTitles[hdr] = titles
		}
	}
}

func (a *application) lvSetRows(lv uintptr, rows [][]string) {
	call(procSendMessageW, lv, lvmDeleteAll, 0, 0)
	for r, row := range rows {
		if len(row) == 0 {
			continue
		}
		txt := u16(row[0])
		item := lvItemW{Mask: lvifText, IItem: int32(r), ISubItem: 0, PszText: txt}
		call(procSendMessageW, lv, lvmInsertItemW, 0, uip(unsafe.Pointer(&item)))
		runtime.KeepAlive(txt)
		for c := 1; c < len(row); c++ {
			txt := u16(row[c])
			sub := lvItemW{Mask: lvifText, IItem: int32(r), ISubItem: int32(c), PszText: txt}
			call(procSendMessageW, lv, lvmSetItemTextW, uintptr(r), uip(unsafe.Pointer(&sub)))
			runtime.KeepAlive(txt)
			runtime.KeepAlive(&sub)
		}
	}
}

func (a *application) lvSelectedIndex(lv uintptr) int {
	return int(int32(call(procSendMessageW, lv, lvmGetNextItem, ^uintptr(0), lvniSelected)))
}

func (a *application) lvSelectRow(lv uintptr, idx int) {
	item := lvItemW{StateMask: lvisSelected | lvisFocused, State: lvisSelected | lvisFocused}
	call(procSendMessageW, lv, lvmSetItemState, uintptr(idx), uip(unsafe.Pointer(&item)))
	runtime.KeepAlive(&item)
}

func (a *application) buildLoginScreen() {
	m := a.hwnd
	a.lblLoginTitle = a.label(m, "RuNET", ssCenter, 0, 58, 420, 40, a.fontTitle)
	a.textColors[a.lblLoginTitle] = colAccent
	a.lblLoginSub = a.label(m, "Защищённая локальная сеть", ssCenter, 0, 100, 420, 20, a.fontSmall)
	a.textColors[a.lblLoginSub] = hintGrayColor
	a.lblLoginCap = a.label(m, "Логин", ssLeft, 60, 160, 300, 16, a.fontSmall)
	a.textColors[a.lblLoginCap] = hintGrayColor
	a.edLogin = a.edit(m, "", esAutoHScroll, 60, 180, 300, 28, idLoginEdit, a.fontNormal)
	call(procSendMessageW, a.edLogin, emSetLimitText, 32, 0)
	a.lblPassCap = a.label(m, "Пароль", ssLeft, 60, 220, 300, 16, a.fontSmall)
	a.textColors[a.lblPassCap] = hintGrayColor
	a.edPassword = a.edit(m, "", esAutoHScroll|esPassword, 60, 240, 300, 28, idPassword, a.fontNormal)
	call(procSendMessageW, a.edPassword, emSetLimitText, 128, 0)
	a.chkRemember = a.checkbox(m, "Запомнить меня", 60, 280, 300, 22, idRemember, a.fontNormal)
	a.btnLogin = a.button(m, "Войти", 60, 316, 300, 36, idLoginBtn, a.fontBig)
	a.lblLoginErr = a.label(m, "", ssLeft, 60, 364, 300, 56, a.fontSmall)
	a.textColors[a.lblLoginErr] = redColor
	a.loginCtrls = []uintptr{a.lblLoginTitle, a.lblLoginSub, a.lblLoginCap, a.edLogin, a.lblPassCap, a.edPassword, a.chkRemember, a.btnLogin, a.lblLoginErr}
}

func (a *application) buildHeader() {
	m := a.hwnd
	a.lblUser = a.label(m, "В сети: ", ssLeft, 16, 12, 220, 22, a.fontBold)
	a.lblStatus = a.label(m, "● Офлайн", ssLeft, 16, 36, 220, 18, a.fontSmall)
	a.textColors[a.lblStatus] = grayColor
	a.btnLogout = a.button(m, "Выйти из аккаунта", 228, 12, 138, 26, idLogout, a.fontSmall)
	a.btnGear = a.button(m, "⚙", 374, 12, 30, 26, idGear, a.fontSymbol)
	a.headerCtrls = []uintptr{a.lblUser, a.lblStatus, a.btnLogout, a.btnGear}
}

func (a *application) buildChoiceScreen() {
	m := a.hwnd
	a.btnCreate = a.button(m, "Создать сеть", 70, 132, 280, 50, idCreate, a.fontBig)
	a.btnJoin = a.button(m, "Присоединиться к сети", 70, 194, 280, 50, idJoin, a.fontBig)
	a.btnResume = a.button(m, "Вернуться в сохранённую сеть", 70, 254, 280, 34, idResume, a.fontNormal)
	a.lblChoiceMsg = a.label(m, "", ssCenter, 40, 300, 340, 80, a.fontSmall)
	a.textColors[a.lblChoiceMsg] = grayColor
	a.choiceCtrls = []uintptr{a.btnCreate, a.btnJoin, a.btnResume, a.lblChoiceMsg}
}

func (a *application) buildHostScreen() {
	m := a.hwnd
	a.lblConnType = a.label(m, "", ssLeft, 16, 60, 388, 18, a.fontSmall)
	a.textColors[a.lblConnType] = grayColor

	a.lblInviteCaption = a.label(m, "Хэш-приглашение сети", ssLeft, 16, 82, 300, 16, a.fontSmall)
	a.textColors[a.lblInviteCaption] = hintGrayColor
	a.edInviteCode = a.edit(m, "", esReadOnly|esAutoHScroll, 16, 98, 214, 26, idInviteCode, a.fontMono)
	call(procSendMessageW, a.edInviteCode, emSetLimitText, 4096, 0)
	a.btnCopyInvite = a.button(m, "Скопировать приглашение", 236, 97, 168, 28, idCopyInvite, a.fontSmall)
	a.btnAccess = a.button(m, "Управление доступом", 16, 130, 140, 26, idAccessBtn, a.fontSmall)
	a.lblAccessCount = a.label(m, "Разрешено: 0 / 20", ssLeft, 162, 134, 130, 18, a.fontSmall)
	a.textColors[a.lblAccessCount] = hintGrayColor

	// "Код от друга" row (shown only when the host has no UPnP/NAT-PMP port).
	a.lblFriendCode = a.label(m, "Код от друга:", ssLeft, 16, 163, 78, 20, a.fontSmall)
	a.textColors[a.lblFriendCode] = hintGrayColor
	a.edFriendCode = a.edit(m, "", esAutoHScroll, 96, 160, 214, 26, idFriendCode, a.fontMonoSmall)
	call(procSendMessageW, a.edFriendCode, emSetLimitText, 512, 0)
	a.btnAdmit = a.button(m, "Впустить", 316, 159, 88, 28, idAdmit, a.fontSmall)
	a.hostFriendCtrls = []uintptr{a.lblFriendCode, a.edFriendCode, a.btnAdmit}

	a.lblMembersCaption = a.label(m, "Участники сети", ssLeft, 16, 162, 200, 16, a.fontSmall)
	a.textColors[a.lblMembersCaption] = hintGrayColor
	a.lvMembers = a.listView(m, idMembersList, 16, 178, 388, 192)
	a.lvAddColumn(a.lvMembers, 0, "Логин", 156)
	a.lvAddColumn(a.lvMembers, 1, "Статус", 110)
	a.lvAddColumn(a.lvMembers, 2, "Пинг", 122)
	// Firewall warning strip (empty unless Windows Firewall blocks inbound
	// connections for runet.exe on Private/Public profiles).
	a.lblHostWarn = a.label(m, "", ssLeft, 16, 374, 388, 30, a.fontSmall)
	a.textColors[a.lblHostWarn] = warnColor
	a.btnKick = a.button(m, "Исключить", 16, 408, 120, 30, idKick, a.fontNormal)
	a.btnLeave = a.button(m, "Отключить сеть", 244, 408, 160, 30, idLeave, a.fontBold)
	a.hostCtrls = []uintptr{a.lblConnType, a.lblInviteCaption, a.edInviteCode, a.btnCopyInvite, a.btnAccess, a.lblAccessCount,
		a.lblMembersCaption, a.lvMembers, a.lblHostWarn, a.btnKick, a.btnLeave}
}

func (a *application) buildJoinScreen() {
	m := a.hwnd
	a.lblJoinCaption = a.label(m, "Вставьте хэш-приглашение сети", ssLeft, 16, 84, 388, 20, a.fontNormal)
	a.edJoinInvite = a.edit(m, "", esMultiline|esAutoVScroll|wsVScroll, 16, 110, 388, 66, idJoinInvite, a.fontMono)
	call(procSendMessageW, a.edJoinInvite, emSetLimitText, 4096, 0)
	a.btnJoinPaste = a.button(m, "Вставить", 16, 186, 96, 30, idJoinPaste, a.fontNormal)
	a.btnJoinConnect = a.button(m, "Подключиться", 120, 186, 168, 30, idJoinConnect, a.fontBold)
	a.btnJoinBack = a.button(m, "Назад", 296, 186, 108, 30, idJoinBack, a.fontNormal)
	a.lblJoinDetail = a.label(m, "", ssLeft, 16, 226, 388, 72, a.fontSmall)
	a.textColors[a.lblJoinDetail] = hintGrayColor

	// Reply code block shown automatically when the host has no UPnP and the
	// one-way punch did not succeed within 4 seconds.
	a.lblReplyCaption = a.label(m, "У хоста строгий NAT — отправьте этот код ему", ssLeft, 16, 304, 388, 30, a.fontSmall)
	a.textColors[a.lblReplyCaption] = warnColor
	a.edReplyCode = a.edit(m, "", esReadOnly|esAutoHScroll, 16, 336, 388, 26, idReplyCode, a.fontMonoSmall)
	call(procSendMessageW, a.edReplyCode, emSetLimitText, 512, 0)
	a.btnCopyReply = a.button(m, "Скопировать ответный код", 16, 370, 200, 30, idCopyReply, a.fontNormal)
	a.replyCtrls = []uintptr{a.lblReplyCaption, a.edReplyCode, a.btnCopyReply}
	a.joinCtrls = []uintptr{a.lblJoinCaption, a.edJoinInvite, a.btnJoinPaste, a.btnJoinConnect, a.btnJoinBack, a.lblJoinDetail}
}

func (a *application) buildFooter() {
	m := a.hwnd
	a.lblPorts = a.label(m, "", ssLeft, 16, 446, 256, 54, a.fontSmall)
	a.textColors[a.lblPorts] = hintGrayColor
	a.btnAddPort = a.button(m, "Добавить порт игры", 280, 444, 124, 28, idAddPort, a.fontSmall)
	a.btnLogs = a.button(m, "Открыть папку логов", 280, 476, 124, 28, idOpenLogs, a.fontSmall)
	a.footerCtrls = []uintptr{a.lblPorts, a.btnAddPort, a.btnLogs}
}

func (a *application) centerOnMain(dlg uintptr) {
	if a.hwnd == 0 || dlg == 0 {
		return
	}
	var mainRect, dlgRect rect
	call(procGetWindowRect, a.hwnd, uip(unsafe.Pointer(&mainRect)))
	call(procGetWindowRect, dlg, uip(unsafe.Pointer(&dlgRect)))
	dw := dlgRect.Right - dlgRect.Left
	dh := dlgRect.Bottom - dlgRect.Top
	x := mainRect.Left + (mainRect.Right-mainRect.Left-dw)/2
	y := mainRect.Top + (mainRect.Bottom-mainRect.Top-dh)/2
	call(procSetWindowPos, dlg, 0, uintptr(x), uintptr(y), 0, 0, swpNoSize|swpNoZOrder|swpNoActivate)
}

func (a *application) createDialogWindow(class, title string, w, h int, proc uintptr) uintptr {
	style := uint32(wsOverlapped | wsCaption | wsSysMenu)
	rc := rect{0, 0, a.sx(w), a.sy(h)}
	call(procAdjustWindowRectEx, uip(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
	cls := u16(class)
	txt := u16(title)
	hwnd := call(procCreateWindowExW, 0, uip(unsafe.Pointer(cls)), uip(unsafe.Pointer(txt)),
		uintptr(style), 0, 0, uintptr(rc.Right-rc.Left), uintptr(rc.Bottom-rc.Top), a.hwnd, 0, a.hInstance, 0)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(txt)
	_ = proc
	applyWindowChrome(hwnd)
	a.centerOnMain(hwnd)
	return hwnd
}

func (a *application) showNow(ctrls ...uintptr) {
	for _, h := range ctrls {
		if h != 0 {
			call(procShowWindow, h, swShow)
		}
	}
}

func (a *application) buildDialogs() {
	// Access control dialog.
	d := a.createDialogWindow("RunetAccessDlg", "Управление доступом", dlgAccessW, dlgAccessH, dlgAccessProcCallback)
	a.dlgAccess = d
	a.lblAccTitle = a.label(d, "Разрешённые пользователи (0 / 20)", ssLeft, 16, 12, 348, 18, a.fontSmall)
	a.textColors[a.lblAccTitle] = hintGrayColor
	a.lvAcc = a.listView(d, idAccList, 16, 34, 348, 144)
	a.lvAddColumn(a.lvAcc, 0, "Логин", 150)
	a.lvAddColumn(a.lvAcc, 1, "Добавлен", 198)
	lblL := a.label(d, "Логин", ssLeft, 16, 188, 160, 16, a.fontSmall)
	a.textColors[lblL] = hintGrayColor
	a.edAccLogin = a.edit(d, "", esAutoHScroll, 16, 206, 160, 26, idAccLogin, a.fontNormal)
	call(procSendMessageW, a.edAccLogin, emSetLimitText, 32, 0)
	lblP := a.label(d, "Пароль", ssLeft, 188, 188, 176, 16, a.fontSmall)
	a.textColors[lblP] = hintGrayColor
	a.edAccPass = a.edit(d, "", esAutoHScroll|esPassword, 188, 206, 176, 26, idAccPass, a.fontNormal)
	call(procSendMessageW, a.edAccPass, emSetLimitText, 128, 0)
	a.btnAccAdd = a.button(d, "Добавить", 16, 244, 108, 28, idAccAdd, a.fontNormal)
	a.btnAccRemove = a.button(d, "Удалить", 130, 244, 108, 28, idAccRemove, a.fontNormal)
	a.btnAccClose = a.button(d, "Готово", 244, 244, 120, 28, idAccClose, a.fontNormal)
	a.lblAccDetail = a.label(d, "", ssLeft, 16, 280, 348, 40, a.fontSmall)
	a.textColors[a.lblAccDetail] = redColor
	a.showNow(a.lblAccTitle, a.lvAcc, lblL, a.edAccLogin, lblP, a.edAccPass, a.btnAccAdd, a.btnAccRemove, a.btnAccClose, a.lblAccDetail)

	// Settings dialog (gear icon).
	s := a.createDialogWindow("RunetSettingsDlg", "Настройки", dlgSettingsW, dlgSettingsH, dlgSettingsProcCallback)
	a.dlgSettings = s
	a.chkLANOnly = a.checkbox(s, "Локальный режим (LAN тест без STUN)", 16, 14, 228, 22, idSetLAN, a.fontSmall)
	a.chkConsole = a.checkbox(s, "Показывать консоль (журнал)", 16, 38, 228, 22, idSetConsole, a.fontSmall)
	hint := a.label(s, "Без STUN: только локальные адреса", ssLeft, 16, 64, 228, 16, a.fontSmall)
	a.textColors[hint] = hintGrayColor
	a.btnSettingsDone = a.button(s, "Готово", 152, 108, 92, 28, idSetDone, a.fontNormal)
	a.showNow(a.chkLANOnly, a.chkConsole, hint, a.btnSettingsDone)

	// Add game port dialog.
	p := a.createDialogWindow("RunetPortDlg", "Добавить порт игры", dlgPortW, dlgPortH, dlgPortProcCallback)
	a.dlgPort = p
	cap := a.label(p, "Порт игры (1–65535):", ssLeft, 16, 14, 228, 18, a.fontNormal)
	a.edPort = a.edit(p, "", esNumber|esAutoHScroll, 16, 38, 228, 26, idPortEdit, a.fontNormal)
	call(procSendMessageW, a.edPort, emSetLimitText, 5, 0)
	a.lblPortDetail = a.label(p, "", ssLeft, 16, 70, 228, 20, a.fontSmall)
	a.textColors[a.lblPortDetail] = redColor
	a.btnPortAdd = a.button(p, "Добавить", 16, 98, 110, 28, idPortAdd, a.fontNormal)
	a.btnPortCancel = a.button(p, "Отмена", 138, 98, 106, 28, idPortCancel, a.fontNormal)
	a.showNow(cap, a.edPort, a.lblPortDetail, a.btnPortAdd, a.btnPortCancel)
}

func (a *application) show() {
	call(procShowWindow, a.hwnd, swShow)
	call(procUpdateWindow, a.hwnd)
	// Re-apply the OS dark theme once the controls are visible (some system
	// parts only pick it up after the window is shown).
	allowDarkWindow(a.hwnd)
	for _, lv := range []uintptr{a.lvMembers, a.lvAcc} {
		if lv != 0 {
			allowDarkWindow(lv)
			if hdr := call(procSendMessageW, lv, lvmGetHeader, 0, 0); hdr != 0 {
				allowDarkWindow(hdr)
			}
		}
	}
	call(procSetForegroundWindow, a.hwnd)
}

func (a *application) messageLoop() {
	var m msg
	for {
		r := call(procGetMessageW, uip(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		call(procTranslateMessage, uip(unsafe.Pointer(&m)))
		call(procDispatchMessageW, uip(unsafe.Pointer(&m)))
	}
}

// text helpers -------------------------------------------------------------

func (a *application) getText(h uintptr) string {
	if h == 0 {
		return ""
	}
	n := int(call(procGetWindowTextLengthW, h))
	if n <= 0 {
		return ""
	}
	buf := make([]uint16, n+2)
	call(procGetWindowTextW, h, uip(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}

func (a *application) setText(h uintptr, s string) {
	if h == 0 {
		return
	}
	if a.last == nil {
		a.last = make(map[uintptr]string)
	}
	if old, ok := a.last[h]; ok && old == s {
		return
	}
	a.last[h] = s
	p := u16(s)
	call(procSetWindowTextW, h, uip(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func (a *application) setTextForce(h uintptr, s string) {
	if h == 0 {
		return
	}
	if a.last == nil {
		a.last = make(map[uintptr]string)
	}
	a.last[h] = s
	p := u16(s)
	call(procSetWindowTextW, h, uip(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func (a *application) checked(h uintptr) bool {
	if a.checks == nil {
		return false
	}
	return a.checks[h]
}

func (a *application) setChecked(h uintptr, on bool) {
	if h == 0 || a.checks == nil {
		return
	}
	if cur, ok := a.checks[h]; ok && cur == on {
		return
	}
	a.checks[h] = on
	call(procInvalidateRect, h, 0, 0)
}

// toggleCheck flips an owner-drawn checkbox (called from BN_CLICKED).
func (a *application) toggleCheck(h uintptr) {
	if h == 0 || a.checks == nil {
		return
	}
	a.checks[h] = !a.checks[h]
	call(procInvalidateRect, h, 0, 0)
}

func (a *application) enable(h uintptr, on bool) {
	if h == 0 {
		return
	}
	v := uintptr(0)
	if on {
		v = 1
	}
	call(procEnableWindow, h, v)
}

func (a *application) setFocus(h uintptr) {
	if h != 0 {
		call(procSetFocus, h)
	}
}

func (a *application) moveCtrl(h uintptr, x, y, w, hgt int) {
	if h == 0 {
		return
	}
	call(procMoveWindow, h, uintptr(a.sx(x)), uintptr(a.sy(y)), uintptr(a.sx(w)), uintptr(a.sy(hgt)), 1)
}

func (a *application) setColorIfChanged(h uintptr, rgb uint32) {
	if a.textColors == nil || h == 0 {
		return
	}
	if cur, ok := a.textColors[h]; ok && cur == rgb {
		return
	}
	a.textColors[h] = rgb
	call(procInvalidateRect, h, 0, 1)
}

func wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	switch message {
	case wmCommand:
		if app != nil && app.onCommand(wParam) {
			return 0
		}
	case wmDrawItem:
		if app != nil && app.onDrawItem(lParam) {
			return 1
		}
	case wmNotify:
		if app != nil {
			if r, ok := app.onNotify(lParam); ok {
				return r
			}
		}
	case wmTimer:
		if app != nil && wParam == timerID {
			app.onTimer()
			return 0
		}
	case wmCtlColorStatic, wmCtlColorEdit, wmCtlColorBtn:
		if app != nil {
			if r, ok := app.onCtlColor(wParam, lParam, message); ok {
				return r
			}
		}
	case wmClose:
		if app != nil {
			app.shutdown()
		} else {
			call(procDestroyWindow, hwnd)
		}
		return 0
	case wmDestroy:
		if app != nil {
			app.closing = true
		}
		call(procKillTimer, hwnd, timerID)
		call(procPostQuitMessage, 0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func dlgAccessProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	switch message {
	case wmCommand:
		if app != nil && app.onCommand(wParam) {
			return 0
		}
	case wmDrawItem:
		if app != nil && app.onDrawItem(lParam) {
			return 1
		}
	case wmNotify:
		if app != nil {
			if r, ok := app.onNotify(lParam); ok {
				return r
			}
		}
	case wmCtlColorStatic, wmCtlColorEdit, wmCtlColorBtn:
		if app != nil {
			if r, ok := app.onCtlColor(wParam, lParam, message); ok {
				return r
			}
		}
	case wmClose:
		if app != nil {
			app.closeAccessDialog()
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func dlgSettingsProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	switch message {
	case wmCommand:
		if app != nil && app.onCommand(wParam) {
			return 0
		}
	case wmDrawItem:
		if app != nil && app.onDrawItem(lParam) {
			return 1
		}
	case wmNotify:
		if app != nil {
			if r, ok := app.onNotify(lParam); ok {
				return r
			}
		}
	case wmCtlColorStatic, wmCtlColorEdit, wmCtlColorBtn:
		if app != nil {
			if r, ok := app.onCtlColor(wParam, lParam, message); ok {
				return r
			}
		}
	case wmClose:
		if app != nil {
			app.closeSettingsDialog()
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func dlgPortProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	switch message {
	case wmCommand:
		if app != nil && app.onCommand(wParam) {
			return 0
		}
	case wmDrawItem:
		if app != nil && app.onDrawItem(lParam) {
			return 1
		}
	case wmNotify:
		if app != nil {
			if r, ok := app.onNotify(lParam); ok {
				return r
			}
		}
	case wmCtlColorStatic, wmCtlColorEdit, wmCtlColorBtn:
		if app != nil {
			if r, ok := app.onCtlColor(wParam, lParam, message); ok {
				return r
			}
		}
	case wmClose:
		if app != nil {
			app.closePortDialog()
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

// editControls reports whether ctl is one of the edit fields (read-only edits
// receive WM_CTLCOLORSTATIC, so they are recognised by handle, not message).
func (a *application) isEditControl(ctl uintptr) bool {
	if ctl == 0 {
		return false
	}
	for _, h := range []uintptr{
		a.edLogin, a.edPassword, a.edInviteCode, a.edFriendCode,
		a.edJoinInvite, a.edReplyCode, a.edConsole,
		a.edAccLogin, a.edAccPass, a.edPort,
	} {
		if h != 0 && h == ctl {
			return true
		}
	}
	return false
}

func (a *application) onCtlColor(hdc, ctl uintptr, message uint32) (uintptr, bool) {
	if hdc == 0 {
		return 0, false
	}
	if message == wmCtlColorEdit || a.isEditControl(ctl) {
		call(procSetBkColor, hdc, uintptr(colInputBg))
		color := uintptr(colText)
		if a.textColors != nil {
			if c, ok := a.textColors[ctl]; ok {
				color = uintptr(c)
			}
		}
		call(procSetTextColor, hdc, color)
		br := a.brushInput
		if br == 0 {
			br = a.brushWindow
		}
		return br, true
	}
	if message == wmCtlColorBtn {
		// Owner-drawn buttons paint themselves (WM_DRAWITEM); this only covers
		// any non-custom button background.
		call(procSetBkColor, hdc, uintptr(colBg))
		call(procSetTextColor, hdc, uintptr(colText))
		return a.brushBg, true
	}
	// Static labels: sit on the dark window/dialog background.
	call(procSetBkColor, hdc, uintptr(colBg))
	color := uintptr(colText)
	if a.textColors != nil {
		if c, ok := a.textColors[ctl]; ok {
			color = uintptr(c)
		}
	}
	call(procSetTextColor, hdc, color)
	return a.brushBg, true
}
