// Command installer is the small per-user installer for RuNET.
//
// It embeds the gzip-compressed runet.exe payload (prepared by
// scripts/package.ps1), extracts it to %LOCALAPPDATA%\Programs\RuNET\runet.exe,
// creates Start Menu / Desktop shortcuts and registers an uninstall entry in
// HKCU (no administrator rights required).
//
// Command line:
//
//	/S              silent install to the default location (shortcuts + uninstall entry)
//	/DIR=<path>     custom destination directory (files only, no shortcuts/registry)
package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed payload/runet.exe.gz
var payloadGZ []byte

// version is injected by scripts/package.ps1 via -ldflags "-X main.version=...".
var version = "0.1.0"

const (
	appName      = "RuNET"
	windowTitle  = "Установка RuNET"
	clientW      = 460
	clientH      = 330
	uninstallKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\RuNET`

	licenseText = `MIT License

Copyright (c) 2026 RuNET contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`
)

func defaultInstallDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		if home, err := os.UserHomeDir(); err == nil {
			base = filepath.Join(home, "AppData", "Local")
		}
	}
	return filepath.Join(base, "Programs", "RuNET")
}

func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return strings.EqualFold(aa, bb)
}

// extractPayload writes runet.exe and LICENSE.txt into dir.
func extractPayload(dir string) (string, error) {
	if len(payloadGZ) == 0 {
		return "", errors.New("installer payload is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	gz, err := gzip.NewReader(bytes.NewReader(payloadGZ))
	if err != nil {
		return "", err
	}
	defer gz.Close()
	exePath := filepath.Join(dir, "runet.exe")
	tmp := exePath + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, gz); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	_ = os.Remove(exePath)
	if err := os.Rename(tmp, exePath); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	_ = os.WriteFile(filepath.Join(dir, "LICENSE.txt"), []byte(licenseText), 0o644)
	return exePath, nil
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

// runPowerShellHidden executes a PowerShell script without showing a window.
func runPowerShellHidden(script string) error {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

// createShortcuts creates "RuNET.lnk" in the Start Menu (always) and on the
// Desktop (when desktop is true), resolving the real shell folders via .NET so
// OneDrive-redirected Desktop/Start Menu locations are handled correctly.
func createShortcuts(exePath, workDir string, desktop bool) error {
	target := escapePS(exePath)
	work := escapePS(workDir)
	icon := escapePS(exePath)
	ps := "$ErrorActionPreference='Stop'; " +
		"$ws = New-Object -ComObject WScript.Shell; " +
		"function MakeLink($path) { $s = $ws.CreateShortcut($path); $s.TargetPath = '" + target + "'; " +
		"$s.WorkingDirectory = '" + work + "'; $s.IconLocation = '" + icon + ",0'; " +
		"$s.Description = 'RuNET - локальная сеть'; $s.Save() }; " +
		"MakeLink (Join-Path ([Environment]::GetFolderPath('Programs')) 'RuNET.lnk'); "
	if desktop {
		ps += "MakeLink (Join-Path ([Environment]::GetFolderPath('Desktop')) 'RuNET.lnk'); "
	}
	return runPowerShellHidden(ps)
}

// registerUninstall adds the per-user "Installed apps" entry. Its uninstall
// command removes both shortcuts, the install directory and the registry key
// (running from a hidden PowerShell, so it can delete the folder immediately).
func registerUninstall(dir, exePath string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, uninstallKey, registry.WRITE)
	if err != nil {
		return err
	}
	defer key.Close()
	_ = key.SetStringValue("DisplayName", appName)
	_ = key.SetStringValue("DisplayVersion", version)
	_ = key.SetStringValue("Publisher", appName)
	_ = key.SetStringValue("InstallLocation", dir)
	_ = key.SetStringValue("DisplayIcon", exePath)
	_ = key.SetDWordValue("NoModify", 1)
	_ = key.SetDWordValue("NoRepair", 1)
	if info, err := os.Stat(exePath); err == nil {
		_ = key.SetDWordValue("EstimatedSize", uint32(info.Size()/1024))
	}
	ps := "$ErrorActionPreference='SilentlyContinue'; " +
		"Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Programs')) 'RuNET.lnk') -Force; " +
		"Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Desktop')) 'RuNET.lnk') -Force; " +
		"Remove-Item -LiteralPath '" + escapePS(dir) + "' -Recurse -Force; " +
		"Remove-Item -LiteralPath 'HKCU:\\" + uninstallKey + "' -Recurse -Force"
	uninstall := `powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "` + strings.ReplaceAll(ps, `"`, `\"`) + `"`
	return key.SetStringValue("UninstallString", uninstall)
}

// installTo extracts the app and, for the standard destination (full=true),
// creates shortcuts and the uninstall entry.
func installTo(dir string, desktop bool, full bool) (string, error) {
	exePath, err := extractPayload(dir)
	if err != nil {
		return "", err
	}
	if full {
		_ = createShortcuts(exePath, dir, desktop)
		_ = registerUninstall(dir, exePath)
	}
	return exePath, nil
}

func main() {
	runtime.LockOSThread()
	silent := false
	customDir := ""
	for _, a := range os.Args[1:] {
		switch {
		case strings.EqualFold(a, "/S"):
			silent = true
		case len(a) > 5 && strings.EqualFold(a[:5], "/DIR="):
			customDir = a[5:]
		}
	}
	defDir := defaultInstallDir()
	if silent {
		dir, full := defDir, true
		desktop := true
		if customDir != "" {
			dir, full = customDir, false
		}
		if _, err := installTo(dir, desktop, full); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	// The folder picker (SHBrowseForFolderW) needs an initialized COM
	// apartment on the UI thread.
	call(procCoInitializeEx, 0, 2 /* COINIT_APARTMENTTHREADED */)
	defer call(procCoUninitialize)
	app := newInstaller(defDir)
	if err := app.createWindow(customDir); err != nil {
		messageBox(0, windowTitle, "Не удалось запустить установщик:\n\n"+err.Error(), mbOK|mbIconError)
		os.Exit(1)
	}
	app.loop()
}

// ---------------------------------------------------------------------------
// Mini Win32 GUI (dark, matching the RuNET app look)
// ---------------------------------------------------------------------------

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	ole32    = windows.NewLazySystemDLL("ole32.dll")

	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procShowWindow            = user32.NewProc("ShowWindow")
	procUpdateWindow          = user32.NewProc("UpdateWindow")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procSendMessageW          = user32.NewProc("SendMessageW")
	procSetWindowTextW        = user32.NewProc("SetWindowTextW")
	procGetWindowTextW        = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW  = user32.NewProc("GetWindowTextLengthW")
	procAdjustWindowRectEx    = user32.NewProc("AdjustWindowRectEx")
	procSetTimer              = user32.NewProc("SetTimer")
	procKillTimer             = user32.NewProc("KillTimer")
	procEnableWindow          = user32.NewProc("EnableWindow")
	procLoadCursorW           = user32.NewProc("LoadCursorW")
	procLoadIconW             = user32.NewProc("LoadIconW")
	procMessageBoxW           = user32.NewProc("MessageBoxW")
	procSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	procGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	procGetDC                 = user32.NewProc("GetDC")
	procReleaseDC             = user32.NewProc("ReleaseDC")
	procGetWindowRect         = user32.NewProc("GetWindowRect")
	procGetCursorPos          = user32.NewProc("GetCursorPos")
	procWindowFromPoint       = user32.NewProc("WindowFromPoint")
	procDrawTextW             = user32.NewProc("DrawTextW")
	procFillRect              = user32.NewProc("FillRect")
	procInvalidateRect        = user32.NewProc("InvalidateRect")
	procCallWindowProcW       = user32.NewProc("CallWindowProcW")
	procGetWindowLongPtrW     = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtrW     = user32.NewProc("SetWindowLongPtrW")
	procCreateFontW           = gdi32.NewProc("CreateFontW")
	procDeleteObject          = gdi32.NewProc("DeleteObject")
	procCreateSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	procSetTextColor          = gdi32.NewProc("SetTextColor")
	procSetBkColor            = gdi32.NewProc("SetBkColor")
	procGetDeviceCaps         = gdi32.NewProc("GetDeviceCaps")
	procCreatePen             = gdi32.NewProc("CreatePen")
	procSelectObject          = gdi32.NewProc("SelectObject")
	procRoundRect             = gdi32.NewProc("RoundRect")
	procSetBkMode             = gdi32.NewProc("SetBkMode")
	procMoveToEx              = gdi32.NewProc("MoveToEx")
	procLineTo                = gdi32.NewProc("LineTo")
	procGetModuleHandleW      = kernel32.NewProc("GetModuleHandleW")
	procDwmSetWindowAttribute = dwmapi.NewProc("DwmSetWindowAttribute")
	procSHBrowseForFolderW    = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW  = shell32.NewProc("SHGetPathFromIDListW")
	procCoTaskMemFree         = ole32.NewProc("CoTaskMemFree")
	procCoInitializeEx        = ole32.NewProc("CoInitializeEx")
	procCoUninitialize        = ole32.NewProc("CoUninitialize")
)

func rgb(r, g, b byte) uint32 { return uint32(r) | uint32(g)<<8 | uint32(b)<<16 }

var (
	cBg     = rgb(24, 26, 31)
	cSurf   = rgb(31, 34, 41)
	cSurfHi = rgb(47, 52, 64)
	cBorder = rgb(55, 61, 74)
	cText   = rgb(232, 234, 237)
	cDim    = rgb(154, 161, 173)
	cAccent = rgb(79, 141, 255)
	cAccHi  = rgb(106, 160, 255)
	cAccLo  = rgb(59, 120, 232)
	cGreen  = rgb(74, 222, 128)
	cRed    = rgb(248, 113, 113)
	cDis    = rgb(107, 114, 128)
)

const (
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmSetFont        = 0x0030
	wmGetFont        = 0x0031
	wmDrawItem       = 0x002B
	wmTimer          = 0x0113
	wmCommand        = 0x0111
	wmCtlColorStatic = 0x0138
	wmCtlColorEdit   = 0x0133
	wmCtlColorBtn    = 0x0135
	esAutoHScroll    = 0x0080
	emSetMargins     = 0x00D3
	ecLeftRight      = 0x0003
	bifReturnOnly    = 0x0001
	bifNewDialog     = 0x0040
	bifEditBox       = 0x0010
	bffmInitialized  = 0x0001
	bffmSetSelection = 0x0467

	idPath        = 104
	idBrowse      = 105
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsChild       = 0x40000000
	wsVisible     = 0x10000000
	wsTabStop     = 0x00010000
	swShow        = 5
	bsOwnerDraw   = 0x000B
	bsNotify      = 0x2000
	ssLeft        = 0x0000
	ssNoPrefix    = 0x0080
	odsSelected   = 0x0001
	odsDisabled   = 0x0004
	odsFocus      = 0x0010
	odtButton     = 4
	dtCenter      = 0x00000001
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtNoPrefix    = 0x00000800
	dtEndEllipsis = 0x00008000
	transparent   = 1
	psSolid       = 0
	fwNormal      = 400
	fwSemiBold    = 600
	fwBold        = 700
	mbOK          = 0x0
	mbIconError   = 0x10

	idInstall   = 101
	idClose     = 102
	idDesktop   = 103
	timerHover  = 1
	btnPrimary  = 1
	btnSecondry = 2
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type point struct{ X, Y int32 }

type rect struct{ Left, Top, Right, Bottom int32 }

type logFontW struct {
	Height         int32
	Width          int32
	Escapement     int32
	Orientation    int32
	Weight         int32
	Italic         byte
	Underline      byte
	StrikeOut      byte
	CharSet        byte
	OutPrecision   byte
	ClipPrecision  byte
	Quality        byte
	PitchAndFamily byte
	FaceName       [32]uint16
}

type drawItemStruct struct {
	CtlType    uint32
	CtlID      uint32
	ItemID     uint32
	ItemAction uint32
	ItemState  uint32
	HwndItem   uintptr
	HDC        uintptr
	RcItem     rect
	ItemData   uintptr
}

func u16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		p, _ = windows.UTF16PtrFromString("?")
	}
	return p
}

// browseInfoW mirrors Win32 BROWSEINFOW for SHBrowseForFolderW.
type browseInfoW struct {
	HwndOwner      uintptr
	PidlRoot       uintptr
	PszDisplayName *uint16
	LpszTitle      *uint16
	UlFlags        uint32
	Lpfn           uintptr
	LParam         uintptr
	IImage         int32
}

var browseCallback = syscall.NewCallback(func(hwnd uintptr, msg uintptr, wParam, lParam uintptr) uintptr {
	if msg == bffmInitialized && lParam != 0 {
		// Select the current folder in the tree when the dialog opens.
		call(procSendMessageW, hwnd, bffmSetSelection, 1, lParam)
	}
	return 0
})

func browseForFolder(owner uintptr, initial string) (string, bool) {
	title := u16("Выберите папку для установки RuNET")
	initPtr := u16(initial)
	display := make([]uint16, 260)
	bi := browseInfoW{
		HwndOwner:      owner,
		PszDisplayName: &display[0],
		LpszTitle:      title,
		UlFlags:        bifReturnOnly | bifNewDialog | bifEditBox,
		Lpfn:           browseCallback,
		LParam:         uintptr(unsafe.Pointer(initPtr)),
	}
	pidl := call(procSHBrowseForFolderW, uip(unsafe.Pointer(&bi)))
	runtime.KeepAlive(title)
	runtime.KeepAlive(initPtr)
	runtime.KeepAlive(bi)
	if pidl == 0 {
		return "", false
	}
	defer call(procCoTaskMemFree, pidl)
	out := make([]uint16, 520)
	if call(procSHGetPathFromIDListW, pidl, uip(unsafe.Pointer(&out[0]))) == 0 {
		return "", false
	}
	return windows.UTF16ToString(out), true
}

func call(proc *windows.LazyProc, args ...uintptr) uintptr {
	r, _, _ := proc.Call(args...)
	return r
}

func uip(p unsafe.Pointer) uintptr { return uintptr(p) }

func ptrFromUintptr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

type installer struct {
	hwnd       uintptr
	hInst      uintptr
	scale      float64
	dpi        int32
	fontNormal uintptr
	fontSmall  uintptr
	fontBold   uintptr
	fontTitle  uintptr
	brushBg    uintptr
	brushInput uintptr

	lblTitle, lblSub, lblDesc, lblPathCap, lblStatus uintptr
	edPath                                           uintptr
	btnBrowse                                        uintptr
	chkDesktop                                       uintptr
	btnInstall, btnClose                             uintptr

	checks      map[uintptr]bool
	hover       uintptr
	installed   bool
	exePath     string
	installDir  string
	statusColor uint32
}

var current *installer

func newInstaller(dir string) *installer {
	return &installer{checks: make(map[uintptr]bool), installDir: dir, statusColor: cDim}
}

func (a *installer) sx(v int) int32 {
	if a.scale <= 0 {
		a.scale = 1
	}
	return int32(float64(v)*a.scale + 0.5)
}

func createFont(dpi int32, px int, weight int32, family string) uintptr {
	lf := logFontW{Height: -int32(float64(px)*float64(dpi)/96.0 + 0.5), Weight: weight, CharSet: 1, Quality: 5}
	name := windows.StringToUTF16(family)
	copy(lf.FaceName[:31], name)
	r := call(procCreateFontW, uintptr(lf.Height), 0, 0, 0, uintptr(lf.Weight), 0, 0, 0,
		uintptr(lf.CharSet), 0, 0, uintptr(lf.Quality), 0, uip(unsafe.Pointer(&lf.FaceName[0])))
	runtime.KeepAlive(&lf)
	return r
}

func messageBox(owner uintptr, title, text string, flags uint32) {
	pt, tt := u16(text), u16(title)
	call(procMessageBoxW, owner, uip(unsafe.Pointer(pt)), uip(unsafe.Pointer(tt)), uintptr(flags))
	runtime.KeepAlive(pt)
	runtime.KeepAlive(tt)
}

func (a *installer) getText(h uintptr) string {
	n := int(call(procGetWindowTextLengthW, h))
	if n <= 0 {
		return ""
	}
	buf := make([]uint16, n+2)
	call(procGetWindowTextW, h, uip(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}

func (a *installer) setText(h uintptr, s string) {
	p := u16(s)
	call(procSetWindowTextW, h, uip(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func (a *installer) ctrl(parent uintptr, class, text string, style, ex uint32, x, y, w, h int, id int, font uintptr) uintptr {
	cls, txt := u16(class), u16(text)
	r := call(procCreateWindowExW, uintptr(ex), uip(unsafe.Pointer(cls)), uip(unsafe.Pointer(txt)),
		uintptr(style|wsChild|wsVisible), uintptr(a.sx(x)), uintptr(a.sx(y)), uintptr(a.sx(w)), uintptr(a.sx(h)),
		parent, uintptr(id), a.hInst, 0)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(txt)
	if r != 0 && font != 0 {
		call(procSendMessageW, r, wmSetFont, font, 1)
	}
	return r
}

func (a *installer) label(text string, x, y, w, h int, font uintptr) uintptr {
	return a.ctrl(a.hwnd, "STATIC", text, ssLeft|ssNoPrefix, 0, x, y, w, h, 0, font)
}

func (a *installer) button(text string, x, y, w, h int, id int, font uintptr) uintptr {
	return a.ctrl(a.hwnd, "BUTTON", text, wsTabStop|bsOwnerDraw|bsNotify, 0, x, y, w, h, id, font)
}

func (a *installer) checkbox(text string, x, y, w, h int, id int) uintptr {
	chk := a.ctrl(a.hwnd, "BUTTON", text, wsTabStop|bsOwnerDraw|bsNotify, 0, x, y, w, h, id, a.fontNormal)
	if chk != 0 {
		a.checks[chk] = true
	}
	return chk
}

func (a *installer) createWindow(customDir string) error {
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	hdc := call(procGetDC, 0)
	dpi := int32(call(procGetDeviceCaps, hdc, 88))
	call(procReleaseDC, 0, hdc)
	if dpi <= 0 {
		dpi = 96
	}
	a.scale = float64(dpi) / 96.0
	a.dpi = dpi
	a.hInst = call(procGetModuleHandleW, 0)
	a.fontNormal = createFont(dpi, 13, fwNormal, "Segoe UI")
	a.fontSmall = createFont(dpi, 12, fwNormal, "Segoe UI")
	a.fontBold = createFont(dpi, 14, fwSemiBold, "Segoe UI")
	a.fontTitle = createFont(dpi, 22, fwBold, "Segoe UI")
	a.brushBg = call(procCreateSolidBrush, uintptr(cBg))
	a.brushInput = call(procCreateSolidBrush, uintptr(rgb(36, 40, 48)))
	a.checks = make(map[uintptr]bool)
	if customDir != "" {
		a.installDir = filepath.Clean(customDir)
	} else {
		a.installDir = defaultInstallDir()
	}

	proc := syscall.NewCallback(wndProc)
	cls := u16("RunetSetupWnd")
	icon := call(procLoadIconW, 0, 32512)
	cursor := call(procLoadCursorW, 0, 32512)
	wc := wndClassExW{CbSize: uint32(unsafe.Sizeof(wndClassExW{})), Style: 0x0003, LpfnWndProc: proc,
		HInstance: a.hInst, HIcon: icon, HCursor: cursor, HbrBackground: a.brushBg, LpszClassName: cls, HIconSm: icon}
	if call(procRegisterClassExW, uip(unsafe.Pointer(&wc))) == 0 {
		return errors.New("RegisterClassExW failed")
	}
	rc := rect{0, 0, a.sx(clientW), a.sx(clientH)}
	call(procAdjustWindowRectEx, uip(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
	sw := int(call(procGetSystemMetrics, 0))
	sh := int(call(procGetSystemMetrics, 1))
	w := int(rc.Right - rc.Left)
	h := int(rc.Bottom - rc.Top)
	x := (sw - w) / 2
	y := (sh - h) / 2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	current = a
	title := u16(windowTitle)
	hwnd := call(procCreateWindowExW, 0, uip(unsafe.Pointer(cls)), uip(unsafe.Pointer(title)),
		uintptr(style), uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0, 0, a.hInst, 0)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(title)
	if hwnd == 0 {
		return errors.New("CreateWindowExW failed")
	}
	a.hwnd = hwnd
	// Dark title bar + rounded corners (Win11) where supported.
	if procDwmSetWindowAttribute.Find() == nil {
		dark := int32(1)
		if r, _, _ := procDwmSetWindowAttrCall(hwnd, 20, &dark); r != 0 {
			_, _, _ = procDwmSetWindowAttrCall(hwnd, 19, &dark)
		}
		corner := int32(2)
		_, _, _ = procDwmSetWindowAttrCall(hwnd, 33, &corner)
	}

	a.lblTitle = a.label(appName, 28, 16, 320, 38, a.fontTitle)
	a.lblSub = a.label("Локальная сеть без VPN", 30, 54, 380, 18, a.fontSmall)
	a.lblDesc = a.label("Установка для текущего пользователя — права администратора не нужны.", 30, 84, 404, 36, a.fontNormal)
	a.lblPathCap = a.label("Папка установки:", 30, 124, 300, 16, a.fontSmall)
	a.edPath = a.ctrl(hwnd, "EDIT", a.installDir, wsTabStop|esAutoHScroll, 0, 30, 142, 332, 28, idPath, a.fontNormal)
	if a.edPath != 0 {
		ml := a.sx(8)
		call(procSendMessageW, a.edPath, emSetMargins, ecLeftRight, uintptr(ml)|uintptr(ml)<<16)
	}
	a.btnBrowse = a.button("Обзор…", 370, 141, 68, 30, idBrowse, a.fontNormal)
	a.chkDesktop = a.checkbox("Создать ярлык на рабочем столе", 30, 184, 380, 24, idDesktop)
	a.lblStatus = a.label("", 30, 214, 404, 36, a.fontBold)
	a.btnInstall = a.button("Установить", 30, 262, 210, 40, idInstall, a.fontBold)
	a.btnClose = a.button("Закрыть", 254, 262, 120, 40, idClose, a.fontNormal)
	call(procSetTimer, hwnd, timerHover, 200, 0)
	return nil
}

func procDwmSetWindowAttrCall(hwnd uintptr, attr uint32, v *int32) (uintptr, uintptr, error) {
	r, _, e := procDwmSetWindowAttribute.Call(hwnd, uintptr(attr), uintptr(unsafe.Pointer(v)), 4)
	return r, 0, e
}

func (a *installer) loop() {
	call(procShowWindow, a.hwnd, swShow)
	call(procUpdateWindow, a.hwnd)
	call(procSetForegroundWindow, a.hwnd)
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

func (a *installer) doInstall() {
	if a.installed {
		// "Запустить RuNET"
		if a.exePath != "" {
			cmd := exec.Command(a.exePath)
			cmd.Dir = filepath.Dir(a.exePath)
			_ = cmd.Start()
		}
		call(procDestroyWindow, a.hwnd)
		return
	}
	// Destination chosen by the user (prefilled with the default folder and
	// editable, or selected via "Обзор…").
	dir := strings.TrimSpace(a.getText(a.edPath))
	if dir == "" {
		dir = a.installDir
	}
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		a.installError("Укажите полный путь к папке (например, D:\\Apps\\RuNET)")
		return
	}
	if fi, statErr := os.Stat(dir); statErr == nil && !fi.IsDir() {
		a.installError("Путь указывает на файл — выберите папку")
		return
	}
	a.statusColor = cDim
	a.setText(a.lblStatus, "Установка…")
	call(procEnableWindow, a.btnInstall, 0)
	call(procEnableWindow, a.btnBrowse, 0)
	call(procEnableWindow, a.edPath, 0)
	call(procUpdateWindow, a.hwnd)
	exePath, err := installTo(dir, a.checks[a.chkDesktop], true)
	if err != nil {
		call(procEnableWindow, a.btnInstall, 1)
		call(procEnableWindow, a.btnBrowse, 1)
		call(procEnableWindow, a.edPath, 1)
		a.installError("Ошибка установки: " + err.Error())
		return
	}
	a.installed = true
	a.exePath = exePath
	a.installDir = dir
	a.statusColor = cGreen
	a.setText(a.lblStatus, "Готово! RuNET установлен в "+dir)
	a.setText(a.btnInstall, "Запустить RuNET")
	a.setText(a.btnClose, "Закрыть")
	call(procEnableWindow, a.btnInstall, 1)
	call(procInvalidateRect, a.lblStatus, 0, 1)
	call(procInvalidateRect, a.btnInstall, 0, 0)
}

func (a *installer) installError(msg string) {
	a.statusColor = cRed
	a.setText(a.lblStatus, msg)
	call(procInvalidateRect, a.lblStatus, 0, 1)
}

func (a *installer) browseFolder() {
	if a.installed {
		return
	}
	cur := strings.TrimSpace(a.getText(a.edPath))
	if cur == "" {
		cur = a.installDir
	}
	if dir, ok := browseForFolder(a.hwnd, cur); ok && strings.TrimSpace(dir) != "" {
		a.setText(a.edPath, dir)
	}
}

func (a *installer) onCommand(id int) {
	switch id {
	case idInstall:
		a.doInstall()
	case idClose:
		call(procDestroyWindow, a.hwnd)
	case idDesktop:
		a.checks[a.chkDesktop] = !a.checks[a.chkDesktop]
		call(procInvalidateRect, a.chkDesktop, 0, 0)
	case idBrowse:
		a.browseFolder()
	}
}

func (a *installer) updateHover() {
	var pt point
	if call(procGetCursorPos, uip(unsafe.Pointer(&pt))) == 0 {
		return
	}
	packed := uintptr(uint64(uint32(pt.X)) | uint64(uint32(pt.Y))<<32)
	h := call(procWindowFromPoint, packed)
	if h != a.chkDesktop && h != a.btnInstall && h != a.btnClose && h != a.btnBrowse {
		h = 0
	}
	if h == a.hover {
		return
	}
	old := a.hover
	a.hover = h
	if old != 0 {
		call(procInvalidateRect, old, 0, 0)
	}
	if h != 0 {
		call(procInvalidateRect, h, 0, 0)
	}
}

func (a *installer) fillRound(hdc uintptr, rc rect, radius int32, fill, border uint32) {
	br := call(procCreateSolidBrush, uintptr(fill))
	pen := call(procCreatePen, psSolid, 1, uintptr(border))
	oldBr := call(procSelectObject, hdc, br)
	oldPen := call(procSelectObject, hdc, pen)
	d := radius * 2
	call(procRoundRect, hdc, uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom), uintptr(d), uintptr(d))
	call(procSelectObject, hdc, oldBr)
	call(procSelectObject, hdc, oldPen)
	call(procDeleteObject, pen)
	call(procDeleteObject, br)
}

func drawText(hdc uintptr, r rect, text string, color uint32, flags uintptr) {
	u, _ := windows.UTF16FromString(text)
	if len(u) > 1 {
		call(procSetBkMode, hdc, transparent)
		call(procSetTextColor, hdc, uintptr(color))
		call(procDrawTextW, hdc, uip(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uip(unsafe.Pointer(&r)), flags)
	}
	runtime.KeepAlive(u)
}

func (a *installer) onDrawItem(lParam uintptr) bool {
	if lParam == 0 {
		return false
	}
	dis := (*drawItemStruct)(ptrFromUintptr(lParam))
	if dis.CtlType != odtButton || dis.HDC == 0 {
		return false
	}
	hdc := dis.HDC
	hfont := call(procSendMessageW, dis.HwndItem, wmGetFont, 0, 0)
	oldFont := uintptr(0)
	if hfont != 0 {
		oldFont = call(procSelectObject, hdc, hfont)
	}
	defer func() {
		if oldFont != 0 {
			call(procSelectObject, hdc, oldFont)
		}
	}()
	disabled := dis.ItemState&odsDisabled != 0
	pressed := dis.ItemState&odsSelected != 0
	focused := dis.ItemState&odsFocus != 0
	hovered := a.hover == dis.HwndItem && !disabled
	text := a.getText(dis.HwndItem)
	if dis.HwndItem == a.chkDesktop {
		a.drawCheck(hdc, dis.RcItem, text, a.checks[dis.HwndItem], hovered, focused)
		return true
	}
	primary := dis.HwndItem == a.btnInstall
	var bg, fg, border uint32
	if primary {
		bg, fg, border = cAccent, rgb(255, 255, 255), cAccent
		if disabled {
			bg, fg, border = rgb(44, 52, 70), cDis, rgb(44, 52, 70)
		} else if pressed {
			bg, border = cAccLo, cAccLo
		} else if hovered {
			bg, border = cAccHi, cAccHi
		}
	} else {
		bg, fg, border = cSurf, cText, cBorder
		if pressed {
			bg = rgb(38, 42, 51)
		} else if hovered {
			bg, border = cSurfHi, rgb(75, 84, 102)
		}
	}
	if focused && !disabled {
		border = cAccHi
	}
	a.fillRound(hdc, dis.RcItem, a.sx(8), bg, border)
	drawText(hdc, dis.RcItem, text, fg, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
	return true
}

func (a *installer) drawCheck(hdc uintptr, rc rect, text string, checked, hovered, focused bool) {
	box := a.sx(18)
	top := rc.Top + (rc.Bottom-rc.Top-box)/2
	brc := rect{rc.Left, top, rc.Left + box, top + box}
	bg, border := rgb(36, 40, 48), cBorder
	if checked {
		bg, border = cAccent, cAccent
	} else if hovered {
		border = cAccHi
	}
	if focused {
		border = cAccHi
	}
	a.fillRound(hdc, brc, a.sx(5), bg, border)
	if checked {
		pen := call(procCreatePen, psSolid, 2, uintptr(rgb(255, 255, 255)))
		old := call(procSelectObject, hdc, pen)
		w := float64(brc.Right - brc.Left)
		h := float64(brc.Bottom - brc.Top)
		x0, y0 := float64(brc.Left), float64(brc.Top)
		call(procMoveToEx, hdc, uintptr(int32(x0+0.25*w)), uintptr(int32(y0+0.52*h)), 0)
		call(procLineTo, hdc, uintptr(int32(x0+0.43*w)), uintptr(int32(y0+0.71*h)))
		call(procLineTo, hdc, uintptr(int32(x0+0.76*w)), uintptr(int32(y0+0.30*h)))
		call(procSelectObject, hdc, old)
		call(procDeleteObject, pen)
	}
	tr := rect{brc.Right + a.sx(10), rc.Top, rc.Right, rc.Bottom}
	drawText(hdc, tr, text, cText, dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
}

func wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	a := current
	switch message {
	case wmCommand:
		if a != nil && int(wParam&0xFFFF) != 0 {
			a.onCommand(int(wParam & 0xFFFF))
			return 0
		}
	case wmDrawItem:
		if a != nil && a.onDrawItem(lParam) {
			return 1
		}
	case wmTimer:
		if a != nil {
			a.updateHover()
			return 0
		}
	case wmCtlColorStatic, wmCtlColorBtn:
		if a != nil && wParam != 0 {
			call(procSetBkColor, wParam, uintptr(cBg))
			color := cText
			if lParam == a.lblTitle {
				color = cAccent
			} else if lParam == a.lblSub || lParam == a.lblPathCap {
				color = cDim
			} else if lParam == a.lblStatus && a.statusColor != 0 {
				color = a.statusColor
			}
			call(procSetTextColor, wParam, uintptr(color))
			return a.brushBg
		}
	case wmCtlColorEdit:
		if a != nil && wParam != 0 {
			call(procSetBkColor, wParam, uintptr(rgb(36, 40, 48)))
			call(procSetTextColor, wParam, uintptr(cText))
			return a.brushInput
		}
	case wmClose:
		if a != nil {
			call(procKillTimer, hwnd, timerHover)
		}
		call(procDestroyWindow, hwnd)
		return 0
	case wmDestroy:
		call(procKillTimer, hwnd, timerHover)
		call(procPostQuitMessage, 0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}
