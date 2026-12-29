// Package ui implements the native Windows GUI using only Win32 APIs through
// golang.org/x/sys/windows (no C compiler, no WebView, no third-party UI kit).
package ui

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	uxtheme  = windows.NewLazySystemDLL("uxtheme.dll")
)

var (
	procRegisterClassExW       = user32.NewProc("RegisterClassExW")
	procCreateWindowExW        = user32.NewProc("CreateWindowExW")
	procDefWindowProcW         = user32.NewProc("DefWindowProcW")
	procDestroyWindow          = user32.NewProc("DestroyWindow")
	procShowWindow             = user32.NewProc("ShowWindow")
	procUpdateWindow           = user32.NewProc("UpdateWindow")
	procGetMessageW            = user32.NewProc("GetMessageW")
	procTranslateMessage       = user32.NewProc("TranslateMessage")
	procDispatchMessageW       = user32.NewProc("DispatchMessageW")
	procPostQuitMessage        = user32.NewProc("PostQuitMessage")
	procSendMessageW           = user32.NewProc("SendMessageW")
	procPostMessageW           = user32.NewProc("PostMessageW")
	procSetWindowTextW         = user32.NewProc("SetWindowTextW")
	procGetWindowTextW         = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW   = user32.NewProc("GetWindowTextLengthW")
	procGetClientRect          = user32.NewProc("GetClientRect")
	procMoveWindow             = user32.NewProc("MoveWindow")
	procAdjustWindowRectEx     = user32.NewProc("AdjustWindowRectEx")
	procSetTimer               = user32.NewProc("SetTimer")
	procKillTimer              = user32.NewProc("KillTimer")
	procSetFocus               = user32.NewProc("SetFocus")
	procEnableWindow           = user32.NewProc("EnableWindow")
	procIsWindowEnabled        = user32.NewProc("IsWindowEnabled")
	procLoadCursorW            = user32.NewProc("LoadCursorW")
	procLoadIconW              = user32.NewProc("LoadIconW")
	procMessageBoxW            = user32.NewProc("MessageBoxW")
	procSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	procGetSystemMetrics       = user32.NewProc("GetSystemMetrics")
	procGetDC                  = user32.NewProc("GetDC")
	procReleaseDC              = user32.NewProc("ReleaseDC")
	procOpenClipboard          = user32.NewProc("OpenClipboard")
	procCloseClipboard         = user32.NewProc("CloseClipboard")
	procEmptyClipboard         = user32.NewProc("EmptyClipboard")
	procSetClipboardData       = user32.NewProc("SetClipboardData")
	procGetClipboardData       = user32.NewProc("GetClipboardData")
	procIsClipboardFormatAvail = user32.NewProc("IsClipboardFormatAvailable")
	procSetWindowLongPtrW      = user32.NewProc("SetWindowLongPtrW")
	procGetWindowLongPtrW      = user32.NewProc("GetWindowLongPtrW")
	procGetWindowRect          = user32.NewProc("GetWindowRect")
	procInvalidateRect         = user32.NewProc("InvalidateRect")
	procSystemParametersInfoW  = user32.NewProc("SystemParametersInfoW")
	procSetWindowPos           = user32.NewProc("SetWindowPos")
	procGetFocus               = user32.NewProc("GetFocus")
	procGetCursorPos           = user32.NewProc("GetCursorPos")
	procWindowFromPoint        = user32.NewProc("WindowFromPoint")
	procDrawTextW              = user32.NewProc("DrawTextW")
	procSetWindowTheme         = uxtheme.NewProc("SetWindowTheme")
	procDwmSetWindowAttribute  = dwmapi.NewProc("DwmSetWindowAttribute")
	procCreatePen              = gdi32.NewProc("CreatePen")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procRoundRect              = gdi32.NewProc("RoundRect")
	procSetBkMode              = gdi32.NewProc("SetBkMode")
	procMoveToEx               = gdi32.NewProc("MoveToEx")
	procLineTo                 = gdi32.NewProc("LineTo")
	procFillRect               = user32.NewProc("FillRect")
	procCallWindowProcW        = user32.NewProc("CallWindowProcW")

	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procGetSysColorBrush = user32.NewProc("GetSysColorBrush")
	procSetTextColor     = gdi32.NewProc("SetTextColor")
	procSetBkColor       = gdi32.NewProc("SetBkColor")
	procGetDeviceCaps    = gdi32.NewProc("GetDeviceCaps")

	procInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
)

// Window styles and messages.
const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsTabStop      = 0x00010000
	wsGroup        = 0x00020000
	wsVScroll      = 0x00200000
	wsHScroll      = 0x00100000
	wsBorder       = 0x00800000
	wsExClientEdge = 0x00000200
	wsExControlPar = 0x00000040
	wsExAppWindow  = 0x00040000

	wmCreate         = 0x0001
	wmDestroy        = 0x0002
	wmSize           = 0x0005
	wmSetFont        = 0x0030
	wmGetFont        = 0x0031
	wmDrawItem       = 0x002B
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmClose          = 0x0010
	wmNotify         = 0x004E
	wmCtlColorStatic = 0x0138
	wmCtlColorEdit   = 0x0133
	wmCtlColorBtn    = 0x0135
	wmApp            = 0x8000

	swHide = 0
	swShow = 5

	smCxScreen = 0
	smCyScreen = 1
	smCxIcon   = 11
	smCyIcon   = 12

	colorBtnFace = 15
	colorWindow  = 5

	gwlpUserData = ^uintptr(0) - 20 // -21

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	mbOK            = 0x0
	mbIconError     = 0x10
	mbIconWarning   = 0x30
	mbIconInfo      = 0x40
	mbSetForeground = 0x10000

	swpNoSize     = 0x0001
	swpNoMove     = 0x0002
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010

	transparent = 1
)

// Control styles.
const (
	bsPushButton = 0x0000
	bsDefPushBtn = 0x0001
	bsCheckBox   = 0x0002
	bsAutoCheck  = 0x0003
	bsGroupBox   = 0x0007
	bsOwnerDraw  = 0x000B
	bsLeftText   = 0x0020
	bsNotify     = 0x2000

	odsSelected = 0x0001
	odsDisabled = 0x0004
	odsFocus    = 0x0010
	odtButton   = 4

	dtCenter      = 0x00000001
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtNoPrefix    = 0x00000800
	dtEndEllipsis = 0x00008000
	psSolid       = 0

	esLeft        = 0x0000
	esCenter      = 0x0001
	esRight       = 0x0002
	esMultiline   = 0x0004
	esAutoHScroll = 0x0080
	esAutoVScroll = 0x0040
	esPassword    = 0x0020
	esReadOnly    = 0x0800
	esWantReturn  = 0x1000
	esNumber      = 0x2000

	ssLeft     = 0x0000
	ssCenter   = 0x0001
	ssRight    = 0x0002
	ssNoPrefix = 0x0080
	ssSunken   = 0x00001000

	bmGetCheck = 0x00F0
	bmSetCheck = 0x00F1
	bmClick    = 0x00F5

	bstUnchecked = 0
	bstChecked   = 1

	emSetSel       = 0x00B1
	emSetLimitText = 0x00C5
	emSetCueBanner = 0x1501
	emReplaceSel   = 0x00C2
	emScrollCaret  = 0x00B7
	emSetMargins   = 0x00D3
	ecLeftMargin   = 0x0001
	ecRightMargin  = 0x0002

	nmCustomDraw       = -12
	cddsPrePaint       = 0x00000001
	cddsItemPrePaint   = 0x00010001
	cdrfDoDefault      = 0x00000000
	cdrfNewFont        = 0x00000002
	cdrfSkipDefault    = 0x00000004
	cdrfNotifyItemDraw = 0x00000020

	bnClicked = 0

	lvsReport        = 0x0001
	lvsSingleSel     = 0x0004
	lvsShowSelAlways = 0x0008
	lvsNoSortHeader  = 0x8000

	lvsExFullRowSelect = 0x00000020
	lvsExGridLines     = 0x00000001
	lvsExDoubleBuffer  = 0x00010000

	lvmFirst          = 0x1000
	lvmSetBkColor     = lvmFirst + 1
	lvmDeleteAll      = lvmFirst + 9
	lvmGetNextItem    = lvmFirst + 12
	lvmGetHeader      = lvmFirst + 31
	lvmSetTextColor   = lvmFirst + 36
	lvmSetTextBkColor = lvmFirst + 38
	lvmSetItemState   = lvmFirst + 43
	lvmInsertItemW    = lvmFirst + 77
	lvmInsertColW     = lvmFirst + 97
	lvmSetItemTextW   = lvmFirst + 116

	lvmSetExtendedStyle = lvmFirst + 54
	lvniSelected        = 0x0002
	lvifText            = 0x0001
	lvcfFmt             = 0x0001
	lvcfWidth           = 0x0002
	lvcfText            = 0x0004
	lvcfSubItem         = 0x0008
	lvifState           = 0x0008
	lvisSelected        = 0x0002
	lvisFocused         = 0x0001

	tcmFirst       = 0x1300
	tcmGetCurSel   = tcmFirst + 11
	tcmSetCurSel   = tcmFirst + 12
	tcmAdjustRect  = tcmFirst + 40
	tcmInsertItemW = tcmFirst + 62

	tcnFirst     = -550
	tcnSelChange = tcnFirst - 1

	tcifText  = 0x0001
	tcifImage = 0x0002

	iccListViewClasses = 0x00000001
	iccTabClasses      = 0x00000008
	iccStandardClasses = 0x00004000

	fwNormal   = 400
	fwMedium   = 500
	fwSemiBold = 600
	fwBold     = 700

	defaultCharset    = 1
	outDefaultPrecis  = 0
	clipDefaultPrecis = 0
	clearTypeQuality  = 5
	defaultPitch      = 0
	ffDontCare        = 0

	spiGetWorkArea = 0x0030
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

type point struct {
	X, Y int32
}

type rect struct {
	Left, Top, Right, Bottom int32
}

type nmhdr struct {
	HwndFrom uintptr
	IdFrom   uintptr
	Code     int32
	_        int32
}

// nmCustomDrawData mirrors Win32 NMCUSTOMDRAW (x64 layout) for WM_NOTIFY.
type nmCustomDrawData struct {
	Hdr         nmhdr
	DwDrawStage uint32
	Hdc         uintptr
	Rc          rect
	DwItemSpec  uintptr
	UItemState  uint32
	LItemlParam uintptr
}

// drawItemStruct mirrors Win32 DRAWITEMSTRUCT (x64 layout) for WM_DRAWITEM.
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

type initCommonControlsEx struct {
	Size uint32
	ICC  uint32
}

type lvColumnW struct {
	Mask       uint32
	Fmt        int32
	Cx         int32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	IOrder     int32
	CxMin      int32
	CxDefault  int32
	CxIdeal    int32
}

type lvItemW struct {
	Mask       uint32
	IItem      int32
	ISubItem   int32
	State      uint32
	StateMask  uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
	IIndent    int32
	IGroupID   int32
	CColumns   uint32
	PuColumns  *uint32
	PiColFmt   *int32
	IGroup     int32
}

type tcItemW struct {
	Mask       uint32
	DwState    uint32
	DwStateMsk uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
}

func u16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		p, _ = windows.UTF16PtrFromString("?")
	}
	return p
}

func call(proc *windows.LazyProc, args ...uintptr) uintptr {
	r, _, _ := proc.Call(args...)
	return r
}

func uip(p unsafe.Pointer) uintptr { return uintptr(p) }

// ptrFromUintptr converts an address returned by a Win32 API (GlobalLock,
// lParam, ...) back into a pointer. The intermediate pointer-to-pointer cast
// keeps it valid for the GC and transparent to go vet's unsafeptr check.
func ptrFromUintptr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func initCommonControls() {
	icc := initCommonControlsEx{Size: uint32(unsafe.Sizeof(initCommonControlsEx{})), ICC: iccListViewClasses | iccTabClasses | iccStandardClasses}
	call(procInitCommonControlsEx, uip(unsafe.Pointer(&icc)))
}

func createFont(dpi int32, px int, weight int32, family string) uintptr {
	lf := logFontW{
		Height:         -int32(float64(px)*float64(dpi)/96.0 + 0.5),
		Weight:         weight,
		CharSet:        defaultCharset,
		OutPrecision:   outDefaultPrecis,
		ClipPrecision:  clipDefaultPrecis,
		Quality:        clearTypeQuality,
		PitchAndFamily: defaultPitch | ffDontCare,
	}
	name := windows.StringToUTF16(family)
	copy(lf.FaceName[:31], name)
	r := call(procCreateFontW,
		uintptr(lf.Height), 0, 0, 0, uintptr(lf.Weight),
		0, 0, 0, uintptr(lf.CharSet), uintptr(lf.OutPrecision), uintptr(lf.ClipPrecision),
		uintptr(lf.Quality), uintptr(lf.PitchAndFamily), uip(unsafe.Pointer(&lf.FaceName[0])))
	runtime.KeepAlive(&lf)
	return r
}

func deleteObject(h uintptr) {
	if h != 0 {
		call(procDeleteObject, h)
	}
}

func createSolidBrush(r, g, b byte) uintptr {
	return call(procCreateSolidBrush, uintptr(r)|uintptr(g)<<8|uintptr(b)<<16)
}

func systemDPI() int32 {
	hdc := call(procGetDC, 0)
	if hdc == 0 {
		return 96
	}
	defer call(procReleaseDC, 0, hdc)
	dpi := int32(call(procGetDeviceCaps, hdc, 88)) // LOGPIXELSX
	if dpi <= 0 {
		return 96
	}
	return dpi
}

func messageBox(owner uintptr, title, text string, flags uint32) {
	pt, tt := u16(text), u16(title)
	call(procMessageBoxW, owner, uip(unsafe.Pointer(pt)), uip(unsafe.Pointer(tt)), uintptr(flags))
	runtime.KeepAlive(pt)
	runtime.KeepAlive(tt)
}

func clipboardSetText(owner uintptr, text string) error {
	u, _ := windows.UTF16FromString(text)
	opened := false
	for i := 0; i < 25; i++ {
		if r := call(procOpenClipboard, owner); r != 0 {
			opened = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !opened {
		return errors.New("буфер обмена занят другим приложением")
	}
	defer call(procCloseClipboard)
	call(procEmptyClipboard)
	h := call(procGlobalAlloc, gmemMoveable, uintptr(len(u))*2)
	if h == 0 {
		return errors.New("не удалось выделить память для буфера обмена")
	}
	p := call(procGlobalLock, h)
	if p == 0 {
		call(procGlobalFree, h)
		return errors.New("не удалось заблокировать буфер обмена")
	}
	dst := unsafe.Slice((*uint16)(ptrFromUintptr(p)), len(u))
	copy(dst, u)
	call(procGlobalUnlock, h)
	if r := call(procSetClipboardData, cfUnicodeText, h); r == 0 {
		call(procGlobalFree, h)
		return errors.New("не удалось записать текст в буфер обмена")
	}
	return nil
}

func clipboardGetText(owner uintptr) (string, error) {
	if r := call(procIsClipboardFormatAvail, cfUnicodeText); r == 0 {
		return "", errors.New("в буфере обмена нет текста")
	}
	opened := false
	for i := 0; i < 25; i++ {
		if r := call(procOpenClipboard, owner); r != 0 {
			opened = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !opened {
		return "", errors.New("буфер обмена занят другим приложением")
	}
	defer call(procCloseClipboard)
	h := call(procGetClipboardData, cfUnicodeText)
	if h == 0 {
		return "", errors.New("в буфере обмена нет текста")
	}
	p := call(procGlobalLock, h)
	if p == 0 {
		return "", errors.New("не удалось прочитать буфер обмена")
	}
	defer call(procGlobalUnlock, h)
	ptr := (*uint16)(ptrFromUintptr(p))
	n := 0
	for n < 1<<20 {
		if *(*uint16)(unsafe.Add(unsafe.Pointer(ptr), uintptr(n)*2)) == 0 {
			break
		}
		n++
	}
	return windows.UTF16ToString(unsafe.Slice(ptr, n)), nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprint(err)
}
