package ui

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Dark modern palette (COLORREF = 0x00BBGGRR).
var (
	colBg           = rgb(24, 26, 31)  // window background
	colSurface      = rgb(31, 34, 41)  // buttons / cards
	colSurfaceHi    = rgb(47, 52, 64)  // hovered secondary button
	colSurfaceLo    = rgb(38, 42, 51)  // pressed secondary button
	colInputBg      = rgb(36, 40, 48)  // edit fields / console
	colListBg       = rgb(27, 30, 36)  // list view background
	colBorder       = rgb(55, 61, 74)  // subtle border
	colBorderHi     = rgb(75, 84, 102) // hovered border
	colText         = rgb(232, 234, 237)
	colTextDim      = rgb(154, 161, 173)
	colTextDisabled = rgb(107, 114, 128)
	colAccent       = rgb(79, 141, 255)
	colAccentHi     = rgb(106, 160, 255)
	colAccentLo     = rgb(59, 120, 232)
	colDanger       = rgb(248, 113, 113)
	colDangerBg     = rgb(58, 36, 40)
	colDangerBgHi   = rgb(68, 42, 46)
)

func rgb(r, g, b byte) uint32 {
	return uint32(r) | uint32(g)<<8 | uint32(b)<<16
}

type buttonKind int

const (
	btnSecondary buttonKind = iota
	btnPrimary
	btnDanger
)

// defaultButtonKind maps button control IDs to visual styles.
func defaultButtonKind(id int) buttonKind {
	switch id {
	case idLoginBtn, idCreate, idJoinConnect, idAdmit, idCopyReply, idAccAdd, idSetDone, idPortAdd:
		return btnPrimary
	case idLeave, idKick, idAccRemove:
		return btnDanger
	}
	return btnSecondary
}

// uxtheme.dll exports the dark-mode helpers (SetPreferredAppMode ordinal 135,
// AllowDarkModeForWindow ordinal 133) by ordinal only on Windows 10 1809+ and
// Windows 11. Missing exports are ignored: the app still paints its own dark
// controls, this only darkens system parts (list headers, scrollbars, title
// bars).
var (
	uxAllowDarkWindow uintptr
)

// enableProcessDarkMode asks Common Controls for their dark variants. Must run
// once before any window is created.
func enableProcessDarkMode() {
	_ = uxtheme.Load()
	if addr, err := windows.GetProcAddressByOrdinal(windows.Handle(uxtheme.Handle()), 135); err == nil {
		syscall.SyscallN(addr, 2) // ForceDark
	}
	if addr, err := windows.GetProcAddressByOrdinal(windows.Handle(uxtheme.Handle()), 133); err == nil {
		uxAllowDarkWindow = addr
	}
}

// allowDarkWindow opts one window into the OS dark control theme.
func allowDarkWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	if uxAllowDarkWindow != 0 {
		syscall.SyscallN(uxAllowDarkWindow, hwnd, 1)
	}
	if procSetWindowTheme.Find() == nil {
		theme := u16("DarkMode_Explorer")
		call(procSetWindowTheme, hwnd, uip(unsafe.Pointer(theme)), 0)
		runtime.KeepAlive(theme)
	}
}

// applyWindowChrome enables the dark title bar (Windows 10 2004+ / Windows 11)
// and rounded window corners (Windows 11). Unsupported attributes are ignored.
func applyWindowChrome(hwnd uintptr) {
	allowDarkWindow(hwnd)
	if procDwmSetWindowAttribute.Find() != nil {
		return
	}
	dark := int32(1)
	r, _, _ := procDwmSetWindowAttribute.Call(hwnd, 20, uintptr(unsafe.Pointer(&dark)), 4)
	if r != 0 {
		procDwmSetWindowAttribute.Call(hwnd, 19, uintptr(unsafe.Pointer(&dark)), 4)
	}
	corner := int32(2) // DWMWCP_ROUND
	procDwmSetWindowAttribute.Call(hwnd, 33, uintptr(unsafe.Pointer(&corner)), 4)
}

// fillRoundRect draws a rounded filled rectangle with a 1px border.
func fillRoundRect(hdc uintptr, rc rect, radius int32, fill, border uint32, borderWidth int) {
	br := createSolidBrush(byte(fill), byte(fill>>8), byte(fill>>16))
	pen := call(procCreatePen, psSolid, uintptr(borderWidth), uintptr(border))
	oldBr := call(procSelectObject, hdc, br)
	oldPen := call(procSelectObject, hdc, pen)
	d := radius * 2
	call(procRoundRect, hdc, uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom), uintptr(d), uintptr(d))
	call(procSelectObject, hdc, oldBr)
	call(procSelectObject, hdc, oldPen)
	deleteObject(pen)
	deleteObject(br)
}

func drawLabelText(hdc uintptr, r rect, text string, color uint32, flags uintptr) {
	u, _ := windows.UTF16FromString(text)
	if len(u) > 1 {
		call(procSetBkMode, hdc, transparent)
		call(procSetTextColor, hdc, uintptr(color))
		call(procDrawTextW, hdc, uip(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uip(unsafe.Pointer(&r)), flags)
	}
	runtime.KeepAlive(u)
}

func insetRect(rc rect, dx, dy int32) rect {
	return rect{Left: rc.Left + dx, Top: rc.Top + dy, Right: rc.Right - dx, Bottom: rc.Bottom - dy}
}

// onDrawItem handles WM_DRAWITEM for owner-drawn buttons and checkboxes.
func (a *application) onDrawItem(lParam uintptr) bool {
	if lParam == 0 {
		return false
	}
	dis := (*drawItemStruct)(ptrFromUintptr(lParam))
	if dis.CtlType != odtButton || dis.HwndItem == 0 || dis.HDC == 0 {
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
	hovered := a.hoverBtn == dis.HwndItem && !disabled
	text := a.getText(dis.HwndItem)

	if _, isChk := a.checks[dis.HwndItem]; isChk {
		a.drawCheckbox(hdc, dis.RcItem, text, a.checks[dis.HwndItem], disabled, hovered, focused)
		return true
	}
	if kind, ok := a.btnKinds[dis.HwndItem]; ok {
		a.drawButton(hdc, dis.RcItem, text, kind, disabled, pressed, hovered, focused)
		return true
	}
	return false
}

func (a *application) drawButton(hdc uintptr, rc rect, text string, kind buttonKind, disabled, pressed, hovered, focused bool) {
	var bg, fg, border uint32
	switch kind {
	case btnPrimary:
		bg, fg, border = colAccent, rgb(255, 255, 255), colAccent
		if disabled {
			bg, fg, border = rgb(44, 52, 70), colTextDisabled, rgb(44, 52, 70)
		} else if pressed {
			bg, border = colAccentLo, colAccentLo
		} else if hovered {
			bg, border = colAccentHi, colAccentHi
		}
	case btnDanger:
		bg, fg, border = colSurface, colDanger, colBorder
		if disabled {
			bg, fg, border = colBg, colTextDisabled, colBorder
		} else if pressed {
			bg, border = colDangerBg, rgb(120, 70, 74)
		} else if hovered {
			bg, border = colDangerBgHi, rgb(120, 70, 74)
		}
	default:
		bg, fg, border = colSurface, colText, colBorder
		if disabled {
			bg, fg, border = colBg, colTextDisabled, colBorder
		} else if pressed {
			bg, border = colSurfaceLo, colBorderHi
		} else if hovered {
			bg, border = colSurfaceHi, colBorderHi
		}
	}
	if focused && !disabled {
		border = colAccentHi
	}
	bw := 1
	if a.scale >= 1.4 {
		bw = 2
	}
	fillRoundRect(hdc, rc, a.sx(8), bg, border, bw)
	tr := rc
	if pressed {
		tr.Top++
		tr.Bottom++
	}
	drawLabelText(hdc, tr, text, fg, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
}

func (a *application) drawCheckbox(hdc uintptr, rc rect, text string, checked, disabled, hovered, focused bool) {
	box := a.sx(18)
	if h := rc.Bottom - rc.Top; h-4 < box {
		box = h - 4
	}
	if box < 10 {
		box = 10
	}
	top := rc.Top + (rc.Bottom-rc.Top-box)/2
	brc := rect{Left: rc.Left, Top: top, Right: rc.Left + box, Bottom: top + box}

	bg, border := colInputBg, colBorder
	if checked {
		bg, border = colAccent, colAccent
	} else if hovered && !disabled {
		border = colAccentHi
	}
	if disabled {
		bg, border = colBg, colBorder
	}
	if focused && !disabled {
		border = colAccentHi
	}
	bw := 1
	if a.scale >= 1.4 {
		bw = 2
	}
	fillRoundRect(hdc, brc, a.sx(5), bg, border, bw)

	if checked {
		penColor := uintptr(rgb(255, 255, 255))
		if disabled {
			penColor = uintptr(colTextDisabled)
		}
		penW := int32(2)
		if a.scale >= 1.5 {
			penW = 3
		}
		pen := call(procCreatePen, psSolid, uintptr(penW), penColor)
		oldPen := call(procSelectObject, hdc, pen)
		w := float64(brc.Right - brc.Left)
		h := float64(brc.Bottom - brc.Top)
		x0, y0 := float64(brc.Left), float64(brc.Top)
		call(procMoveToEx, hdc, uintptr(int32(x0+0.25*w)), uintptr(int32(y0+0.52*h)), 0)
		call(procLineTo, hdc, uintptr(int32(x0+0.43*w)), uintptr(int32(y0+0.71*h)))
		call(procLineTo, hdc, uintptr(int32(x0+0.76*w)), uintptr(int32(y0+0.30*h)))
		call(procSelectObject, hdc, oldPen)
		deleteObject(pen)
	}

	tr := rect{Left: brc.Right + a.sx(10), Top: rc.Top, Right: rc.Right, Bottom: rc.Bottom}
	color := colText
	if disabled {
		color = colTextDisabled
	}
	flags := uintptr(dtVCenter | dtSingleLine | dtEndEllipsis | dtNoPrefix)
	drawLabelText(hdc, tr, text, color, flags)
}

// onNotify handles NM_CUSTOMDRAW for list-view headers: the system header
// ignores the dark theme on most Windows builds, so its items are painted
// manually (dark surface, dim column captions, thin bottom separator).
func (a *application) onNotify(lParam uintptr) (uintptr, bool) {
	if lParam == 0 {
		return 0, false
	}
	hdr := (*nmhdr)(ptrFromUintptr(lParam))
	if hdr.Code != nmCustomDraw {
		return 0, false
	}
	titles, ok := a.hdrTitles[hdr.HwndFrom]
	if !ok {
		return 0, false
	}
	cd := (*nmCustomDrawData)(ptrFromUintptr(lParam))
	switch cd.DwDrawStage {
	case cddsPrePaint:
		return cdrfNotifyItemDraw, true
	case cddsItemPrePaint:
		hdc := cd.Hdc
		if hdc == 0 {
			return cdrfDoDefault, true
		}
		rc := cd.Rc
		fillRectColor(hdc, rc, colSurface)
		// Bottom separator line.
		sep := rect{Left: rc.Left, Top: rc.Bottom - 1, Right: rc.Right, Bottom: rc.Bottom}
		fillRectColor(hdc, sep, colBorder)
		// Column caption.
		idx := int(cd.DwItemSpec)
		if idx >= 0 && idx < len(titles) && titles[idx] != "" {
			hfont := call(procSendMessageW, hdr.HwndFrom, wmGetFont, 0, 0)
			oldFont := uintptr(0)
			if hfont != 0 {
				oldFont = call(procSelectObject, hdc, hfont)
			}
			tr := rect{Left: rc.Left + a.sx(8), Top: rc.Top, Right: rc.Right - a.sx(4), Bottom: rc.Bottom - 2}
			drawLabelText(hdc, tr, titles[idx], colTextDim, 0|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
			if oldFont != 0 {
				call(procSelectObject, hdc, oldFont)
			}
		}
		return cdrfSkipDefault, true
	}
	return cdrfDoDefault, true
}

func fillRectColor(hdc uintptr, rc rect, color uint32) {
	br := createSolidBrush(byte(color), byte(color>>8), byte(color>>16))
	call(procFillRect, hdc, uip(unsafe.Pointer(&rc)), br)
	deleteObject(br)
}

// updateHover tracks which owner-drawn control is under the mouse cursor so
// buttons and checkboxes can show a hover state (refreshed from the UI timer).
func (a *application) updateHover() {
	var pt point
	if call(procGetCursorPos, uip(unsafe.Pointer(&pt))) == 0 {
		return
	}
	packed := uintptr(uint64(uint32(pt.X)) | uint64(uint32(pt.Y))<<32)
	h := call(procWindowFromPoint, packed)
	if h != 0 {
		_, isBtn := a.btnKinds[h]
		_, isChk := a.checks[h]
		if !isBtn && !isChk {
			h = 0
		}
	}
	if h == a.hoverBtn {
		return
	}
	old := a.hoverBtn
	a.hoverBtn = h
	if old != 0 {
		call(procInvalidateRect, old, 0, 0)
	}
	if h != 0 {
		call(procInvalidateRect, h, 0, 0)
	}
}
