//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

type misakaPalette struct {
	background, sidebar, surface, neutral  uint32
	text, muted, outline, divider          uint32
	accent, onAccent, accentText           uint32
	selected, pressedAccent, inactive      uint32
	error, errorTint, pending, pendingTint uint32
}

var misakaLight = misakaPalette{
	background: 0xFAF7F3, sidebar: 0xFCFAF7, surface: 0xFFFFFF, neutral: 0xF2F2F1,
	text: 0x242527, muted: 0x62646B, outline: 0x7C7F89, divider: 0xE3E3E7,
	accent: 0x6061B6, onAccent: 0xFFFFFF, accentText: 0x4D4E9B,
	selected: 0xEBEBF6, pressedAccent: 0x4D4E9B, inactive: 0x696C72,
	error: 0xA13F3D, errorTint: 0xF8EAE8, pending: 0x8B641F, pendingTint: 0xFFF7E8,
}

var misakaDark = misakaPalette{
	background: 0x20232A, sidebar: 0x252930, surface: 0x2B2E35, neutral: 0x363941,
	text: 0xF1F2F5, muted: 0xBDC0C8, outline: 0x9396A0, divider: 0x484B53,
	accent: 0xAFB0F0, onAccent: 0x20213B, accentText: 0xD2D3FF,
	selected: 0x3B3D5C, pressedAccent: 0x9698DF, inactive: 0xAEB3BD,
	error: 0xF2A49D, errorTint: 0x42302E, pending: 0xDABC81, pendingTint: 0x403626,
}

var procMisakaSetBkColor = portableGDI32.NewProc("SetBkColor")

func (app *portableGUI) misakaColors() *misakaPalette {
	if app.skin.dark {
		return &misakaDark
	}
	return &misakaLight
}

func misakaSystemDark() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("AppsUseLightTheme")
	return err == nil && value == 0
}

func (app *portableGUI) updateMisakaTheme() {
	dark := misakaSystemDark()
	if app.skin.dark == dark {
		return
	}
	app.skin.dark = dark
	if proc := misakaDWM.NewProc("DwmSetWindowAttribute"); proc.Find() == nil {
		var enabled int32
		if dark {
			enabled = 1
		}
		const useImmersiveDarkMode = 20
		proc.Call(app.hwnd, useImmersiveDarkMode, uintptr(unsafe.Pointer(&enabled)), unsafe.Sizeof(enabled))
	}
	procRedrawWindow.Call(app.hwnd, 0, 0, portableRDWInvalidate|portableRDWAllChildren)
	if app.skin.route.list != 0 {
		procInvalidateRect.Call(app.skin.route.list, 0, 0)
	}
}
