//go:build windows

package main

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowResultWritesStayWithinMessageFields(t *testing.T) {
	app := newProfileGUITestWindow(t)
	original := portableMinMaxInfo{maxSize: portablePoint{103, 208}, maxTrackSize: portablePoint{1902, 1098}}
	actual := original
	procSendMessage.Call(app.hwnd, portableWMGetMinMaxInfo, 0, uintptr(unsafe.Pointer(&actual)))
	original.minTrackSize.x, original.minTrackSize.y = portableMinimumWindowSize(app.dpi())
	if actual != original {
		t.Fatalf("WM_GETMINMAXINFO got %+v want %+v", actual, original)
	}
	item := portableMeasureItem{controlID: portableControlRoute, itemID: 3, itemWidth: 107, itemData: 9}
	want := item
	want.itemHeight = uint32(app.scale(23))
	result, _, _ := procSendMessage.Call(app.hwnd, portableWMMeasureItem, uintptr(item.controlID), uintptr(unsafe.Pointer(&item)))
	if result != 1 || item != want {
		t.Fatalf("WM_MEASUREITEM returned %d, got %+v want %+v", result, item, want)
	}
	if _, ok := readWindowMessage[portableDrawItem](0); ok || writeWindowField(0, 0, &item.itemHeight) {
		t.Fatal("accepted null window message")
	}
}

func TestClipboardTextCopiesOnlyTerminatedUTF16(t *testing.T) {
	units, err := windows.UTF16FromString("demo-文本")
	if err != nil {
		t.Fatal(err)
	}
	var pinned runtime.Pinner
	pinned.Pin(&units[0])
	defer pinned.Unpin()
	address := uintptr(unsafe.Pointer(&units[0]))
	size := uintptr(len(units) * 2)
	got, err := copyClipboardText(address, size)
	if err != nil || got != "demo-文本" {
		t.Fatalf("UTF16 copy = %q, %v", got, err)
	}
	for _, invalid := range []uintptr{0, size - 2, size - 1, windowsMaxClipboardText + 2} {
		if _, err := copyClipboardText(address, invalid); err == nil {
			t.Fatalf("accepted invalid clipboard block of size %d", invalid)
		}
	}
	if _, err := copyClipboardText(0, size); err == nil {
		t.Fatal("accepted inaccessible clipboard block")
	}
}
