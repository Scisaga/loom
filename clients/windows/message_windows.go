//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type portableWindowPos struct {
	window, after uintptr
	x, y, w, h    int32
	flags         uint32
}

// LPARAM also carries integer values. Copy only the pointer-free structure
// defined by this message, during its synchronous callback. A short copy
// cannot be treated as a valid message.
func readWindowMessage[T portableRect | portableDrawItem | portableMeasureItem | portableWindowPos](address uintptr) (value T, ok bool) {
	if address == 0 {
		return value, false
	}
	var n uintptr
	size := unsafe.Sizeof(value)
	err := windows.ReadProcessMemory(windows.CurrentProcess(), address, (*byte)(unsafe.Pointer(&value)), size, &n)
	return value, err == nil && n == size
}

// Preserve all caller-owned fields outside the documented result.
func writeWindowField[T portablePoint | portableRect | uint32](address, offset uintptr, field *T) bool {
	if address == 0 || address+offset < address {
		return false
	}
	var n uintptr
	size := unsafe.Sizeof(*field)
	err := windows.WriteProcessMemory(windows.CurrentProcess(), address+offset, (*byte)(unsafe.Pointer(field)), size, &n)
	return err == nil && n == size
}
