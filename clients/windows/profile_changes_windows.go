//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Notifications invalidate the display only. The reader reopens and verifies
// the original profile and runtime status after each coalesced notification.
func signalWindowsProfileChange(changed chan<- struct{}) {
	select {
	case changed <- struct{}{}:
	default:
	}
}

func watchWindowsProfileFiles(ctx context.Context, root string, changed chan<- struct{}) {
	for ctx.Err() == nil {
		readWindowsProfileChanges(ctx, root, changed)
		if ctx.Err() != nil {
			return
		}
		// A removed directory or an overflow requires a complete read. Arm a
		// fresh watch before the next read so changes during recovery are seen.
		signalWindowsProfileChange(changed)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func readWindowsProfileChanges(ctx context.Context, root string, changed chan<- struct{}) {
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return
	}
	dir, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(dir)
	mask := uint32(windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_DIR_NAME |
		windows.FILE_NOTIFY_CHANGE_LAST_WRITE | windows.FILE_NOTIFY_CHANGE_SIZE | windows.FILE_NOTIFY_CHANGE_SECURITY)
	buffer := make([]byte, 16<<10)
	first := true
	for ctx.Err() == nil {
		n, err := windowsOverlappedIO(ctx, dir, func(overlap *windows.Overlapped) error {
			err := windows.ReadDirectoryChanges(dir, &buffer[0], uint32(len(buffer)), true, mask, nil, overlap, 0)
			if first && (err == nil || errors.Is(err, windows.ERROR_IO_PENDING)) {
				first = false
				signalWindowsProfileChange(changed)
			}
			return err
		})
		if err != nil {
			return
		}
		if n == 0 || n > uint32(len(buffer)) || windowsChangedProjectionInput(buffer[:n]) {
			signalWindowsProfileChange(changed)
		}
	}
}

func windowsChangedProjectionInput(data []byte) bool {
	for len(data) >= 12 {
		next := binary.LittleEndian.Uint32(data)
		length := binary.LittleEndian.Uint32(data[8:])
		if length == 0 || length%2 != 0 || uint64(length)+12 > uint64(len(data)) {
			return true
		}
		name := make([]uint16, length/2)
		for i := range name {
			name[i] = binary.LittleEndian.Uint16(data[12+2*i:])
		}
		switch strings.ToLower(filepath.ToSlash(string(utf16.Decode(name)))) {
		case "state", "runtime", "state/device-profile.json.dpapi", "runtime/status.json":
			return true
		}
		if next == 0 {
			return false
		}
		if next%4 != 0 || uint64(next) < 12+uint64(length) || uint64(next) >= uint64(len(data)) {
			return true
		}
		data = data[next:]
	}
	return true
}
