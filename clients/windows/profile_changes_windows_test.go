//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsProfileWatchTracksReplacementsAndStops(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"state", "runtime"} {
		if err := os.Mkdir(filepath.Join(root, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	changed, stopped := make(chan struct{}, 1), make(chan struct{})
	go func() { defer close(stopped); readWindowsProfileChanges(ctx, root, changed) }()
	await := func() {
		t.Helper()
		select {
		case <-changed:
		case <-time.After(3 * time.Second):
			t.Fatal("missed a profile directory change")
		}
	}
	await()
	if err := os.WriteFile(filepath.Join(root, "unrelated.log"), []byte("demo"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
		t.Fatal("unrelated file refreshed the profile")
	case <-time.After(100 * time.Millisecond):
	}
	for _, target := range []string{windowsProfileStatePath(root), windowsRuntimeStatusPath(root)} {
		temporary := filepath.Join(filepath.Dir(target), "demo-replacement")
		if err := os.WriteFile(temporary, []byte("demo"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(temporary, target); err != nil {
			t.Fatal(err)
		}
		await()
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("directory I/O did not stop")
	}
	if !windowsChangedProjectionInput([]byte{1}) {
		t.Fatal("truncated notifications must refresh the display")
	}
}

func TestWindowsPendingPipeAcceptStopsWithContext(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf(`\\.\pipe\demo-loom-pending-%d-%d`, os.Getpid(), time.Now().UnixNano())
	handle, err := createBrokerPipe(name, u.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	submitted, result := make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := windowsOverlappedIO(ctx, handle, func(overlap *windows.Overlapped) error {
			err := windows.ConnectNamedPipe(handle, overlap)
			close(submitted)
			return err
		})
		result <- err
	}()
	<-submitted
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected cancelled pipe result: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pending pipe did not finish cancellation")
	}
}
