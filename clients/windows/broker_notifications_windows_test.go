//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestInstalledBrokerNotificationsAllowCommandsAndReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	app := &portableGUI{ctx: ctx, brokerRefresh: make(chan struct{}, 1), state: guiStopped}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf(`\\.\pipe\demo-loom-notifications-%d-%d`, os.Getpid(), time.Now().UnixNano())
	start := func(name string, handler func(context.Context, windows.Handle)) <-chan error {
		t.Helper()
		pipe, err := createBrokerPipe(name, user.User.Sid.String())
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			defer windows.CloseHandle(pipe)
			done <- serveBrokerPipe(ctx, pipe, handler)
		}()
		return done
	}
	watchDone := start(prefix, app.serveBrokerNotifications)
	commandDone := start(prefix+"-command", app.serveBrokerCommand)
	t.Cleanup(func() {
		cancel()
		for _, done := range []<-chan error{watchDone, commandDone} {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(2 * time.Second):
				t.Error("broker did not release its pipe after cancellation")
			}
		}
	})

	readStatus := func(want portableGUIState) {
		t.Helper()
		pipe, err := connectBrokerPipe(ctx, prefix+"-command")
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(pipe)
		if err := writePipeMessage(ctx, pipe, []byte(`{"operation":"status","tray_only":true}`)); err != nil {
			t.Fatal(err)
		}
		body, err := readPipeMessage(ctx, pipe)
		if err != nil {
			t.Fatal(err)
		}
		var response brokerResponse
		if err := json.Unmarshal(body, &response); err != nil || response.Error != "" || response.Snapshot.State != want {
			t.Fatalf("status while notification pipe is open = %+v, %v", response, err)
		}
		if err := pipeBytes(ctx, pipe, []byte{1}, true); err != nil {
			t.Fatal(err)
		}
	}

	// Both product connections must authenticate, even when the pipe carries
	// only wakeups. This test server is not the installed SCM process.
	if pipe, err := openInstalledBrokerPipe(ctx, prefix); err == nil {
		windows.CloseHandle(pipe)
		t.Fatal("accepted a notification pipe from an unrelated process")
	}
	open := func() windows.Handle {
		t.Helper()
		pipe, err := connectBrokerPipe(ctx, prefix)
		if err != nil {
			t.Fatal(err)
		}
		return pipe
	}
	wake := func(pipe windows.Handle) {
		t.Helper()
		if err := waitForBrokerNotification(ctx, pipe); err != nil {
			t.Fatal(err)
		}
	}
	first := open()
	defer func() {
		if first != 0 {
			windows.CloseHandle(first)
		}
	}()
	wake(first)
	readStatus(guiStopped)

	quiet, stop := context.WithTimeout(ctx, 550*time.Millisecond)
	err = waitForBrokerNotification(quiet, first)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle notification returned %v", err)
	}
	app.update(guiConnected, true, "demo-device", "demo-connected")
	wake(first)
	readStatus(guiConnected)
	windows.CloseHandle(first)
	first = 0

	second := open()
	defer windows.CloseHandle(second)
	wake(second)
	readStatus(guiConnected)
	app.update(guiStopped, true, "demo-device", "demo-stopped")
	wake(second)
	readStatus(guiStopped)
}

func TestBrokerRefreshCoalescesPendingChanges(t *testing.T) {
	app := &portableGUI{brokerRefresh: make(chan struct{}, 1)}
	app.repaint()
	app.repaint()
	if len(app.brokerRefresh) != 1 {
		t.Fatal("pending refreshes did not coalesce")
	}
	<-app.brokerRefresh
	app.repaint()
	if len(app.brokerRefresh) != 1 {
		t.Fatal("later change could not request a fresh read")
	}
}
