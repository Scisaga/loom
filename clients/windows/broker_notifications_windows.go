//go:build windows

package main

import (
	"context"
	"errors"
	"log"
	"time"

	"golang.org/x/sys/windows"
)

const brokerStatusChanged byte = 1

func (app *portableGUI) requestBrokerRefresh() {
	select {
	case app.brokerRefresh <- struct{}{}:
	default:
	}
}

func (app *portableGUI) serveInstalledNotifications(operatorSID string) {
	for app.ctx.Err() == nil {
		pipe, err := createBrokerPipe(installedNotificationsPipeName, operatorSID)
		if err == nil {
			err = serveBrokerPipe(app.ctx, pipe, app.serveBrokerNotifications)
			windows.CloseHandle(pipe)
		}
		if app.ctx.Err() != nil {
			return
		}
		log.Printf("Windows status notifications: %v", err)
		select {
		case <-app.ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (app *portableGUI) serveBrokerNotifications(ctx context.Context, pipe windows.Handle) {
	ctx, cancel := context.WithCancel(ctx)
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		// The subscriber sends no commands. A pending read detects an idle
		// subscriber closing so a new subscriber can connect immediately.
		var unused [1]byte
		_ = pipeBytes(ctx, pipe, unused[:], false)
		cancel()
	}()
	defer func() { cancel(); <-peerDone }()

	wake := [1]byte{brokerStatusChanged}
	for ctx.Err() == nil {
		// The first notification requests a fresh snapshot after connection.
		writeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		err := pipeBytes(writeCtx, pipe, wake[:], true)
		stop()
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-app.brokerRefresh:
		}
	}
}

func waitForBrokerNotification(ctx context.Context, pipe windows.Handle) error {
	var wake [1]byte
	if err := pipeBytes(ctx, pipe, wake[:], false); err != nil {
		return err
	}
	if wake[0] != brokerStatusChanged {
		return errors.New("后台服务返回无效的状态通知")
	}
	return nil
}

func (app *portableGUI) watchBrokerNotifications() {
	const firstRetry = 250 * time.Millisecond
	delay := firstRetry
	for app.ctx.Err() == nil {
		dialCtx, cancel := context.WithTimeout(app.ctx, 2*time.Second)
		pipe, err := openInstalledBrokerPipe(dialCtx, installedNotificationsPipeName)
		cancel()
		if err == nil {
			for waitForBrokerNotification(app.ctx, pipe) == nil {
				delay = firstRetry
				app.requestBrokerRefresh()
			}
			windows.CloseHandle(pipe)
		}
		if app.ctx.Err() != nil {
			return
		}
		// The command pipe confirms actual service failure and clears stale UI.
		app.requestBrokerRefresh()
		select {
		case <-app.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, 4*time.Second)
	}
}
