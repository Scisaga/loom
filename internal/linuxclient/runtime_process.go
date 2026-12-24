package linuxclient

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

type runtimeProcess struct {
	command *exec.Cmd
	done    chan error
	// Wait writes this before notifying any of the generation's readers.
	waitErr error
}

func startRuntimeProcess(ctx context.Context, command *exec.Cmd, cancel context.CancelFunc) (*runtimeProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	process := &runtimeProcess{command: command, done: make(chan error, 1)}
	go func() {
		process.waitErr = command.Wait()
		process.done <- process.waitErr
		close(process.done)
		// Interrupt in-flight work even when the owner is busy outside its select.
		cancel()
	}()
	return process, nil
}

func (process *runtimeProcess) finish(operation string, failure error) error {
	sent, err := terminateRuntimeProcess(process.command, process.done)
	if err != nil {
		return errors.Join(failure, err)
	}
	state := process.command.ProcessState
	if state == nil {
		return errors.Join(failure, errRuntimeCleanup, errors.New("runtime termination has no process state"))
	}
	status, _ := state.Sys().(syscall.WaitStatus)
	if sent != nil && (state.Success() || status.Signal() == syscall.SIGINT ||
		sent == os.Kill && status.Signal() == syscall.SIGKILL) {
		return failure
	}
	// Keep the actual exit even when a concurrent readback failed just before
	// Wait, or consumed the channel value in a readiness check.
	return errors.Join(failure, processFailure(operation, process.waitErr))
}
