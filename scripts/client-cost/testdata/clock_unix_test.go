//go:build linux

package multipath

import (
	"syscall"
	"testing"
	"time"
)

func costCPU(t *testing.T) time.Duration {
	var r syscall.Rusage
	if e := syscall.Getrusage(syscall.RUSAGE_SELF, &r); e != nil {
		t.Fatal(e)
	}
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}
