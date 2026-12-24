package multipath

import (
	"syscall"
	"testing"
	"time"
)

func costCPU(t *testing.T) time.Duration {
	h, e := syscall.GetCurrentProcess()
	if e != nil {
		t.Fatal(e)
	}
	var s, f, k, u syscall.Filetime
	if err := syscall.GetProcessTimes(h, &s, &f, &k, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration((uint64(u.HighDateTime)+uint64(k.HighDateTime))<<32+uint64(u.LowDateTime)+uint64(k.LowDateTime)) * 100
}
