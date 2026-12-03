package control

import (
	"runtime"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// bbolt normally disables read-ahead for random queries. Only the stopped
// owner's stable mappings use sequential advice during full maintenance scans.
// No mapped bytes are read or written through this address; it is passed only
// to the kernel's advisory VM operation. Correctness never depends on the hint.
func adviseReportScan(db *bolt.DB, size int64) {
	if size <= 0 {
		return
	}
	_, _, _ = unix.Syscall(unix.SYS_MADVISE, db.Info().Data, uintptr(size), unix.MADV_SEQUENTIAL)
	runtime.KeepAlive(db)
}
