//go:build loom_profile

package loomcore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sync"
	"time"
)

// This private diagnostic bridge has no listener and does no work until an
// explicit instrumentation call. It must not be included in public artifacts.
const androidCPUProfileLimit = 120 * time.Second

type androidProfileOutput struct {
	file *os.File
	mu   sync.Mutex
	err  error
}

func (output *androidProfileOutput) Write(body []byte) (int, error) {
	n, err := output.file.Write(body)
	if err != nil {
		output.mu.Lock()
		if output.err == nil {
			output.err = err
		}
		output.mu.Unlock()
	}
	return n, err
}

func (output *androidProfileOutput) close() error {
	syncErr := output.file.Sync()
	closeErr := output.file.Close()
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.err != nil || syncErr != nil || closeErr != nil {
		return errors.New("diagnostic profile output failed")
	}
	return nil
}

func openAndroidProfileOutput(path string) (*androidProfileOutput, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("diagnostic profile path is invalid")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errors.New("diagnostic profile output unavailable")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, errors.New("diagnostic profile permissions unavailable")
	}
	return &androidProfileOutput{file: file}, nil
}

type androidCPUProfileSession struct {
	output *androidProfileOutput
	done   chan struct{}
	once   sync.Once
	timer  *time.Timer
	err    error // Written before done closes; read only after waiting on done.
}

var androidCPUProfile struct {
	sync.Mutex
	session *androidCPUProfileSession
}

func (session *androidCPUProfileSession) stop() {
	session.once.Do(func() {
		if session.timer != nil {
			session.timer.Stop()
		}
		// StopCPUProfile waits until all profile writes have completed. Closing
		// the file or notifying the caller before this point would truncate it.
		pprof.StopCPUProfile()
		session.err = session.output.close()
		close(session.done)
	})
	<-session.done
}

// AndroidStartCPUProfile starts the Go CPU profiler for at most 120 seconds.
// path must be an absolute, unused path in the calling app's private files
// directory. No parent directory is created and no existing output is replaced.
func AndroidStartCPUProfile(path string) error {
	return startAndroidCPUProfile(path, androidCPUProfileLimit)
}

func startAndroidCPUProfile(path string, limit time.Duration) error {
	androidCPUProfile.Lock()
	defer androidCPUProfile.Unlock()
	if prior := androidCPUProfile.session; prior != nil {
		select {
		case <-prior.done:
		default:
			return errors.New("diagnostic CPU profile is already active")
		}
	}
	output, err := openAndroidProfileOutput(path)
	if err != nil {
		return err
	}
	if err := pprof.StartCPUProfile(output); err != nil {
		_ = output.close()
		return errors.New("diagnostic CPU profiler unavailable")
	}
	session := &androidCPUProfileSession{output: output, done: make(chan struct{})}
	// Publish the timer under the same lock used to obtain the session. The
	// callback obtains that lock before stop, including in very short tests.
	session.timer = time.AfterFunc(limit, func() {
		androidCPUProfile.Lock()
		androidCPUProfile.Unlock()
		session.stop()
	})
	androidCPUProfile.session = session
	return nil
}

// AndroidStopCPUProfile joins the active or just auto-completed profile and
// returns only after its file is closed. It is safe to call more than once.
func AndroidStopCPUProfile() error {
	androidCPUProfile.Lock()
	session := androidCPUProfile.session
	androidCPUProfile.Unlock()
	if session == nil {
		return nil
	}
	session.stop()
	return session.err
}

// AndroidRuntimeStats reports Go-managed memory and GC counters without forcing
// a collection. The JSON contains scalars only, no paths or object contents.
func AndroidRuntimeStats() []byte {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	stats := map[string]any{
		"captured_unix_ns": time.Now().UnixNano(),
		"goroutines":       runtime.NumGoroutine(), "gomaxprocs": runtime.GOMAXPROCS(0),
		"alloc_bytes": memory.Alloc, "total_alloc_bytes": memory.TotalAlloc,
		"sys_bytes": memory.Sys, "mallocs": memory.Mallocs, "frees": memory.Frees,
		"heap_alloc_bytes": memory.HeapAlloc, "heap_sys_bytes": memory.HeapSys,
		"heap_idle_bytes": memory.HeapIdle, "heap_inuse_bytes": memory.HeapInuse,
		"heap_released_bytes": memory.HeapReleased, "heap_objects": memory.HeapObjects,
		"stack_inuse_bytes": memory.StackInuse, "stack_sys_bytes": memory.StackSys,
		"mspan_inuse_bytes": memory.MSpanInuse, "mspan_sys_bytes": memory.MSpanSys,
		"mcache_inuse_bytes": memory.MCacheInuse, "mcache_sys_bytes": memory.MCacheSys,
		"buck_hash_sys_bytes": memory.BuckHashSys, "gc_sys_bytes": memory.GCSys,
		"other_sys_bytes": memory.OtherSys, "next_gc_bytes": memory.NextGC,
		"last_gc_unix_ns": memory.LastGC, "gc_pause_total_ns": memory.PauseTotalNs,
		"gc_cycles": memory.NumGC, "forced_gc_cycles": memory.NumForcedGC,
		"gc_cpu_fraction": memory.GCCPUFraction,
	}
	body, _ := json.Marshal(stats)
	return body
}

// AndroidWriteHeapProfile records the existing sampled heap allocation counts
// and allocation stacks. It does not request GC or contain heap object bodies.
func AndroidWriteHeapProfile(path string) error {
	output, err := openAndroidProfileOutput(path)
	if err != nil {
		return err
	}
	writeErr := pprof.WriteHeapProfile(output)
	closeErr := output.close()
	if writeErr != nil || closeErr != nil {
		return errors.New("diagnostic heap profile output failed")
	}
	return nil
}
