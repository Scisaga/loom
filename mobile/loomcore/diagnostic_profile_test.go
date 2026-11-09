//go:build loom_profile

package loomcore

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func profileBody(t *testing.T, path string) []byte {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("profile output is not a private regular file: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("profile is not a complete gzip stream: %v", err)
	}
	decoded, err := io.ReadAll(reader)
	if err != nil || len(decoded) == 0 {
		t.Fatalf("profile body is incomplete: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func currentSession() *androidCPUProfileSession {
	androidCPUProfile.Lock()
	defer androidCPUProfile.Unlock()
	return androidCPUProfile.session
}

func TestCPUProfileAutoStopsAndClosesWithoutCaller(t *testing.T) {
	if androidCPUProfileLimit != 120*time.Second {
		t.Fatal("public CPU diagnostic deadline changed")
	}
	path := filepath.Join(t.TempDir(), "demo-auto.pprof")
	if err := startAndroidCPUProfile(path, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	session := currentSession()
	deadline := time.Now().Add(4 * time.Second)
	var count uint64
	for time.Now().Before(deadline) {
		select {
		case <-session.done:
			if err := AndroidStopCPUProfile(); err != nil {
				t.Fatal(err)
			}
			if _, err := session.output.file.Write(nil); !errors.Is(err, os.ErrClosed) {
				t.Fatal("automatic stop did not close the profile file")
			}
			body := profileBody(t, path)
			if !bytes.Contains(body, []byte("cpu")) || !bytes.Contains(body, []byte("samples")) {
				t.Fatal("CPU profile lacks its sample type table")
			}
			runtime.KeepAlive(count)
			return
		default:
			for i := 0; i < 1000; i++ {
				count = count*1664525 + uint64(i) + 1013904223
			}
		}
	}
	_ = AndroidStopCPUProfile()
	t.Fatal("automatic stop did not complete within its bounded deadline")
}

func TestConcurrentStopJoinsAndExistingOutputIsNeverOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo-concurrent.pprof")
	if err := AndroidStartCPUProfile(path); err != nil {
		t.Fatal(err)
	}
	session := currentSession()
	if err := AndroidStartCPUProfile(filepath.Join(t.TempDir(), "demo-duplicate.pprof")); err == nil {
		t.Fatal("a second CPU profiler was started")
	}
	var group sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < cap(results); i++ {
		group.Add(1)
		go func() { defer group.Done(); results <- AndroidStopCPUProfile() }()
	}
	group.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := session.output.file.Write(nil); !errors.Is(err, os.ErrClosed) {
		t.Fatal("Stop returned before the profile output was closed")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := AndroidStartCPUProfile(path); err == nil || strings.Contains(err.Error(), path) {
		t.Fatal("existing output accepted or path leaked in error")
	}
	if err := AndroidWriteHeapProfile(path); err == nil || strings.Contains(err.Error(), path) {
		t.Fatal("heap writer replaced existing output or leaked the path")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("an existing profile changed")
	}
}

func TestDelayedOldStopCannotStopSuccessorProfile(t *testing.T) {
	first := filepath.Join(t.TempDir(), "demo-first.pprof")
	if err := AndroidStartCPUProfile(first); err != nil {
		t.Fatal(err)
	}
	// Model a Stop caller suspended after capturing the old session pointer.
	// Another Stop can finish it and a new Start can run before it resumes.
	old := currentSession()
	if err := AndroidStopCPUProfile(); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(t.TempDir(), "demo-successor.pprof")
	if err := AndroidStartCPUProfile(second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AndroidStopCPUProfile() })
	successor := currentSession()
	old.stop()
	select {
	case <-successor.done:
		t.Fatal("a delayed old Stop completed its successor")
	default:
	}
	if _, err := successor.output.file.Stat(); err != nil {
		t.Fatal("a delayed old Stop closed its successor output")
	}
	if err := AndroidStopCPUProfile(); err != nil {
		t.Fatal(err)
	}
	profileBody(t, first)
	profileBody(t, second)
}

func TestHeapAndStatsDoNotForceGC(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var stats map[string]json.RawMessage
	if err := json.Unmarshal(AndroidRuntimeStats(), &stats); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"heap_alloc_bytes", "heap_idle_bytes", "heap_released_bytes", "heap_objects", "stack_inuse_bytes", "gc_cycles", "gc_pause_total_ns", "gc_cpu_fraction", "forced_gc_cycles", "goroutines"} {
		if len(stats[name]) == 0 {
			t.Fatalf("missing diagnostic counter %s", name)
		}
	}
	path := filepath.Join(t.TempDir(), "demo-heap.pprof")
	if err := AndroidWriteHeapProfile(path); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if after.NumForcedGC != before.NumForcedGC {
		t.Fatal("read-only diagnostic forced a garbage collection")
	}
	body := profileBody(t, path)
	if !bytes.Contains(body, []byte("alloc_objects")) || !bytes.Contains(body, []byte("inuse_space")) {
		t.Fatal("heap profile lacks allocation/live sample types")
	}
	if err := AndroidWriteHeapProfile("demo-relative-private-path"); err == nil || strings.Contains(err.Error(), "demo-relative-private-path") {
		t.Fatal("invalid output path accepted or exposed")
	}
}
