package loomcore

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func androidMappedFixture(t *testing.T, machine elf.Machine, entryName string) (string, []byte, []byte) {
	t.Helper()
	native := make([]byte, 256)
	copy(native, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	order := binary.LittleEndian
	order.PutUint16(native[16:], uint16(elf.ET_DYN))
	order.PutUint16(native[18:], uint16(machine))
	order.PutUint32(native[20:], 1)
	order.PutUint64(native[32:], 64)
	order.PutUint16(native[52:], 64)
	order.PutUint16(native[54:], 56)
	order.PutUint16(native[56:], 1)
	order.PutUint32(native[64:], uint32(elf.PT_LOAD))
	order.PutUint32(native[68:], uint32(elf.PF_R|elf.PF_X))
	order.PutUint64(native[72:], 128)
	order.PutUint64(native[96:], 128)
	order.PutUint64(native[104:], 128)
	path := filepath.Join(t.TempDir(), "demo.apk")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entry, err := writer.CreateHeader(&zip.FileHeader{Name: entryName, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write(native); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	file.Close()
	archive, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	offset, err := archive.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err = unix.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	maps := []byte(fmt.Sprintf("1000-2000 r-xp %08x %x:%x %d /demo.apk\n", offset+128, unix.Major(stat.Dev), unix.Minor(stat.Dev), stat.Ino))
	return path, native, maps
}

func clearAndroidComponentCache(cache *androidComponentCache) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.clearLocked()
}

func androidAPKAccessEvents(t *testing.T, path string) func() map[uint32]int {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if _, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN|unix.IN_ACCESS|unix.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	return func() map[uint32]int {
		t.Helper()
		events := map[uint32]int{}
		var buf [65536]byte
		for {
			n, err := unix.Read(fd, buf[:])
			if errors.Is(err, unix.EAGAIN) {
				return events
			}
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Fatal("inotify unexpectedly ended")
			}
			for offset := 0; offset < n; {
				if n-offset < unix.SizeofInotifyEvent {
					t.Fatal("truncated inotify event")
				}
				mask := binary.NativeEndian.Uint32(buf[offset+4:])
				length := binary.NativeEndian.Uint32(buf[offset+12:])
				if mask&unix.IN_Q_OVERFLOW != 0 {
					t.Fatal("inotify evidence overflowed")
				}
				for _, flag := range []uint32{unix.IN_OPEN, unix.IN_ACCESS, unix.IN_CLOSE_NOWRITE} {
					if mask&flag != 0 {
						events[flag]++
					}
				}
				offset += unix.SizeofInotifyEvent + int(length)
				if offset > n {
					t.Fatal("truncated inotify name")
				}
			}
		}
	}
}

func TestAndroidComponentCacheAvoidsBodyReadsAndOwnsCopies(t *testing.T) {
	path, _, maps := androidMappedFixture(t, elf.EM_X86_64, "lib/x86_64/libbox.so")
	read := func() (io.ReadCloser, error) { return openAndroidMapsBytes(maps) }
	var cache androidComponentCache
	t.Cleanup(func() { clearAndroidComponentCache(&cache) })
	want, err := measureAndroidComponents(path, strings.Repeat("a", 40), "demo-native", "amd64", 0x1010, read)
	if err != nil {
		t.Fatal(err)
	}
	first, err := cache.measure(path, strings.Repeat("a", 40), "demo-native", "amd64", 0x1010, read)
	if err != nil || fmt.Sprint(first) != fmt.Sprint(want) {
		t.Fatal("cold cache differs from independent measurement", err)
	}
	retained := cache.apk
	first[0].ArtifactDigest = "changed-by-caller"
	events := androidAPKAccessEvents(t, path)
	for attempt := 0; attempt < 3; attempt++ {
		got, err := cache.measure(path, strings.Repeat("a", 40), "demo-native", "amd64", 0x1010, read)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(want) || retained != cache.apk {
			t.Fatal("cached measurement escaped or discarded its exact open image", err)
		}
		got[1].Version = "changed-by-another-caller"
	}
	if got := events(); got[unix.IN_ACCESS] != 0 || got[unix.IN_OPEN] != 3 || got[unix.IN_CLOSE_NOWRITE] != 3 {
		t.Fatalf("cache hit read APK bytes or leaked lookup descriptors: %v", got)
	}
}

func TestAndroidComponentCacheRejectsChangedOrUnavailableBindings(t *testing.T) {
	for _, problem := range []string{"missing-path", "other-path", "map-error-before", "map-error-after", "map-change-after", "unmapped-before", "retained-fd-closed", "file-change-after"} {
		t.Run(problem, func(t *testing.T) {
			path, _, maps := androidMappedFixture(t, elf.EM_X86_64, "lib/x86_64/libbox.so")
			read := func() (io.ReadCloser, error) { return openAndroidMapsBytes(maps) }
			var cache androidComponentCache
			t.Cleanup(func() { clearAndroidComponentCache(&cache) })
			if _, err := cache.measure(path, "", "demo-native", "amd64", 0x1010, read); err != nil {
				t.Fatal(err)
			}
			retained := cache.apk
			lookup := path
			if problem == "missing-path" {
				lookup += ".missing"
			}
			if problem == "other-path" {
				lookup = filepath.Join(t.TempDir(), "demo-other.apk")
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(lookup, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if problem == "retained-fd-closed" {
				if err := retained.Close(); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			readFailure := func() (io.ReadCloser, error) {
				calls++
				if (problem == "map-error-before" && calls == 1) || (problem == "map-error-after" && calls == 2) {
					return nil, errors.New("demo map read failure")
				}
				if problem == "unmapped-before" {
					return openAndroidMapsBytes(nil)
				}
				if calls == 2 && problem == "map-change-after" {
					return openAndroidMapsBytes([]byte(strings.Replace(string(maps), "1000-2000", "1000-1900", 1)))
				}
				if calls == 2 && problem == "file-change-after" {
					file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, err = file.Write([]byte("changed"))
					file.Close()
					if err != nil {
						t.Fatal(err)
					}
				}
				return openAndroidMapsBytes(maps)
			}
			if got, err := cache.measure(lookup, "", "demo-native", "amd64", 0x1010, readFailure); err == nil || len(got) != 0 {
				t.Fatal("stale cache value returned after binding/read failure")
			}
			if cache.apk != nil || retained.Fd() != ^uintptr(0) {
				t.Fatal("invalid cache retained its old descriptor")
			}
		})
	}
}

func TestAndroidComponentCacheRemeasuresFileMappingAndVersionChanges(t *testing.T) {
	for _, change := range []string{"restored-mtime", "mapping", "source", "native-version", "pc"} {
		t.Run(change, func(t *testing.T) {
			path, _, maps := androidMappedFixture(t, elf.EM_X86_64, "lib/x86_64/libbox.so")
			oldTime := time.Unix(1000000000, 0)
			if err := os.Chtimes(path, oldTime, oldTime); err != nil {
				t.Fatal(err)
			}
			read := func() (io.ReadCloser, error) { return openAndroidMapsBytes(maps) }
			var cache androidComponentCache
			t.Cleanup(func() { clearAndroidComponentCache(&cache) })
			first, err := cache.measure(path, strings.Repeat("a", 40), "demo-native", "amd64", 0x1010, read)
			if err != nil {
				t.Fatal(err)
			}
			retained := cache.apk
			source, version, pc := strings.Repeat("a", 40), "demo-native", uint64(0x1010)
			if change == "restored-mtime" {
				archive, err := zip.OpenReader(path)
				if err != nil {
					t.Fatal(err)
				}
				offset, err := archive.File[0].DataOffset()
				archive.Close()
				if err != nil {
					t.Fatal(err)
				}
				file, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteAt([]byte{1}, offset+200)
				file.Close()
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, oldTime, oldTime); err != nil {
					t.Fatal(err)
				}
			}
			if change == "mapping" {
				maps = []byte(strings.Replace(string(maps), "1000-2000", "1000-1900", 1))
			}
			if change == "source" {
				source = strings.Repeat("b", 40)
			}
			if change == "native-version" {
				version = "demo-native-next"
			}
			if change == "pc" {
				pc++
			}
			events := androidAPKAccessEvents(t, path)
			got, err := cache.measure(path, source, version, "amd64", pc, read)
			if err != nil || len(got) != 2 || cache.apk == retained || retained.Fd() != ^uintptr(0) {
				t.Fatal("changed input was not fully measured with old descriptor released", err)
			}
			if events()[unix.IN_ACCESS] != 1 {
				t.Fatal("input change did not trigger a fresh APK body measurement")
			}
			if got[0].Version != source || got[1].Version != version {
				t.Fatal("cached versions crossed measurement inputs")
			}
			if change == "restored-mtime" && (got[0].ArtifactDigest == first[0].ArtifactDigest || got[1].ArtifactDigest == first[1].ArtifactDigest) {
				t.Fatal("same-length native modification with restored mtime used old hashes")
			}
		})
	}
}

func TestAndroidComponentCacheDoesNotCachePartialOrFailedMeasurement(t *testing.T) {
	path, _, maps := androidMappedFixture(t, elf.EM_X86_64, "lib/x86_64/libbox.so")
	read := func() (io.ReadCloser, error) { return openAndroidMapsBytes(maps) }
	var cache androidComponentCache
	t.Cleanup(func() { clearAndroidComponentCache(&cache) })
	if _, err := cache.measure(path, "", "demo-native", "amd64", 0x1010, read); err != nil {
		t.Fatal(err)
	}
	retained := cache.apk
	for _, problem := range []string{"abi", "version"} {
		events := androidAPKAccessEvents(t, path)
		for attempt := 0; attempt < 2; attempt++ {
			arch, version := "amd64", "demo-native"
			if problem == "abi" {
				arch = "arm64"
			} else {
				version = ""
			}
			got, err := cache.measure(path, "", version, arch, 0x1010, read)
			if err == nil || len(got) != 1 || got[0].ComponentID != "agent" || cache.apk != nil {
				t.Fatal("partial component result was lost or cached as complete")
			}
		}
		if got := events(); got[unix.IN_ACCESS] != 2 {
			t.Fatalf("incomplete measurement suppressed independent retry: %v", got)
		}
	}
	if retained.Fd() != ^uintptr(0) {
		t.Fatal("failed ABI change retained original cache descriptor")
	}
	if got, err := cache.measure(path, "", "demo-native", "amd64", 0x1010, read); err != nil || len(got) != 2 || cache.apk == nil {
		t.Fatal("complete retry did not recover after partial measurement", err)
	}
}

func TestAndroidComponentCacheConcurrentColdCallsHashOnceAndReleaseDescriptors(t *testing.T) {
	path, _, maps := androidMappedFixture(t, elf.EM_X86_64, "lib/x86_64/libbox.so")
	events := androidAPKAccessEvents(t, path)
	var cache androidComponentCache
	t.Cleanup(func() { clearAndroidComponentCache(&cache) })
	const callers = 12
	start := make(chan struct{})
	errors := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Go(func() {
			<-start
			got, err := cache.measure(path, "", "demo-native", "amd64", 0x1010, func() (io.ReadCloser, error) { return openAndroidMapsBytes(maps) })
			if err == nil && len(got) != 2 {
				err = fmt.Errorf("incomplete concurrent result")
			}
			errors <- err
		})
	}
	close(start)
	group.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := events(); got[unix.IN_ACCESS] != 1 || got[unix.IN_OPEN] != callers || got[unix.IN_CLOSE_NOWRITE] != callers-1 {
		t.Fatalf("concurrent calls repeated body reads or leaked lookup descriptors: %v", got)
	}
	retained := cache.apk
	clearAndroidComponentCache(&cache)
	if retained == nil || retained.Fd() != ^uintptr(0) || cache.apk != nil || events()[unix.IN_CLOSE_NOWRITE] != 1 {
		t.Fatal("cache invalidation did not release exactly the retained descriptor")
	}
}

func TestAndroidMeasuresLoadedPackageAndNativeWithoutExpectations(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			name, machine, _ := androidLibrary(arch)
			path, native, maps := androidMappedFixture(t, machine, name)
			read := func() (io.ReadCloser, error) { return openAndroidMapsBytes(maps) }
			components, err := measureAndroidComponents(path, strings.Repeat("a", 40), "demo-native", arch, 0x1010, read)
			if err != nil || len(components) != 2 {
				t.Fatalf("actual components unavailable: %v", err)
			}
			apk, _ := os.ReadFile(path)
			for index, body := range [][]byte{apk, native} {
				if components[index].Platform != "android-"+arch || components[index].ArtifactDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(body)) {
					t.Fatal("runtime digest does not describe the executing package/library")
				}
			}
			if components[0].Version != strings.Repeat("a", 40) || components[1].Version != "demo-native" {
				t.Fatal("actual version replaced")
			}
			components, err = measureAndroidComponents(path, "dirty", "demo-native", arch, 0x1010, read)
			if err != nil || components[0].Version != "devel" {
				t.Fatal("untracked source presented as a release")
			}
			other := filepath.Join(t.TempDir(), "demo-other.apk")
			if err := os.WriteFile(other, apk, 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := measureAndroidComponents(other, "", "demo-native", arch, 0x1010, read); err == nil || len(got) != 0 {
				t.Fatal("byte-identical replacement path substituted for actual mapped inode")
			}
		})
	}
}

func TestAndroidRejectsUnprovedNativeLibraryAndChangingPackage(t *testing.T) {
	for _, problem := range []string{"abi", "entry", "offset", "mapping-change", "file-change", "missing-code"} {
		t.Run(problem, func(t *testing.T) {
			machine, name := elf.EM_X86_64, "lib/x86_64/libbox.so"
			if problem == "abi" {
				machine = elf.EM_AARCH64
			}
			if problem == "entry" {
				name = "lib/arm64-v8a/libbox.so"
			}
			path, _, maps := androidMappedFixture(t, machine, name)
			pc := uint64(0x1010)
			if problem == "offset" {
				pc = 0x1800
			}
			if problem == "missing-code" {
				pc = 0x3000
			}
			calls := 0
			read := func() (io.ReadCloser, error) {
				calls++
				if calls == 2 && problem == "mapping-change" {
					return openAndroidMapsBytes([]byte(strings.Replace(string(maps), "1000-2000", "1000-1900", 1)))
				}
				if calls == 2 && problem == "file-change" {
					file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, err = file.Write([]byte("changed"))
					file.Close()
					if err != nil {
						t.Fatal(err)
					}
				}
				return openAndroidMapsBytes(maps)
			}
			got, err := measureAndroidComponents(path, "", "demo-native", "amd64", pc, read)
			if err == nil {
				t.Fatal("unproved runtime component accepted")
			}
			if problem == "abi" || problem == "entry" || problem == "offset" {
				if len(got) != 1 || got[0].ComponentID != "agent" {
					t.Fatal("independent package measurement lost or unproved native library reported")
				}
			} else if len(got) != 0 {
				t.Fatal("changed/unmapped package reported as running")
			}
		})
	}
}

func openAndroidMapsBytes(body []byte) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(body)), nil
}
