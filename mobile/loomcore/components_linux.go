package loomcore

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
	"loom/internal/control"
)

var androidRuntimeComponentCache androidComponentCache

// AndroidRuntimeComponents measures the APK backing this executing Go module.
// Libbox and loomcore are bound into the same native library. The host supplies
// only its primary package path and the versions embedded in executing code.
func AndroidRuntimeComponents(apkPath, sourceCommit, dataPlaneVersion string) []byte {
	pc := uint64(reflect.ValueOf(AndroidRuntimeComponents).Pointer())
	components, err := androidRuntimeComponentCache.measure(apkPath, sourceCommit, dataPlaneVersion, runtime.GOARCH, pc, func() (io.ReadCloser, error) {
		return os.Open("/proc/self/maps")
	})
	if err != nil {
		// Never log package paths, map contents or host inputs.
		log.Print("Android runtime component measurement incomplete: ", err)
	}
	if components == nil {
		components = []control.ComponentReadback{}
	}
	body, _ := json.Marshal(components)
	return body
}

type executableMapping struct {
	start, end, offset, major, minor, inode uint64
}

func mappingForPC(reader io.Reader, pc uint64) (executableMapping, error) {
	var found executableMapping
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		// Only the five kernel fields identify a mapping. Borrow their bytes
		// until the next Scan; path names are neither copied nor trusted.
		var fields [5][]byte
		count := 0
		for field := range bytes.FieldsSeq(scanner.Bytes()) {
			fields[count] = field
			count++
			if count == len(fields) {
				break
			}
		}
		if count != len(fields) {
			return found, errors.New("invalid process mapping")
		}
		start, end, bounds := bytes.Cut(fields[0], []byte("-"))
		major, minor, device := bytes.Cut(fields[3], []byte(":"))
		if !bounds || !device || bytes.ContainsRune(end, '-') || bytes.ContainsRune(minor, ':') {
			return found, errors.New("invalid process mapping")
		}
		values := [6][]byte{start, end, fields[2], major, minor, fields[4]}
		var numbers [6]uint64
		for i, value := range values {
			base := 16
			if i == 5 {
				base = 10
			}
			number, err := strconv.ParseUint(string(value), base, 64)
			if err != nil {
				return found, errors.New("invalid process mapping")
			}
			numbers[i] = number
		}
		if numbers[0] > pc || pc >= numbers[1] {
			continue
		}
		if found.end != 0 || len(fields[1]) != 4 || fields[1][2] != 'x' || numbers[5] == 0 {
			return found, errors.New("code mapping is not unique and file backed")
		}
		found = executableMapping{numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], numbers[5]}
	}
	if scanner.Err() != nil || found.end == 0 {
		return found, errors.New("executing code mapping unavailable")
	}
	return found, nil
}

func androidLibrary(arch string) (string, elf.Machine, error) {
	switch arch {
	case "amd64":
		return "lib/x86_64/libbox.so", elf.EM_X86_64, nil
	case "arm64":
		return "lib/arm64-v8a/libbox.so", elf.EM_AARCH64, nil
	default:
		return "", 0, errors.New("unsupported Android execution ABI")
	}
}

func loadedLibrary(apk *os.File, size int64, name string, machine elf.Machine, codeOffset uint64) (io.Reader, error) {
	archive, err := zip.NewReader(apk, size)
	if err != nil {
		return nil, errors.New("APK archive unavailable")
	}
	var entry *zip.File
	for _, candidate := range archive.File {
		if candidate.Name == name {
			if entry != nil {
				return nil, errors.New("ambiguous native library")
			}
			entry = candidate
		}
	}
	if entry == nil || entry.Method != zip.Store || entry.UncompressedSize64 == 0 || entry.UncompressedSize64 > 256<<20 || entry.CompressedSize64 != entry.UncompressedSize64 {
		return nil, errors.New("native library is not directly mapped")
	}
	offset, err := entry.DataOffset()
	length := int64(entry.UncompressedSize64)
	if err != nil || offset < 0 || offset > size || length > size-offset || codeOffset < uint64(offset) || codeOffset-uint64(offset) >= uint64(length) {
		return nil, errors.New("executing code is outside native library")
	}
	library := io.NewSectionReader(apk, offset, length)
	object, err := elf.NewFile(library)
	if err != nil {
		return nil, errors.New("native ELF unavailable")
	}
	defer object.Close()
	if object.Class != elf.ELFCLASS64 || object.Machine != machine || object.Type != elf.ET_DYN {
		return nil, errors.New("native ELF execution ABI mismatch")
	}
	relative := codeOffset - uint64(offset)
	for _, program := range object.Progs {
		if program.Type == elf.PT_LOAD && program.Flags&elf.PF_X != 0 && program.Off <= relative && relative-program.Off < program.Filesz && program.Off <= uint64(length) && program.Filesz <= uint64(length)-program.Off {
			return io.NewSectionReader(apk, offset, length), nil
		}
	}
	return nil, errors.New("executing code is outside native ELF text")
}

func measureAndroidComponents(path, source, version, arch string, pc uint64, openMaps func() (io.ReadCloser, error)) ([]control.ComponentReadback, error) {
	apk, err := os.Open(path)
	if err != nil {
		return nil, errors.New("APK unavailable")
	}
	defer apk.Close()
	identity, err := readAndroidComponentIdentity(apk, pc, openMaps)
	if err != nil {
		return nil, err
	}
	return measureOpenAndroidComponents(apk, source, version, arch, pc, openMaps, identity)
}

func measureOpenAndroidComponents(apk *os.File, source, version, arch string, pc uint64, openMaps func() (io.ReadCloser, error), identity androidComponentIdentity) ([]control.ComponentReadback, error) {
	name, machine, err := androidLibrary(arch)
	if err != nil {
		return nil, err
	}
	library, libraryErr := loadedLibrary(apk, identity.size, name, machine, identity.mapping.offset+pc-identity.mapping.start)
	components := []control.ComponentReadback{}
	commit, err := hex.DecodeString(source)
	if err != nil || len(commit) != 20 || hex.EncodeToString(commit) != source {
		source = "devel"
	}
	for _, item := range []struct {
		id, version string
		reader      io.Reader
	}{{"agent", source, io.NewSectionReader(apk, 0, identity.size)}, {"sing-box", version, library}} {
		if item.reader == nil || control.ValidateText(item.version) != nil {
			libraryErr = errors.New("native component unavailable")
			continue
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, item.reader); err != nil {
			return nil, errors.New("component measurement failed")
		}
		components = append(components, control.ComponentReadback{ComponentID: item.id, Platform: "android-" + arch, Version: item.version, ArtifactDigest: "sha256:" + hex.EncodeToString(hash.Sum(nil))})
	}
	current, err := readAndroidComponentIdentity(apk, pc, openMaps)
	if err != nil || current != identity {
		return nil, errors.New("executing APK changed during measurement")
	}
	return components, libraryErr
}

// androidComponentCache is one deletable in-process measurement, never a
// component authority. Holding the measured APK open prevents inode reuse from
// making a replacement file appear to be the original backing executable.
type androidComponentCache struct {
	mu         sync.Mutex
	apk        *os.File
	identity   androidComponentIdentity
	source     string
	version    string
	arch       string
	pc         uint64
	components []control.ComponentReadback
}

type androidComponentIdentity struct {
	device, ino uint64
	size        int64
	mtime       unix.Timespec
	ctime       unix.Timespec
	mapping     executableMapping
}

func readAndroidComponentFile(apk *os.File) (androidComponentIdentity, error) {
	var value unix.Stat_t
	if unix.Fstat(int(apk.Fd()), &value) != nil || value.Mode&unix.S_IFMT != unix.S_IFREG || value.Size <= 0 || value.Size > 512<<20 {
		return androidComponentIdentity{}, errors.New("APK file identity unavailable")
	}
	return androidComponentIdentity{device: value.Dev, ino: value.Ino, size: value.Size, mtime: value.Mtim, ctime: value.Ctim}, nil
}

func readAndroidComponentIdentity(apk *os.File, pc uint64, openMaps func() (io.ReadCloser, error)) (androidComponentIdentity, error) {
	maps, err := openMaps()
	if err != nil {
		return androidComponentIdentity{}, errors.New("process mappings unavailable")
	}
	defer maps.Close()
	mapping, err := mappingForPC(maps, pc)
	if err != nil {
		return androidComponentIdentity{}, err
	}
	identity, err := readAndroidComponentFile(apk)
	if err != nil {
		return androidComponentIdentity{}, err
	}
	if mapping.inode != identity.ino || mapping.major != uint64(unix.Major(identity.device)) || mapping.minor != uint64(unix.Minor(identity.device)) || mapping.offset > ^uint64(0)-(pc-mapping.start) {
		return androidComponentIdentity{}, errors.New("APK is not backing executing code")
	}
	identity.mapping = mapping
	return identity, nil
}

func (value androidComponentIdentity) file() androidComponentIdentity {
	value.mapping = executableMapping{}
	return value
}

func (cache *androidComponentCache) clearLocked() {
	if cache.apk != nil {
		cache.apk.Close()
	}
	cache.apk = nil
	cache.components = nil
	cache.identity = androidComponentIdentity{}
	cache.source, cache.version, cache.arch, cache.pc = "", "", "", 0
}

func (cache *androidComponentCache) measure(path, source, version, arch string, pc uint64, openMaps func() (io.ReadCloser, error)) ([]control.ComponentReadback, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	apk, err := os.Open(path)
	if err != nil {
		cache.clearLocked()
		return nil, errors.New("APK unavailable")
	}
	retained := false
	defer func() {
		if !retained {
			apk.Close()
		}
	}()
	identity, err := readAndroidComponentIdentity(apk, pc, openMaps)
	if err != nil {
		cache.clearLocked()
		return nil, err
	}
	if cache.apk != nil && cache.identity == identity && cache.source == source && cache.version == version && cache.arch == arch && cache.pc == pc {
		before, beforeErr := readAndroidComponentFile(cache.apk)
		current, currentErr := readAndroidComponentIdentity(apk, pc, openMaps)
		after, afterErr := readAndroidComponentFile(cache.apk)
		if beforeErr != nil || currentErr != nil || afterErr != nil || before != identity.file() || current != identity || after != identity.file() {
			cache.clearLocked()
			return nil, errors.New("executing APK changed during cached readback")
		}
		return append([]control.ComponentReadback(nil), cache.components...), nil
	}
	cache.clearLocked()
	components, err := measureOpenAndroidComponents(apk, source, version, arch, pc, openMaps, identity)
	if err != nil {
		return components, err
	}
	cache.apk, cache.identity = apk, identity
	cache.source, cache.version, cache.arch, cache.pc = source, version, arch, pc
	cache.components = append([]control.ComponentReadback(nil), components...)
	retained = true
	return components, nil
}
