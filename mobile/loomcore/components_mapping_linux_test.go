package loomcore

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestAndroidMappingReadsCompleteStreamAndRejectsUnprovedRows(t *testing.T) {
	valid := "1000-2000 r-xp 00000120 01:02 17 /demo.apk\n"
	want := executableMapping{0x1000, 0x2000, 0x120, 1, 2, 17}
	for _, text := range []string{valid, strings.TrimSuffix(valid, "\n"), strings.ReplaceAll(valid, "\n", "\r\n"), "0-1000 rw-p 0 00:00 0\n" + valid + "2000-3000 r--p 0 00:00 0\n", strings.Replace(valid, " ", "\t", 1)} {
		for _, pc := range []uint64{0x1000, 0x1010, 0x1fff} {
			got, err := mappingForPC(strings.NewReader(text), pc)
			if err != nil || got != want {
				t.Fatal("valid mapped code changed", got, err)
			}
		}
	}
	for name, text := range map[string]string{
		"empty": "", "outside": "2000-3000 r-xp 0 01:02 17\n", "exclusive-end": "0000-1000 r-xp 0 01:02 17\n",
		"duplicate": valid + valid, "overlap": valid + "0000-3000 r-xp 0 01:02 17\n", "not-executable": strings.Replace(valid, "r-xp", "r--p", 1),
		"anonymous": strings.Replace(valid, " 17 ", " 0 ", 1), "short-permissions": strings.Replace(valid, "r-xp", "rx", 1),
		"missing-field": "1000-2000 r-xp 0 01:02\n", "bad-bounds": strings.Replace(valid, "1000-2000", "1000-2000-3000", 1),
		"bad-device": strings.Replace(valid, "01:02", "01:02:03", 1), "overflow": strings.Replace(valid, "00000120", "10000000000000000", 1),
		"invalid-nonmatching-prefix": "0-100 r--p broken 01:02 17\n" + valid,
		"invalid-nonmatching-suffix": valid + "3000-4000 r--p 0 invalid 17\n",
		"read-line-bound":            valid + "3000-4000 r--p 0 01:02 17 /" + strings.Repeat("a", 64*1024) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := mappingForPC(strings.NewReader(text), 0x1000); err == nil {
				t.Fatal("unproved stream accepted")
			}
		})
	}
	// Finding code does not permit ignoring a later file or read failure.
	failed := io.MultiReader(strings.NewReader(valid), mappingReadFailure{})
	if _, err := mappingForPC(failed, 0x1000); err == nil {
		t.Fatal("suffix I/O failure accepted after matched row")
	}
}

type mappingReadFailure struct{}

func (mappingReadFailure) Read([]byte) (int, error) { return 0, errors.New("demo map read failure") }

type trackedMappingReader struct {
	io.Reader
	closed int
	read   int
}

func (r *trackedMappingReader) Read(body []byte) (int, error) {
	n, err := r.Reader.Read(body)
	r.read += n
	return n, err
}
func (r *trackedMappingReader) Close() error { r.closed++; return nil }

func TestAndroidComponentIdentityClosesCurrentMappingReaders(t *testing.T) {
	path, _, maps := androidMappedFixture(t, elf.EM_X86_64, "lib/x86_64/libbox.so")
	apk, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer apk.Close()
	for _, broken := range []bool{false, true} {
		reader := &trackedMappingReader{Reader: bytes.NewReader(maps)}
		if broken {
			reader.Reader = io.MultiReader(bytes.NewReader(maps), mappingReadFailure{})
		}
		_, err := readAndroidComponentIdentity(apk, 0x1010, func() (io.ReadCloser, error) { return reader, nil })
		if (err != nil) != broken || reader.closed != 1 || reader.read != len(maps) {
			t.Fatal("current maps not completely read and closed", reader.read, reader.closed, err)
		}
	}
}

func BenchmarkAndroidMappingStream(b *testing.B) {
	var fixture strings.Builder
	for i := 0; i < 4096; i++ {
		fmt.Fprintf(&fixture, "%x-%x r--p 00000000 00:00 0 /demo-mapping-%d\n", i*4096, (i+1)*4096, i)
	}
	fixture.WriteString("1000000-1001000 r-xp 00000120 01:02 17 /demo.apk\n")
	body := []byte(fixture.String())
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for b.Loop() {
		mapping, err := mappingForPC(bytes.NewReader(body), 0x1000010)
		if err != nil || mapping.inode != 17 {
			b.Fatal(mapping, err)
		}
	}
}
