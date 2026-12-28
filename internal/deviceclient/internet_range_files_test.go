package deviceclient

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"loom/internal/control"
	"loom/protocol"
)

func TestDecodedInternetRangeCacheKeepsLargeRulesWithinBudget(t *testing.T) {
	var cache internetRangeCache
	digests := make([]string, 3)
	domain := strings.Repeat("a", 55) + "." + strings.Repeat("b", 55) + ".example"
	for i := range digests {
		manifest := protocol.InternetRangeManifest{Schema: 3, Rules: make([]protocol.InternetRule, 24_000)}
		for j := range manifest.Rules {
			manifest.Rules[j] = protocol.InternetRule(fmt.Sprintf("+.demo-%d-%05d.%s", i, j, domain))
		}
		body, err := control.CanonicalEncode(manifest)
		if err != nil || len(body) <= 1<<20 {
			t.Fatal("test needs a canonical range larger than one MiB", err)
		}
		digest, err := control.InternetRangeDigest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		digests[i] = digest
		content, err := control.VerifyInternetRangeContent(body, digest)
		if err != nil {
			t.Fatal(err)
		}
		cache.retain(digest, content)
		if _, ok := cache.find(digest); !ok || cache.bytes > decodedInternetRangeBudget {
			t.Fatal("the large range was not retained within the shared budget")
		}
	}
	if _, ok := cache.find(digests[0]); ok || len(cache.entries) != 2 {
		t.Fatal("the oldest range was not evicted when the total byte budget was exceeded")
	}
}

func TestVerifiedRangeReadRereadsTheFileAndKeepsRulesOwned(t *testing.T) {
	files := InternetRangeFiles(filepath.Join(t.TempDir(), "ranges"))
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"one.example:443"}}
	digest, err := control.InternetRangeDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.SaveInternetRange(digest, manifest); err != nil {
		t.Fatal(err)
	}
	first, err := files.LoadInternetRange(digest)
	if err != nil {
		t.Fatal(err)
	}
	first.Rules[0] = "two.example:443"
	next, err := files.LoadInternetRange(digest)
	if err != nil || len(next.Rules) != 1 || next.Rules[0] != manifest.Rules[0] {
		t.Fatal("a caller changed the decoded cache", err)
	}

	path := filepath.Join(string(files), strings.TrimPrefix(digest, "sha256:"))
	replacement, err := control.CanonicalEncode(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, replacement, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := files.LoadInternetRange(digest); err == nil {
		t.Fatal("replacement bytes were hidden by the decoded cache")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := files.LoadInternetRange(digest); err == nil {
		t.Fatal("a missing file was hidden by the decoded cache")
	}
	if err := files.SaveInternetRange(digest, manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := files.LoadInternetRange(digest); err != nil {
		t.Fatal("restoring the canonical content did not repair the read", err)
	}
}

type testAndroidRangeStore struct {
	IdentityStore
	files InternetRangeFiles
}

func (s testAndroidRangeStore) Platform() string                       { return "android" }
func (s testAndroidRangeStore) InternetRangeFiles() InternetRangeFiles { return s.files }

func TestConfigurationFollowDetectsChangedRangeFilesWithoutAuthorizingContent(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		t.Skip("exercise Android filesystem change metadata on Linux")
	}
	files := InternetRangeFiles(filepath.Join(t.TempDir(), "ranges"))
	store := testAndroidRangeStore{files: files}
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"one.example:443"}}
	digest, err := control.InternetRangeDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	view := control.DeviceView{InternetRanges: &[]control.InternetRangeReference{{ServiceID: "demo-service", Digest: digest}}}
	seen := func() *rangeFilesSeen { return observeRangeFiles(store, view, "demo-config") }
	if seen().same(seen()) {
		t.Fatal("absent files suppressed a repair")
	}
	if err := files.SaveInternetRange(digest, manifest); err != nil {
		t.Fatal(err)
	}
	before := seen()
	if before.same(observeRangeFiles(store, view, "demo-other")) {
		t.Fatal("unrelated configuration suppressed repair")
	}
	if !before.same(seen()) {
		t.Fatal("stable files are not recognized")
	}
	file := filepath.Join(string(files), strings.TrimPrefix(digest, "sha256:"))
	old, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	// Set the mtime far in the past before both snapshots so a coarse
	// filesystem clock cannot accidentally detect the edit by mtime alone.
	oldTime := old.ModTime().Add(-time.Hour)
	if err := os.Chtimes(file, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	before = seen()
	manifest.Rules[0] = "two.example:443"
	other, err := control.CanonicalEncode(manifest)
	if err != nil || int64(len(other)) != old.Size() {
		t.Fatal("fixture needs equal-length contents", err)
	}
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(file, other, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if before.same(seen()) {
		t.Fatal("in-place replacement was missed")
	}
	if _, err := files.LoadInternetRange(digest); err == nil {
		t.Fatal("metadata authorized different bytes")
	}
	before = seen()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if before.same(seen()) {
		t.Fatal("missing file was missed")
	}
	manifest.Rules[0] = "one.example:443"
	if err := files.SaveInternetRange(digest, manifest); err != nil {
		t.Fatal(err)
	}
	if before.same(seen()) {
		t.Fatal("replacement file was missed")
	}
}

func TestVerifiedRangeReadRequiresExactFileSize(t *testing.T) {
	const data = `{"rules":["one.example:443"],"schema":3}`
	const size = int64(len(data))
	for _, n := range []int64{-1, 0, size - 1, size, size + 1, control.InternetRangeMaxBytes + 1} {
		body, err := readInternetRangeFile(strings.NewReader(data), n)
		if n == size {
			if err != nil || string(body) != data {
				t.Fatal("lost the original file", err)
			}
		} else if err == nil || body != nil {
			t.Fatal("accepted a file with mismatched size", n)
		}
	}
}
