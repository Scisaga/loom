package deviceclient

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"

	"loom/internal/control"
	"loom/protocol"
)

// InternetRangeFiles holds disposable private content, addressed by the exact
// digest in the accepted View. The identity file still owns authorization.
type InternetRangeFiles string

// The same canonical range may occur in many configuration confirmations.
// Retain a small number of decoded values without retaining file handles.
const decodedInternetRangeBudget = 8 << 20
const decodedInternetRangeEntries = 4

type decodedInternetRange struct {
	digest  string
	content control.VerifiedInternetRange
}

type internetRangeCache struct {
	sync.Mutex
	entries []decodedInternetRange
	bytes   int
}

var decodedInternetRanges internetRangeCache

func (cache *internetRangeCache) find(digest string) (control.VerifiedInternetRange, bool) {
	cache.Lock()
	defer cache.Unlock()
	for _, prior := range cache.entries {
		if prior.digest == digest {
			return prior.content, true
		}
	}
	return control.VerifiedInternetRange{}, false
}

func (cache *internetRangeCache) retain(digest string, content control.VerifiedInternetRange) {
	size := content.DecodedSize()
	if size > decodedInternetRangeBudget {
		return
	}
	cache.Lock()
	defer cache.Unlock()
	for _, prior := range cache.entries {
		if prior.digest == digest {
			return
		}
	}
	for len(cache.entries) >= decodedInternetRangeEntries || cache.bytes+size > decodedInternetRangeBudget {
		cache.bytes -= cache.entries[0].content.DecodedSize()
		cache.entries = slices.Delete(cache.entries, 0, 1)
	}
	cache.entries = append(cache.entries, decodedInternetRange{digest: digest, content: content})
	cache.bytes += size
}

func (files InternetRangeFiles) dir(create bool) (string, error) {
	directory := string(files)
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return "", errors.New("Internet range files require an absolute private directory")
	}
	if create {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return "", err
		}
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("Internet range directory must be private")
	}
	return directory, nil
}

func (files InternetRangeFiles) LoadInternetRange(digest string) (protocol.InternetRangeManifest, error) {
	content, err := files.loadVerifiedRange(digest)
	return content.Manifest(), err
}

func (files InternetRangeFiles) loadVerifiedRange(digest string) (control.VerifiedInternetRange, error) {
	if control.ValidateDigest(digest) != nil {
		return control.VerifiedInternetRange{}, errors.New("invalid Internet range content digest")
	}
	directory, err := files.dir(false)
	if err != nil {
		return control.VerifiedInternetRange{}, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return control.VerifiedInternetRange{}, err
	}
	defer root.Close()
	file, err := root.Open(strings.TrimPrefix(digest, "sha256:"))
	if err != nil {
		return control.VerifiedInternetRange{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 || info.Size() > control.InternetRangeMaxBytes {
		return control.VerifiedInternetRange{}, errors.New("Internet range content is not a bounded private file")
	}
	if prior, ok := decodedInternetRanges.find(digest); ok {
		if err := prior.CheckBytes(file); err != nil {
			return control.VerifiedInternetRange{}, err
		}
		return prior, nil
	}

	body, err := readInternetRangeFile(file, info.Size())
	if err != nil {
		return control.VerifiedInternetRange{}, err
	}
	content, err := control.VerifyInternetRangeContent(body, digest)
	if err == nil {
		decodedInternetRanges.retain(digest, content)
	}
	return content, err
}

func readInternetRangeFile(file io.Reader, size int64) ([]byte, error) {
	if size <= 0 || size > control.InternetRangeMaxBytes {
		return nil, errors.New("invalid Internet range file size")
	}
	// The regular file is already open and bounded. Read into one buffer,
	// rejecting both a short read and any bytes beyond the inspected size.
	body := make([]byte, size)
	if _, err := io.ReadFull(file, body); err != nil {
		return nil, err
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, errors.New("Internet range file did not end at the inspected size")
	}
	return body, nil
}

func (files InternetRangeFiles) SaveInternetRange(digest string, manifest protocol.InternetRangeManifest) error {
	if actual, err := control.InternetRangeDigest(manifest); err != nil || actual != digest {
		return errors.New("refusing Internet range content with an unverified digest")
	}
	directory, err := files.dir(true)
	if err != nil {
		return err
	}
	body, err := control.CanonicalEncode(manifest)
	if err != nil || len(body) > control.InternetRangeMaxBytes {
		return errors.New("Internet range content exceeds its accepted file bound")
	}
	file, err := os.CreateTemp(directory, ".range-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(body); err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	destination := filepath.Join(directory, strings.TrimPrefix(digest, "sha256:"))
	if err := replaceProtectedFile(file.Name(), destination); err != nil {
		return err
	}
	return syncProtectedDirectory(directory)
}

// VerifiedContent checks the current file bytes and all current Policy bindings.
// Callers that only need to check or render content need no mutable rule slices.
func (files InternetRangeFiles) VerifiedContent(view control.DeviceView) (map[string]control.VerifiedInternetRange, error) {
	if view.InternetRanges == nil {
		return nil, nil
	}
	digests := view.SortedInternetRangeDigests()
	verified := make(map[string]control.VerifiedInternetRange, len(digests))
	for _, digest := range digests {
		content, err := files.loadVerifiedRange(digest)
		if err != nil {
			return nil, errors.Join(ErrInternetRangeContentUnavailable, err)
		}
		verified[digest] = content
	}
	if err := control.CheckInternetRangePolicies(view, verified); err != nil {
		return nil, errors.Join(ErrInternetRangeContentUnavailable, err)
	}
	return verified, nil
}

func (files InternetRangeFiles) Content(view control.DeviceView) (map[string]protocol.InternetRangeManifest, error) {
	verified, err := files.VerifiedContent(view)
	if err != nil || verified == nil {
		return nil, err
	}
	content := make(map[string]protocol.InternetRangeManifest, len(verified))
	for digest, rangeContent := range verified {
		content[digest] = rangeContent.Manifest()
	}
	return content, nil
}

func (store *Store) InternetRangeFiles() InternetRangeFiles {
	return InternetRangeFiles(store.path + ".ranges")
}

func (files InternetRangeFiles) StageDelivery(delivery control.DeviceRangeDelivery) error {
	if err := delivery.Validate(); err != nil {
		return err
	}
	for _, digest := range delivery.Configuration.View.SortedInternetRangeDigests() {
		if _, err := files.loadVerifiedRange(digest); err == nil {
			continue
		}
		if err := files.SaveInternetRange(digest, delivery.Manifests[digest]); err != nil {
			return err
		}
	}
	_, err := files.VerifiedContent(delivery.Configuration.View)
	return err
}

func ReadPolicySelectionReplacement(body []byte) (control.DeviceViewEnvelope, *control.DeviceRangeDelivery, error) {
	var envelope control.DeviceViewEnvelope
	if err := control.DecodeCanonical(body, &envelope, stateLimits); err == nil {
		return envelope, nil, nil
	}
	delivery, err := control.DecodeDeviceRangeDelivery(body)
	if err != nil {
		return control.DeviceViewEnvelope{}, nil, err
	}
	return delivery.Configuration, &delivery, nil
}

// rangeFilesSeen is a repair hint scoped to a live configuration follow.
// It never supplies file contents or authenticates a configuration. Only a
// successful full check bracketed by identical observations can seed it.
type rangeFilesSeen struct {
	digest string
	files  []os.FileInfo
}

func observeRangeFiles(store IdentityStore, view control.DeviceView, digest string) *rangeFilesSeen {
	if view.InternetRanges == nil || len(*view.InternetRanges) == 0 || store.Platform() != "android" {
		return nil
	}
	storage, ok := store.(internetRangeFileStore)
	if !ok {
		return nil
	}
	directory, err := storage.InternetRangeFiles().dir(false)
	if err != nil {
		return nil
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil
	}
	defer root.Close()
	seen := &rangeFilesSeen{digest: digest, files: make([]os.FileInfo, 0, len(*view.InternetRanges))}
	for _, ref := range *view.InternetRanges {
		info, err := root.Lstat(strings.TrimPrefix(ref.Digest, "sha256:"))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys() == nil {
			return nil
		}
		seen.files = append(seen.files, info)
	}
	return seen
}

func (a *rangeFilesSeen) same(b *rangeFilesSeen) bool {
	if a == nil || b == nil || a.digest != b.digest {
		return false
	}
	return slices.EqualFunc(a.files, b.files, func(x, y os.FileInfo) bool {
		// Android stat includes inode change time. Restoring mtime after a
		// same-length edit must still trigger the normal content check.
		return os.SameFile(x, y) && reflect.DeepEqual(x.Sys(), y.Sys())
	})
}
