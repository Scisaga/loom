// Package clientrelease consumes only the current signed release catalog and
// the original platform package formats. It never decodes historical catalogs.
package clientrelease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"loom/internal/clientcomponent"
	"loom/internal/clientdist"
	"loom/internal/control"
)

const maxPackageBytes = 256 << 20

// Store caches only authenticated package parsing. Every read rehashes the
// actual file bytes before using that removable content-addressed cache.
// ProjectionSource reads signed metadata without touching that cache or its lock.
type Store struct {
	root     string
	workRoot string
	key      ed25519.PublicKey
	mu       sync.Mutex
	packages map[string]control.ReleasePackage
}

func New(root string, key ed25519.PublicKey) (*Store, error) {
	return NewWithWorkRoot(root, key, filepath.Join(root, ".download-work"))
}

// NewWithWorkRoot puts disposable byte captures on caller-owned disk, separately
// from a control's read-only release input. Captures are never release authority.
func NewWithWorkRoot(root string, key ed25519.PublicKey, workRoot string) (*Store, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("release root or independent trust input is invalid")
	}
	if !filepath.IsAbs(workRoot) || filepath.Clean(workRoot) != workRoot || workRoot == root {
		return nil, errors.New("release download work root is invalid")
	}
	return &Store{root: root, workRoot: workRoot, key: append(ed25519.PublicKey(nil), key...), packages: map[string]control.ReleasePackage{}}, nil
}

func digestPath(prefix, digest, name string) string {
	return filepath.Join(prefix, strings.TrimPrefix(digest, "sha256:"), name)
}

func packageCacheKey(entry control.ReleaseEntry) string {
	return entry.Artifact.Digest + "/" + entry.ManifestDigest
}

func openFile(root *os.Root, path string, limit int64) (*os.File, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > limit {
		return nil, errors.New("release entry is not a bounded regular file")
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		f.Close()
		return nil, errors.New("release entry changed while opening")
	}
	return f, nil
}

func readFile(root *os.Root, path string, limit int64) ([]byte, error) {
	f, err := openFile(root, path, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, errors.New("release entry exceeds its read boundary")
	}
	return body, nil
}

// A cached parse is reusable only after the actual complete package still
// matches its signed bytes. Hashing that file needs no second in-memory copy.
func verifyArtifactFile(root *os.Root, artifact control.ReleaseArtifact) error {
	f, err := openFile(root, digestPath("bin", artifact.Digest, ""), int64(artifact.Size))
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.CopyBuffer(hash, io.LimitReader(f, int64(artifact.Size)+1), make([]byte, 32<<10))
	if err != nil {
		return err
	}
	if n != int64(artifact.Size) || fmt.Sprintf("sha256:%x", hash.Sum(nil)) != artifact.Digest {
		return errors.New("release package differs from its signed digest or size")
	}
	return nil
}

func (store *Store) Read() (control.ReleaseSet, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var zero control.ReleaseSet
	root, err := os.OpenRoot(store.root)
	if err != nil {
		return zero, err
	}
	defer root.Close()
	id, err := currentCatalog(root)
	if err != nil {
		return zero, err
	}
	return store.readCatalog(root, id)
}

// ReadCatalog verifies an explicitly addressed immutable catalog. It does not
// select an installed generation or change current; old download links remain
// useful without introducing an installation fallback.
func (store *Store) ReadCatalog(id string) (control.ReleaseSet, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	root, err := os.OpenRoot(store.root)
	if err != nil {
		return control.ReleaseSet{}, err
	}
	defer root.Close()
	return store.readCatalog(root, id)
}

// ReadArtifactRange reads a sample for comparison with a public download path.
// Publication verifies the complete source and target artifacts independently.
func (store *Store) ReadArtifactRange(artifact control.ReleaseArtifact, offset int64, sample []byte) error {
	if artifact.Validate() != nil || uint64(artifact.Size) > maxPackageBytes || offset < 0 || len(sample) == 0 || offset > int64(artifact.Size)-int64(len(sample)) {
		return errors.New("invalid release artifact sample coordinates")
	}
	root, err := os.OpenRoot(store.root)
	if err != nil {
		return err
	}
	defer root.Close()
	file, err := openFile(root, digestPath("bin", artifact.Digest, ""), int64(artifact.Size))
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() != int64(artifact.Size) {
		return errors.New("release source differs from its signed size")
	}
	_, err = file.ReadAt(sample, offset)
	return err
}

func (store *Store) readSignedCatalog(root *os.Root, id string) (control.ReleaseSet, error) {
	var zero control.ReleaseSet
	if control.ValidateDigest(id) != nil {
		return zero, errors.New("release catalog digest is invalid")
	}
	body, err := readFile(root, digestPath("catalogs", id, "catalog.json"), 1<<20)
	if err != nil {
		return zero, err
	}
	signature, err := readFile(root, digestPath("catalogs", id, "catalog.sig"), ed25519.SignatureSize)
	if err != nil {
		return zero, err
	}
	catalog, err := control.VerifyReleaseCatalog(body, signature, store.key)
	if err != nil {
		return zero, err
	}
	if control.ReleaseDigest(body) != id {
		return zero, errors.New("release catalog differs from its content address")
	}
	result := control.ReleaseSet{ID: id, Catalog: catalog, Packages: []control.ReleasePackage{}, CatalogBody: body, CatalogSignature: signature}
	for _, entry := range catalog.Entries {
		if uint64(entry.Artifact.Size) > maxPackageBytes {
			return zero, errors.New("release package exceeds the reader boundary")
		}
		manifest, err := readFile(root, digestPath("manifests", entry.ManifestDigest, "manifest.json"), 64<<10)
		if err != nil {
			return zero, err
		}
		signed, err := readFile(root, digestPath("manifests", entry.ManifestDigest, "manifest.sig"), ed25519.SignatureSize)
		if err != nil {
			return zero, err
		}
		parsed, err := signedPackage(entry, manifest, signed, store.key)
		if err != nil {
			return zero, err
		}
		result.Packages = append(result.Packages, parsed)
	}
	if err := validateBootstrapBindings(result); err != nil {
		return zero, err
	}
	return result, nil
}

// Full consumers additionally validate actual artifact bytes. The removable
// package cache is touched only while the caller holds store.mu.
func (store *Store) readCatalog(root *os.Root, id string) (control.ReleaseSet, error) {
	result, err := store.readSignedCatalog(root, id)
	if err != nil {
		return control.ReleaseSet{}, err
	}
	var zero control.ReleaseSet
	for _, pkg := range result.Packages {
		entry, manifest, signed := pkg.Entry, pkg.ManifestBody, pkg.Signature
		parsed, ok := store.packages[packageCacheKey(entry)]
		if !ok {
			artifact, err := store.captureArtifact(context.Background(), root, entry.Artifact)
			if err != nil {
				return zero, err
			}
			parsed, err = store.inspectCaptured(context.Background(), artifact, pkg)
			err = errors.Join(err, artifact.Close())
			if err != nil {
				return zero, err
			}
			store.packages[packageCacheKey(entry)] = parsed
		} else if err := verifyArtifactFile(root, entry.Artifact); err != nil {
			return zero, err
		}
		if parsed.Entry != entry {
			return zero, errors.New("release catalog coordinates differ from the original package manifest")
		}
		if !bytes.Equal(manifest, parsed.ManifestBody) || !bytes.Equal(signed, parsed.Signature) {
			return zero, errors.New("release manifest or signature differs from its original package bytes")
		}
	}
	return result, nil
}

func clonePackage(value control.ReleasePackage) control.ReleasePackage {
	value.ManifestBody = append([]byte(nil), value.ManifestBody...)
	value.Signature = append([]byte(nil), value.Signature...)
	value.Components = append([]control.ComponentReadback(nil), value.Components...)
	if value.Bootstrap != nil {
		copy := *value.Bootstrap
		copy.Packages = append([]control.ReleaseEntry(nil), copy.Packages...)
		value.Bootstrap = &copy
	}
	return value
}

// Inspect binds a download to its original manifest and to the distinct files
// whose digests the running program can actually report.
func Inspect(name string, body []byte, key ed25519.PublicKey) (control.ReleasePackage, error) {
	var result control.ReleasePackage
	if len(body) == 0 || len(body) > maxPackageBytes {
		return result, errors.New("release package size is invalid")
	}
	artifact := control.ReleaseArtifact{Name: name, Digest: control.ReleaseDigest(body), Size: control.U64(len(body)), Audience: "public"}
	switch {
	case strings.HasPrefix(name, "loom-client-linux-") && strings.HasSuffix(name, ".tar.gz"):
		value, err := clientdist.VerifyPackage(body, key)
		if err != nil {
			return result, err
		}
		m := value.Manifest
		artifact.MediaType = "application/gzip"
		result = control.ReleasePackage{Entry: control.ReleaseEntry{ComponentID: m.Kind, Platform: m.OS + "-" + m.Arch, ManifestDigest: control.ReleaseDigest(value.ManifestBody), Artifact: artifact}, ManifestBody: value.ManifestBody, Signature: value.Signature, Version: m.Version, SourceCommit: m.Loom.Commit, Generation: m.Generation,
			Components: []control.ComponentReadback{{ComponentID: "agent", Platform: m.OS + "-" + m.Arch, Version: m.Version, ArtifactDigest: "sha256:" + m.Loom.SHA256}, {ComponentID: "sing-box", Platform: m.OS + "-" + m.Arch, Version: m.SingBox.Version, ArtifactDigest: "sha256:" + m.SingBox.SHA256}}}
	case strings.HasPrefix(name, "loom-windows-dataplane-") && strings.HasSuffix(name, ".zip"):
		value, err := clientcomponent.Verify(body, key)
		if err != nil {
			return result, err
		}
		m := value.Manifest
		if name != fmt.Sprintf("loom-windows-dataplane-%s-%s.zip", m.Version, m.Arch) {
			return result, errors.New("Windows component filename differs from its signed coordinates")
		}
		artifact.MediaType = "application/zip"
		result = control.ReleasePackage{Entry: control.ReleaseEntry{ComponentID: m.Kind, Platform: m.OS + "-" + m.Arch, ManifestDigest: control.ReleaseDigest(value.ManifestBody), Artifact: artifact}, ManifestBody: value.ManifestBody, Signature: value.Signature, Version: m.Version, SourceCommit: m.SingBox.Commit, Generation: m.Generation,
			Components: []control.ComponentReadback{{ComponentID: "sing-box", Platform: m.OS + "-" + m.Arch, Version: m.SingBox.Version, ArtifactDigest: "sha256:" + m.SingBox.SHA256}, {ComponentID: "wintun", Platform: m.OS + "-" + m.Arch, Version: m.Wintun.Version, ArtifactDigest: "sha256:" + m.Wintun.SHA256}}}
	default:
		return result, errors.New("release package manifest contract is undefined")
	}
	if err := result.Entry.Validate(); err != nil {
		return control.ReleasePackage{}, err
	}
	return result, nil
}

func (store *Store) Open(ctx context.Context, catalogID string, artifact control.ReleaseArtifact) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(store.root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	current, err := store.readSignedCatalog(root, catalogID)
	if err != nil {
		return nil, err
	}
	var selected *control.ReleasePackage
	for _, pkg := range current.Packages {
		if pkg.Entry.Artifact == artifact {
			selected = &pkg
			break
		}
	}
	if selected == nil {
		return nil, errors.New("artifact is not in the verified current catalog")
	}
	input, err := store.captureArtifact(ctx, root, artifact)
	if err != nil {
		return nil, err
	}
	return store.openCaptured(ctx, input, *selected, store.inspectCaptured)
}

// Waiting for an existing cold parse must not retain an abandoned request's
// capture. No goroutine is left behind waiting on the cache mutex.
func (store *Store) lockPackageCache(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if store.mu.TryLock() {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (store *Store) openCaptured(ctx context.Context, input *capturedArtifact, selected control.ReleasePackage, inspect func(context.Context, *capturedArtifact, control.ReleasePackage) (control.ReleasePackage, error)) (_ io.ReadCloser, resultErr error) {
	failed := true
	defer func() {
		if failed {
			resultErr = errors.Join(resultErr, input.Close())
		}
	}()
	if err := store.lockPackageCache(ctx); err != nil {
		return nil, err
	}
	defer store.mu.Unlock()
	parsed, cached := store.packages[packageCacheKey(selected.Entry)]
	var err error
	if !cached {
		parsed, err = inspect(ctx, input, selected)
	}
	if err == nil && (parsed.Entry != selected.Entry || !bytes.Equal(parsed.ManifestBody, selected.ManifestBody) || !bytes.Equal(parsed.Signature, selected.Signature)) {
		err = errors.New("release package differs from its original signed coordinates")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	store.packages[packageCacheKey(selected.Entry)] = parsed
	failed = false
	return input, nil
}
