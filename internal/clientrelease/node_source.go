package clientrelease

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

type nodeSource struct {
	state, root string
	key         ed25519.PublicKey
}

// NewNodeSource reuses the original public catalog and package readers. Only
// their authenticated originals are cached; the admitted device channel
// supplies exact public artifacts on demand, without a second publisher.
func NewNodeSource(state string, key ed25519.PublicKey) (control.ReleaseSource, error) {
	if !filepath.IsAbs(state) || filepath.Clean(state) != state || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid node public release inputs")
	}
	return &nodeSource{state: state, root: filepath.Join(filepath.Dir(state), "node-setup"), key: append(ed25519.PublicKey(nil), key...)}, nil
}

func VerifyPublicReleaseMaterials(value control.PublicReleaseMaterials, key ed25519.PublicKey) ([]control.ReleaseSet, error) {
	if err := value.Validate(); err != nil {
		return nil, err
	}
	sets := []control.ReleaseSet{}
	for _, original := range value.Catalogs {
		body := []byte(original.CatalogBody)
		signature, _ := base64.RawURLEncoding.DecodeString(original.CatalogSignature)
		catalog, err := control.VerifyReleaseCatalog(body, signature, key)
		if err != nil {
			return nil, err
		}
		set := control.ReleaseSet{ID: control.ReleaseDigest(body), Catalog: catalog, CatalogBody: body, CatalogSignature: signature, Packages: []control.ReleasePackage{}}
		for i, manifest := range original.Manifests {
			signed, _ := base64.RawURLEncoding.DecodeString(manifest.Signature)
			pkg, err := signedPackage(catalog.Entries[i], []byte(manifest.Body), signed, key)
			if err != nil {
				return nil, err
			}
			set.Packages = append(set.Packages, pkg)
		}
		if err := validateBootstrapBindings(set); err != nil {
			return nil, err
		}
		sets = append(sets, set)
	}
	return sets, nil
}
func (source *nodeSource) materials() (control.PublicReleaseMaterials, []control.ReleaseSet, error) {
	var originals control.PublicReleaseMaterials
	root, err := os.OpenRoot(source.root)
	if err != nil {
		return originals, nil, err
	}
	defer root.Close()
	body, err := readFile(root, "public-releases.json", 8<<20)
	if err != nil {
		return originals, nil, err
	}
	if err = control.DecodeCanonical(body, &originals, control.ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 32, MaxItems: 1 << 18}); err != nil {
		return originals, nil, err
	}
	sets, err := VerifyPublicReleaseMaterials(originals, source.key)
	return originals, sets, err
}
func (source *nodeSource) Read() (control.ReleaseSet, error) {
	originals, sets, err := source.materials()
	if err != nil {
		return control.ReleaseSet{}, err
	}
	for _, set := range sets {
		if set.ID == originals.CurrentCatalog {
			return set, nil
		}
	}
	return control.ReleaseSet{}, errors.New("current public catalog unavailable")
}
func (source *nodeSource) ReadCatalog(id string) (control.ReleaseSet, error) {
	if control.ValidateDigest(id) != nil {
		return control.ReleaseSet{}, errors.New("invalid public catalog address")
	}
	_, sets, err := source.materials()
	if err != nil {
		return control.ReleaseSet{}, err
	}
	for _, set := range sets {
		if set.ID == id {
			return set, nil
		}
	}
	return control.ReleaseSet{}, errors.New("original public catalog unavailable")
}
func openNodePublicArtifact(path string, artifact control.ReleaseArtifact) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(artifact.Size) {
		return nil, errors.New("public artifact cache differs from signed coordinates")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) {
		file.Close()
		return nil, errors.New("public artifact changed during open")
	}
	hash := sha256.New()
	n, err := io.CopyBuffer(hash, io.LimitReader(file, int64(artifact.Size)+1), make([]byte, 32<<10))
	if err != nil || n != int64(artifact.Size) || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != artifact.Digest {
		file.Close()
		return nil, errors.New("public artifact cache digest differs")
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
func (source *nodeSource) Open(ctx context.Context, id string, artifact control.ReleaseArtifact) (io.ReadCloser, error) {
	set, err := source.ReadCatalog(id)
	if err != nil {
		return nil, err
	}
	found := false
	for _, pkg := range set.Packages {
		found = found || pkg.Entry.Artifact == artifact
	}
	if !found || artifact.Audience != "public" || artifact.Size > maxPackageBytes {
		return nil, errors.New("public artifact has no authenticated catalog entry")
	}
	directory := filepath.Join(source.root, "public-artifacts")
	path := filepath.Join(directory, strings.TrimPrefix(artifact.Digest, "sha256:"))
	if file, e := openNodePublicArtifact(path, artifact); e == nil {
		return file, nil
	}
	if err = prepareDownloadWork(directory); err != nil {
		return nil, err
	}
	store, err := deviceclient.Load(source.state)
	if err != nil {
		return nil, err
	}
	temporary, err := os.CreateTemp(directory, ".download-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(temporary.Name())
	defer temporary.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	request := control.NodeSetupReleaseDownload{Schema: 3, CatalogDigest: id, ArtifactDigest: artifact.Digest}
	if err = deviceclient.DownloadNodeSetupReleaseTo(ctx, store, request, int64(artifact.Size), directory, temporary); err != nil {
		return nil, err
	}
	if err = temporary.Sync(); err != nil {
		return nil, err
	}
	if err = temporary.Close(); err != nil {
		return nil, err
	}
	if err = os.Rename(temporary.Name(), path); err != nil {
		return nil, err
	}
	return openNodePublicArtifact(path, artifact)
}
