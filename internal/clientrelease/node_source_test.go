package clientrelease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"loom/internal/androidrelease"
	"loom/internal/control"
)

func TestNodeReleaseSourceVerifiesIndependentOriginalsAndRechecksArtifactCache(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	artifact := []byte("demo-public-artifact")
	manifest := androidrelease.Manifest{Schema: 3, Kind: androidrelease.Kind, Generation: 1, ApplicationID: androidrelease.PackageID, VersionCode: 1, VersionName: "demo-version", SourceCommit: strings.Repeat("a", 40), AARSHA256: strings.Repeat("b", 64), SingBoxVersion: "demo-native", Artifact: control.ReleaseArtifact{Name: androidrelease.Name, Digest: control.ReleaseDigest(artifact), Size: control.U64(len(artifact)), MediaType: androidrelease.MediaType, Audience: "public"}, NativeLibraries: []androidrelease.NativeLibrary{{Arch: "amd64", Path: "lib/x86_64/libbox.so", SHA256: strings.Repeat("e", 64), Size: 10}, {Arch: "arm64", Path: "lib/arm64-v8a/libbox.so", SHA256: strings.Repeat("f", 64), Size: 11}}}
	body, err := control.CanonicalEncode(manifest)
	if err != nil {
		t.Fatal(err)
	}
	signed := ed25519.Sign(key, append([]byte("loom-release-manifest-v3\x00"), body...))
	entry := control.ReleaseEntry{ComponentID: manifest.Kind, Platform: "android-any", ManifestDigest: control.ReleaseDigest(body), Artifact: manifest.Artifact}
	catalog, signature, err := control.SignReleaseCatalog(control.ReleaseCatalog{Schema: 3, Generation: 1, Entries: []control.ReleaseEntry{entry}}, key)
	if err != nil {
		t.Fatal(err)
	}
	materials := control.PublicReleaseMaterials{CurrentCatalog: control.ReleaseDigest(catalog), Catalogs: []control.PublicReleaseCatalog{{CatalogBody: string(catalog), CatalogSignature: base64.RawURLEncoding.EncodeToString(signature), Manifests: []control.PublicReleaseManifest{{Body: string(body), Signature: base64.RawURLEncoding.EncodeToString(signed)}}}}}
	sets, err := VerifyPublicReleaseMaterials(materials, key.Public().(ed25519.PublicKey))
	if err != nil || len(sets) != 1 || !reflect.DeepEqual(sets[0].Packages[0].Components, manifest.Components()) {
		t.Fatal("original signed metadata did not retain component expectations", err)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{18}, ed25519.SeedSize))
	if _, err = VerifyPublicReleaseMaterials(materials, other.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("untrusted control selected its own platform key")
	}
	root := t.TempDir()
	state := filepath.Join(root, "demo-state.json")
	encoded, _ := control.CanonicalEncode(materials)
	writeProjectionFile(t, root, "node-setup/public-releases.json", encoded)
	source, err := NewNodeSource(state, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	read, err := source.Read()
	if err != nil || read.ID != materials.CurrentCatalog {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "node-setup/public-artifacts", strings.TrimPrefix(manifest.Artifact.Digest, "sha256:"))
	writeProjectionFile(t, root, strings.TrimPrefix(cache, root+"/"), artifact)
	r, err := source.Open(context.Background(), read.ID, manifest.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(got, artifact) {
		t.Fatal("cached public download differs", err)
	}
	if err = os.WriteFile(cache, bytes.Repeat([]byte("x"), len(artifact)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = source.Open(context.Background(), read.ID, manifest.Artifact); err == nil {
		t.Fatal("altered same-length public cache was served")
	}
}
