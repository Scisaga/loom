package clientrelease

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"loom/internal/control"
)

func TestAndroidCatalogAdvanceChecksTheApplicationVersion(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	app := func(code int, name, content string) control.ReleaseSet {
		t.Helper()
		m := demoAndroidManifest()
		m.VersionCode, m.VersionName = code, name
		m.Artifact.Digest = control.ReleaseDigest([]byte(content))
		body, err := control.CanonicalEncode(m)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(key, append([]byte("loom-release-manifest-v3\x00"), body...))
		entry := control.ReleaseEntry{ComponentID: m.Kind, Platform: "android-any", ManifestDigest: control.ReleaseDigest(body), Artifact: m.Artifact}
		pkg, err := signedPackage(entry, body, sig, public)
		if err != nil {
			t.Fatal(err)
		}
		return control.ReleaseSet{Packages: []control.ReleasePackage{pkg}}
	}
	old := app(2, "demo-old", "demo-one")
	next := app(3, "demo-new", "demo-two")
	for _, pair := range [][2]control.ReleaseSet{{old, old}, {old, next}, {{}, next}, {old, {}}} {
		if err := checkAndroidAdvance(pair[0], pair[1], public); err != nil {
			t.Fatal(err)
		}
	}
	for _, reject := range []control.ReleaseSet{
		app(2, "demo-old", "demo-other"),
		app(2, "demo-new", "demo-other"),
		app(1, "demo-new", "demo-other"),
		app(3, "demo-old", "demo-other"),
	} {
		if checkAndroidAdvance(old, reject, public) == nil {
			t.Fatal("accepted an ambiguous or older application")
		}
	}
	next.Packages[0].Signature[0] ^= 1
	if checkAndroidAdvance(old, next, public) == nil {
		t.Fatal("trusted changed version metadata")
	}
}
