package nodesetup

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"loom/internal/control"
	"loom/internal/linuxclient"
	"loom/internal/localconfig"
)

func TestRetainedCSRIsStableAndMissingPrivateKeyCannotRegenerate(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	first, err := prepareCSR(state, "demo-node", "hysteria2", "demo-node.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(Root(state), "hysteria2", "key.pem")
	before, err := readPrivate(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareCSR(state, "demo-node", "hysteria2", "demo-node.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := control.CanonicalEncode(first)
	b, _ := control.CanonicalEncode(second)
	after, _ := readPrivate(keyPath)
	if !bytes.Equal(a, b) || !bytes.Equal(before, after) {
		t.Fatal("retry changed the original CSR or key")
	}
	if _, err = prepareCSR(state, "demo-node", "hysteria2", "demo-other.example", nil); err == nil {
		t.Fatal("changed names silently replaced the original CSR")
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err = prepareCSR(state, "demo-node", "hysteria2", "demo-node.example", nil); err == nil {
		t.Fatal("lost private key was regenerated behind an existing CSR")
	}
	if _, err = os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatal("a replacement key appeared")
	}
}

func TestCertificateReturnKeepsPreviousLeafBytesUntilInputsAdvance(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	first, err := prepareCSR(state, "demo-node", "hysteria2", "demo-node.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := renewalKey(state, nil, first)
	if err != nil {
		t.Fatal(err)
	}
	_, deviceKey, _ := ed25519.GenerateKey(rand.Reader)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	at := time.Now().UTC()
	rootDER, err := control.NewOfflineCertificateRoot("transport", caKey, at.Add(-time.Hour), at.Add(24*time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	issue := func(csr control.NodeCertificateCSR, serial int64) (control.NodeCertificateRequest, control.NodeCertificate) {
		t.Helper()
		request, err := control.SignNodeCertificateRequest(control.NodeCertificateRequest{Schema: 3, NetworkID: "demo-network", GenesisDigest: control.ReleaseDigest([]byte("demo-genesis")), NodeID: "demo-node", Requests: []control.NodeCertificateCSR{csr}}, deviceKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := csr.CSR()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "demo-node.example"}, NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"demo-node.example"}}, root, parsed.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return request, control.NodeCertificate{NodeID: "demo-node", Purpose: "hysteria2", RequestDigest: control.NodeCSRHash(csr), CertificateDER: base64.RawURLEncoding.EncodeToString(der), IssuerDER: base64.RawURLEncoding.EncodeToString(rootDER)}
	}
	request, original := issue(first, 1)
	if err = installCertificates(state, &request, []control.NodeCertificate{original}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(certificateMaterialDirectory(state, original), "certificate.pem")
	before, _ := readPrivate(path)
	next, err := createCSR("demo-node", "hysteria2", "demo-node.example", key)
	if err != nil || control.NodeCSRHash(next) == control.NodeCSRHash(first) {
		t.Fatal("explicit renewal did not prepare a fresh CSR", err)
	}
	parsed, _ := first.CSR()
	renewed, _ := next.CSR()
	if !bytes.Equal(parsed.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) {
		t.Fatal("Hy2 renewal replaced its purpose private key")
	}
	current, replacement := issue(next, 2)
	if err = installCertificates(state, &current, []control.NodeCertificate{replacement}); err != nil {
		t.Fatal(err)
	}
	after, _ := readPrivate(path)
	if !bytes.Equal(before, after) {
		t.Fatal("signback changed the certificate still referenced by the serving generation")
	}
	if err = installCertificates(state, &current, []control.NodeCertificate{replacement}); err != nil {
		t.Fatal("same signed return was not reusable", err)
	}
	_, different := issue(next, 3)
	if err = installCertificates(state, &current, []control.NodeCertificate{different}); err == nil {
		t.Fatal("another leaf was accepted for the same CSR")
	}
	installed, err := installedCertificates(state, &current)
	if err != nil || len(installed) != 1 || installed[0].CertificateDER != replacement.CertificateDER {
		t.Fatal("restart did not find the current original CSR result", err)
	}
}

func TestMemberCSRRetainsDeviceKeyAndCanonicalPublicRequest(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "state.json")
	csr, err := prepareCSR(state, "demo-node", "member", "192.0.2.10", key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := csr.CSR()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := x509.MarshalPKIXPublicKey(key.Public())
	if !bytes.Equal(public, parsed.RawSubjectPublicKeyInfo) || parsed.Subject.CommonName != "demo-node" {
		t.Fatal("member CSR changed the admitted key")
	}
	request, err := control.SignNodeCertificateRequest(control.NodeCertificateRequest{Schema: 3, NetworkID: "demo-network", GenesisDigest: control.ReleaseDigest([]byte("demo-genesis")), NodeID: "demo-node", Requests: []control.NodeCertificateCSR{csr}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if request.PublicKey != base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		t.Fatal("public handoff used a second member key")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err = prepareCSR(state, "demo-node", "member", "192.0.2.10", other); err == nil {
		t.Fatal("changed member identity reused the retained CSR")
	}
}

func TestPrivateInputsRejectSymlinksAndBroadPermissions(t *testing.T) {
	root := filepath.Join(t.TempDir(), "demo-private")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "demo-material.json")
	var err error
	if err = writePrivate(path, []byte("demo-public-material"), true); err != nil {
		t.Fatal(err)
	}
	if err = writePrivate(path, []byte("different-demo-material"), true); err == nil {
		t.Fatal("immutable TLS material was overwritten")
	}
	if err = os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = readPrivate(path); err == nil {
		t.Fatal("broad private input permissions accepted")
	}
	link := filepath.Join(root, "demo-link")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = readPrivate(link); err == nil {
		t.Fatal("private input symlink accepted")
	}
}

func TestLocalOnlyResourceInputsPersistCanonicalEmptyIngress(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "resource-inputs.json")
	inputs := linuxclient.ResourceInputs{Schema: 3, Listeners: []linuxclient.ResourceListenerInput{}, Ingress: []localconfig.IngressMapping{}}
	if err := writeResourceInputs(path, inputs); err != nil {
		t.Fatal("local-only setup cannot persist its initial inputs", err)
	}
	if inputs.Ingress == nil {
		t.Fatal("persistence changed the caller's explicit empty setup")
	}
	var decoded linuxclient.ResourceInputs
	if err := readValue(path, &decoded); err != nil || decoded.Validate() != nil || len(decoded.Ingress) != 0 {
		t.Fatal("local-only setup cannot resume from canonical protected inputs", err)
	}
	before, _ := readPrivate(path)
	if err := writeResourceInputs(path, decoded); err != nil {
		t.Fatal(err)
	}
	after, _ := readPrivate(path)
	if !bytes.Equal(before, after) {
		t.Fatal("retry changed the canonical empty mapping")
	}
}
