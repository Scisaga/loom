package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"loom/internal/control"
)

func TestOfflineCertificateCLIRejectsOtherAnchorsAndReusesExactSignedResult(t *testing.T) {
	root := filepath.Join(t.TempDir(), "demo-offline")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "demo-offline-root")
	if err := cmdCertificates([]string{"init-root", "-purpose", "transport", "-directory", ca}); err != nil {
		t.Fatal(err)
	}
	if err := cmdCertificates([]string{"init-root", "-purpose", "transport", "-directory", ca}); err == nil {
		t.Fatal("existing offline CA was regenerated")
	}
	public, memberKey, _ := ed25519.GenerateKey(rand.Reader)
	member := control.Member{ControlID: "demo-control", NodeID: "demo-control", PublicKey: base64.RawURLEncoding.EncodeToString(public)}
	keyID, _ := control.KeyID(member.PublicKey)
	config := control.ControlConfig{Schema: 3, NetworkID: "demo-network", Operation: "genesis", Members: []control.Member{member}, SealedKeys: []control.ControlSealedKey{}}
	genesis, err := control.SignMaterial(control.Material{Schema: 3, NetworkID: config.NetworkID, IssuerControlID: member.ControlID, IssuerKeyID: keyID, Operation: "genesis", Payload: control.Genesis{ControlConfig: config, NetworkIntent: control.EmptyNetworkIntent(), AdminCertificates: []control.AdminCertificate{}}}, memberKey)
	if err != nil {
		t.Fatal(err)
	}
	anchor, _ := control.MaterialID(genesis)
	_, deviceKey, _ := ed25519.GenerateKey(rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "demo-target"}, DNSNames: []string{"demo-target.example"}}, leafKey)
	csr := control.NodeCertificateCSR{Purpose: "hysteria2", ObjectID: control.SetupObjectID("demo-target", "hysteria2"), ServerName: "demo-target.example", CSRDER: base64.RawURLEncoding.EncodeToString(der)}
	request, err := control.SignNodeCertificateRequest(control.NodeCertificateRequest{Schema: 3, NetworkID: config.NetworkID, GenesisDigest: anchor, NodeID: "demo-target", Requests: []control.NodeCertificateCSR{csr}}, deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	proof := control.ControlProof{Genesis: genesis, Successors: []control.ControlCertificate{}}
	approved, err := control.SignApprovedNodeCertificateRequest(control.ApprovedNodeCertificateRequest{Schema: 3, IssuerControlID: member.ControlID, ControlProof: proof, Responsibilities: []string{"internet_egress"}, Request: request}, memberKey)
	if err != nil {
		t.Fatal(err)
	}
	batch := control.NodeCertificateBatch{Schema: 3, NetworkID: config.NetworkID, GenesisDigest: anchor, Requests: []control.ApprovedNodeCertificateRequest{approved}}
	encoded, err := control.CanonicalEncode(batch)
	if err != nil {
		t.Fatal(err)
	}
	requests, inputs, output := filepath.Join(root, "demo-requests.json"), filepath.Join(root, "demo-inputs.json"), filepath.Join(root, "demo-result.json")
	if err = os.WriteFile(requests, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	merged := filepath.Join(root, "demo-merged.json")
	if err = cmdCertificates([]string{"merge-requests", "-o", merged, requests, requests}); err != nil {
		t.Fatal(err)
	}
	mergedBody, _ := os.ReadFile(merged)
	if !bytes.Equal(mergedBody, encoded) {
		t.Fatal("merging duplicate public packages changed their original approval")
	}
	if err = cmdCertificates([]string{"prepare-inputs", "-network-id", config.NetworkID, "-genesis-digest", anchor, "-hysteria2-ca", filepath.Join(ca, "root.crt"), "-hysteria2-key", filepath.Join(ca, "root.key"), "-o", inputs}); err != nil {
		t.Fatal(err)
	}
	args := []string{"sign-batch", "-requests", requests, "-issuers", inputs, "-o", output}
	if err = cmdCertificates(args); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(output)
	// Verification must not consume the private key; repeat signing reuses
	// exactly the original leaf rather than creating another valid signature.
	if err = os.Rename(filepath.Join(ca, "root.key"), filepath.Join(ca, "demo-key-retained")); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"verify-batch", "sign-batch"} {
		args[0] = command
		if err = cmdCertificates(args); err != nil {
			t.Fatal(err)
		}
	}
	after, _ := os.ReadFile(output)
	if !bytes.Equal(before, after) {
		t.Fatal("repeated signing changed returned public bytes")
	}
	var result control.NodeCertificateResult
	if err = readCanonicalControlInput(output, &result); err != nil {
		t.Fatal(err)
	}
	if err = verifyCertificateBatchResult(batch, result, time.Now(), map[string]string{"hysteria2": "demo-other-root"}); err == nil {
		t.Fatal("another independently selected root was accepted")
	}
	var refs offlineCertificateInputs
	if err = readCanonicalControlInput(inputs, &refs); err != nil {
		t.Fatal(err)
	}
	refs.GenesisDigest = control.ReleaseDigest([]byte("demo-other-anchor"))
	encoded, _ = control.CanonicalEncode(refs)
	if err = os.WriteFile(inputs, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = cmdCertificates(args); err == nil {
		t.Fatal("request bundle supplied its own trusted network anchor")
	}
}
