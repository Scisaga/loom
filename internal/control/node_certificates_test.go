package control

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func demoCertificateBatch(t *testing.T) (NodeCertificateBatch, map[string]CertificateIssuer, time.Time) {
	t.Helper()
	at := time.Unix(2_000_000_000, 0).UTC()
	key := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	config := ControlConfig{Schema: 3, NetworkID: "demo-certificate-network", Operation: "genesis", Members: []Member{{ControlID: "demo-certificate-node", NodeID: "demo-certificate-node", PublicKey: public}}, SealedKeys: []ControlSealedKey{}}
	keyID, _ := KeyID(public)
	genesis, err := SignMaterial(Material{Schema: 3, NetworkID: config.NetworkID, IssuerControlID: config.Members[0].ControlID, IssuerKeyID: keyID, Operation: "genesis", Payload: Genesis{ControlConfig: config, NetworkIntent: EmptyNetworkIntent(), AdminCertificates: []AdminCertificate{}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	anchor, _ := MaterialID(genesis)
	proof := ControlProof{Genesis: genesis, Successors: []ControlCertificate{}}
	issuers := map[string]CertificateIssuer{}
	for _, purpose := range []string{"transport", "website"} {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := NewOfflineCertificateRoot(purpose, caKey, at.Add(-time.Hour), at.Add(365*24*time.Hour), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		issuer := CertificateIssuer{cert, caKey}
		if purpose == "transport" {
			issuers["member"] = issuer
			issuers["hysteria2"] = issuer
		} else {
			issuers["website"] = issuer
		}
	}
	request := NodeCertificateRequest{Schema: 3, NetworkID: config.NetworkID, GenesisDigest: anchor, NodeID: config.Members[0].NodeID, Requests: []NodeCertificateCSR{}}
	for _, purpose := range []string{"hysteria2", "member", "website"} {
		name := "demo-node.example"
		generation := U64(0)
		var csrKey any = key
		commonName := request.NodeID
		if purpose != "member" {
			var err error
			csrKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
		}
		if purpose == "website" {
			name = "control.loom"
			generation = 1
			commonName = name
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}, DNSNames: []string{name}}, csrKey)
		if err != nil {
			t.Fatal(err)
		}
		request.Requests = append(request.Requests, NodeCertificateCSR{Purpose: purpose, ObjectID: SetupObjectID(request.NodeID, purpose), Generation: generation, ServerName: name, CSRDER: base64.RawURLEncoding.EncodeToString(der)})
	}
	request, err = SignNodeCertificateRequest(request, key)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := SignApprovedNodeCertificateRequest(ApprovedNodeCertificateRequest{Schema: 3, IssuerControlID: config.Members[0].ControlID, ControlProof: proof, Responsibilities: []string{"control", "forward", "internet_egress"}, MemberCA: base64.RawURLEncoding.EncodeToString(issuers["member"].Certificate.Raw), Hysteria2CA: base64.RawURLEncoding.EncodeToString(issuers["hysteria2"].Certificate.Raw), Request: request}, key)
	if err != nil {
		t.Fatal(err)
	}
	batch := NodeCertificateBatch{Schema: 3, NetworkID: config.NetworkID, GenesisDigest: anchor, Requests: []ApprovedNodeCertificateRequest{approval}}
	return batch, issuers, at
}

func TestOfflineNodeCertificateBatchUsesIndependentNetworkAndSeparatePurposes(t *testing.T) {
	batch, issuers, at := demoCertificateBatch(t)
	result, err := SignNodeCertificateBatch(batch, batch.NetworkID, batch.GenesisDigest, issuers, at.Add(-time.Minute), at.Add(24*time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Certificates) != 3 {
		t.Fatal("batch omitted a TLS purpose")
	}
	for i, value := range result.Certificates {
		if err = VerifyNodeCertificate(value, batch.Requests[0].Request, batch.Requests[0].Request.Requests[i], at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = SignNodeCertificateBatch(batch, "demo-other-network", batch.GenesisDigest, issuers, at, at.Add(time.Hour), rand.Reader); err == nil {
		t.Fatal("signer trusted the request's self-declared network")
	}
	wire, err := CanonicalEncode(batch)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"PRIVATE KEY", "runtime_key", "invite_material", "capability", "ssh_connection", "signing_key_file"} {
		if bytes.Contains(wire, []byte(forbidden)) {
			t.Fatal("public CSR batch exposed protected enrollment or key material", forbidden)
		}
	}
	var decoded NodeCertificateBatch
	if err = DecodeCanonical(wire, &decoded, ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	again, err := CanonicalEncode(decoded)
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("public request changed in canonical round trip", err)
	}
}

func TestReturnedNodeCertificatesRejectCrossNodeWrongKeyPurposeAndExpiry(t *testing.T) {
	batch, issuers, at := demoCertificateBatch(t)
	result, err := SignNodeCertificateBatch(batch, batch.NetworkID, batch.GenesisDigest, issuers, at.Add(-time.Minute), at.Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner := batch.Requests[0].Request
	for _, mutate := range []func(*NodeCertificate){
		func(v *NodeCertificate) { v.NodeID = "demo-other-node" },
		func(v *NodeCertificate) { v.Purpose = "member" },
		func(v *NodeCertificate) { v.RequestDigest = "sha256:" + strings.Repeat("0", 64) },
		func(v *NodeCertificate) { v.CertificateDER = result.Certificates[1].CertificateDER },
		func(v *NodeCertificate) { v.IssuerDER = result.Certificates[2].IssuerDER },
	} {
		v := result.Certificates[0]
		mutate(&v)
		if VerifyNodeCertificate(v, owner, owner.Requests[0], at) == nil {
			t.Fatal("accepted mismatched signed TLS material")
		}
	}
	if VerifyNodeCertificate(result.Certificates[0], owner, owner.Requests[0], at.Add(2*time.Hour)) == nil {
		t.Fatal("expired certificate accepted")
	}
	changed := batch
	changed.Requests = append([]ApprovedNodeCertificateRequest{}, batch.Requests...)
	changed.Requests[0].Responsibilities = []string{"access"}
	if changed.Validate() == nil {
		t.Fatal("modified certificate approval passed its signature")
	}
	wrongIssuers := map[string]CertificateIssuer{"member": issuers["member"], "hysteria2": issuers["website"], "website": issuers["website"]}
	if _, err = SignNodeCertificateBatch(batch, batch.NetworkID, batch.GenesisDigest, wrongIssuers, at, at.Add(time.Hour), rand.Reader); err == nil {
		t.Fatal("offline signer ignored the explicitly approved transport CA")
	}
}
