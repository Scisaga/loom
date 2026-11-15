package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net/http"
	"testing"
	"time"
)

func TestShellNodeSetupResumesOriginalIdentityPastInvitationExpiry(t *testing.T) {
	setup := demoNodeSetup()
	setup.Ingress = setup.Ingress[2:]
	setup.Hysteria2ServerName, setup.ControlServerName, setup.Website = "", "", false
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t, func(v *Invite) {
		v.Responsibilities, v.PolicyIDs, v.Medium, v.NodeSetup = []string{"forward"}, []string{}, "sh", &setup
	})
	bootstrap, err := server.bootstrapInvite(invite.ID)
	if err != nil {
		t.Fatal(err)
	}
	original, err := EncodeInvite(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite))
	if response.Code != http.StatusOK {
		t.Fatal("original shell identity did not join", response.Code)
	}
	server.Now = func() time.Time { return time.UnixMilli(invite.ExpiresAt).Add(time.Hour) }
	resumed, err := server.shellContinuation(invite.ID)
	if err != nil || resumed != original {
		t.Fatal("expiry changed or stranded the original bound installation", err)
	}
	p := server.Runtime.Authority.Snapshot()
	target, _ := p.CurrentTarget("device", invite.DeviceID)
	if _, _, err = server.HandleOperation(context.Background(), Operation{Schema: 3, RequestID: "demo-stop-shell-continuation", Operation: "device.delete", TargetKind: "device", TargetID: invite.DeviceID, Dependencies: target.MaterialIDs, Payload: DeleteTarget{ID: invite.DeviceID}}); err != nil {
		t.Fatal(err)
	}
	if _, err = server.shellContinuation(invite.ID); err == nil {
		t.Fatal("shell continuation restored a revoked device")
	}
}

func TestNodeSetupUsesRealAuthenticatedDeviceChannelAndOfflineCertificateReturn(t *testing.T) {
	f := newEndpointFixture(t)
	ctx := context.Background()
	setup := demoNodeSetup()
	setup.Ingress = setup.Ingress[1:]
	setup.ControlServerName = ""
	setup.Website = false
	invite := Invite{ID: "demo-node-setup-transaction", GenesisDigest: f.server.Config.GenesisID, IssuerControlID: f.server.Config.ControlID, DeviceID: "demo-node-setup-target", Name: "Demo node setup", Responsibilities: []string{"forward", "internet_egress"}, PolicyIDs: []string{}, Medium: "sh", NodeSetup: &setup, Endpoint: f.endpoint, ExpiresAt: f.clock.Load() + 60000}
	head, _ := f.server.Runtime.Authority.Snapshot().CurrentTarget("endpoint", f.endpoint.ID)
	issued, extra, err := f.server.HandleOperation(ctx, Operation{Schema: 3, RequestID: "demo-node-setup-invite", Operation: "invite.issue", TargetKind: "invite", TargetID: invite.ID, Dependencies: head.MaterialIDs, Payload: invite})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := DecodeInvite(extra.Invite)
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	claim, err := SignEnrollmentClaim(EnrollmentClaimRequest{Schema: 3, NetworkID: f.server.Config.NetworkID, GenesisDigest: f.server.Config.GenesisID, TransactionID: invite.ID, InviteMaterialID: issued.MaterialID, RequestID: "demo-node-setup-claim", DevicePublicKey: public, Platform: "linux"}, key)
	if err != nil {
		t.Fatal(err)
	}
	status, _ := endpointPost(t, f.dialReference(t, bootstrap), "/enrollment/claim", claim)
	if status != http.StatusOK {
		t.Fatal("real TLS node join failed", status)
	}
	csrKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: invite.DeviceID}, DNSNames: []string{setup.Hysteria2ServerName}}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	csr := NodeCertificateCSR{Purpose: "hysteria2", ObjectID: SetupObjectID(invite.DeviceID, "hysteria2"), ServerName: setup.Hysteria2ServerName, CSRDER: base64.RawURLEncoding.EncodeToString(csrDER)}
	request, err := SignNodeCertificateRequest(NodeCertificateRequest{Schema: 3, NetworkID: f.server.Config.NetworkID, GenesisDigest: f.server.Config.GenesisID, NodeID: invite.DeviceID, Requests: []NodeCertificateCSR{csr}}, key)
	if err != nil {
		t.Fatal(err)
	}
	post := func(input NodeSetupExchange) (int, []byte) {
		conn, err := DialEndpoint(ctx, f.endpoint, TunnelHello{Schema: 3, Mode: "device", EndpointID: f.endpoint.ID, Generation: f.endpoint.Generation, DeviceID: invite.DeviceID}, key)
		if err != nil {
			t.Fatal(err)
		}
		return endpointPost(t, conn, "/device/node-setup", input)
	}
	status, body := post(NodeSetupExchange{Schema: 3, WireGuardPort: 40000, Request: &request, Installed: []NodeCertificate{}})
	if status != http.StatusOK {
		t.Fatalf("authenticated setup failed: %d %s", status, body)
	}
	var response NodeSetupResponse
	if err = DecodeCanonical(body, &response, ContractDecodeLimits{MaxBytes: 512 << 10, MaxDepth: 64, MaxItems: 1 << 16}); err != nil {
		t.Fatal(err)
	}
	if response.WireGuardPort != 40000 || len(response.Certificates) != 0 {
		t.Fatal("pending signature created fake installed certificates")
	}
	approval, err := f.server.approveSetupRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	batch := NodeCertificateBatch{Schema: 3, NetworkID: f.server.Config.NetworkID, GenesisDigest: f.server.Config.GenesisID, Requests: []ApprovedNodeCertificateRequest{approval}}
	at := f.server.now()
	result, err := SignNodeCertificateBatch(batch, batch.NetworkID, batch.GenesisDigest, map[string]CertificateIssuer{"hysteria2": {f.ca.certificate, f.ca.key}}, at.Add(-time.Minute), at.Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.server.importNodeCertificates(ctx, result); err != nil {
		t.Fatal(err)
	}
	status, body = post(NodeSetupExchange{Schema: 3, WireGuardPort: 40000, Request: &request, Installed: result.Certificates})
	if status != http.StatusOK {
		t.Fatalf("signed certificate continuation failed: %d %s", status, body)
	}
	p := f.server.Runtime.Authority.Snapshot()
	count := 0
	for _, resource := range p.NetworkIntent.Resources {
		if resource.OwnerNodeID == invite.DeviceID {
			count++
		}
	}
	if count != 2 {
		t.Fatal("independent WG and Hy2 were not both registered", count)
	}
	before := p.Frontier
	if err = f.server.importNodeCertificates(ctx, result); err != nil {
		t.Fatal("same signed result was not idempotent", err)
	}
	a, _ := CanonicalEncode(before)
	b, _ := CanonicalEncode(f.server.Runtime.Authority.Snapshot().Frontier)
	if string(a) != string(b) {
		t.Fatal("reimport created extra authority facts")
	}
	// Explicit renewal changes only the current public request cache. The old
	// returned certificate remains immutable and the WG resource stays current.
	renewedDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: invite.DeviceID}, DNSNames: []string{setup.Hysteria2ServerName}}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	csr.CSRDER = base64.RawURLEncoding.EncodeToString(renewedDER)
	renewed, err := SignNodeCertificateRequest(NodeCertificateRequest{Schema: 3, NetworkID: request.NetworkID, GenesisDigest: request.GenesisDigest, NodeID: request.NodeID, Requests: []NodeCertificateCSR{csr}}, key)
	if err != nil {
		t.Fatal(err)
	}
	status, body = post(NodeSetupExchange{Schema: 3, WireGuardPort: 40000, Request: &renewed, Installed: []NodeCertificate{}})
	if status != http.StatusOK {
		t.Fatalf("renewed public CSR was stranded by the old request cache: %d %s", status, body)
	}
	var retained NodeCertificate
	if err = readNodeMaterial(f.server.Runtime.Authority.root, invite.DeviceID, result.Certificates[0].RequestDigest[7:]+".json", &retained); err != nil || retained != result.Certificates[0] {
		t.Fatal("renewal replaced its previous immutable certificate", err)
	}
	target, _ := p.CurrentTarget("device", invite.DeviceID)
	if _, _, err = f.server.HandleOperation(ctx, Operation{Schema: 3, RequestID: "demo-node-setup-revoke", Operation: "device.delete", TargetKind: "device", TargetID: invite.DeviceID, Dependencies: target.MaterialIDs, Payload: DeleteTarget{ID: invite.DeviceID}}); err != nil {
		t.Fatal(err)
	}
	if err = f.server.importNodeCertificates(ctx, result); err == nil {
		t.Fatal("certificate import restored a revoked node")
	}
}
