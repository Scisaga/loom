package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestMemberEndpointProbeChecksOnlyExactAdvertisedOwnerBeforeDial(t *testing.T) {
	f := newEndpointFixture(t)
	key, err := f.server.Config.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, _, leaf := testTransportIdentity(t, t.TempDir(), f.server.Config.ControlID, 301, key, f.ca, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	var calls atomic.Int32
	send := func(endpoint EndpointGeneration, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		body, err := CanonicalEncode(endpointProbeRequest{Schema: 3, Endpoint: endpoint})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/internal/endpoint-probe", bytes.NewReader(body))
		if authenticated {
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, NegotiatedProtocol: controlALPN, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, f.ca.certificate}}}
		}
		r = r.WithContext(WithEndpointDialer(r.Context(), func(ctx context.Context, network, address string) (net.Conn, error) {
			calls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}))
		w := httptest.NewRecorder()
		f.server.internalEndpointProbe(w, r)
		return w
	}
	if response := send(f.endpoint, false); response.Code != http.StatusForbidden {
		t.Fatal("unqualified probe was accepted", response.Code)
	}
	changed := f.endpoint
	changed.Host = "192.0.2.199"
	if response := send(changed, true); response.Code != http.StatusConflict || calls.Load() != 0 {
		t.Fatal("member could probe an unadvertised address", response.Code)
	}
	changed = f.endpoint
	changed.CertificateDigest = ReleaseDigest([]byte("demo-other-certificate"))
	if response := send(changed, true); response.Code != http.StatusConflict || calls.Load() != 0 {
		t.Fatal("member changed the pinned certificate", response.Code)
	}
	response := send(f.endpoint, true)
	if response.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("exact advertised TLS was not verified: %d %s", response.Code, response.Body.String())
	}
	var result endpointProbeResponse
	if err = DecodeCanonical(response.Body.Bytes(), &result, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 4, MaxItems: 32}); err != nil || result.CertificateDigest != f.endpoint.CertificateDigest {
		t.Fatal("probe did not bind its exact result", err)
	}
}
