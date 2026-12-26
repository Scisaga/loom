package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// A catalog read happens after the authority projection has been captured.
type changeDuringSnapshot struct {
	ReleaseSource
	change func()
	reads  int
}

func (s *changeDuringSnapshot) Read() (ReleaseSet, error) {
	s.reads++
	s.change()
	return s.ReleaseSource.Read()
}

func TestAdminSnapshotRestartsFromCurrentFactsOnce(t *testing.T) {
	server, root, ca := adminServerFixture(t)
	grant, _ := adminTestLeaf(t, filepath.Dir(root), ca, "demo-new-admin", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	source := &changeDuringSnapshot{ReleaseSource: &demoReleaseSource{}}
	server.Releases = source
	source.change = func() {
		if source.reads == 1 {
			if _, _, err := server.HandleOperation(t.Context(), adminPut(grant, "demo-change-during-read")); err != nil {
				t.Fatal(err)
			}
		}
	}
	get := func(ctx context.Context) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		server.AdminHandler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/control/ui/snapshot", nil))
		return w
	}
	w := get(t.Context())
	var snapshot WebSnapshot
	if w.Code != http.StatusOK || source.reads != 2 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil || !reflect.DeepEqual(snapshot.FactFrontier, server.Runtime.Authority.Frontier()) {
		t.Fatalf("expected the new signed frontier, HTTP %d after %d reads", w.Code, source.reads)
	}
	// A continuously moving frontier cannot make a request spin.
	source.reads = 0
	source.change = func() {
		a := server.Runtime.Authority
		a.mu.Lock()
		a.changedDeviceConfigLocked()
		a.mu.Unlock()
	}
	if w := get(t.Context()); w.Code != http.StatusServiceUnavailable || source.reads != 2 {
		t.Fatalf("unstable inputs: HTTP %d after %d reads", w.Code, source.reads)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	change := source.change
	source.reads = 0
	source.change = func() { change(); cancel() }
	if w := get(ctx); w.Code == http.StatusOK || source.reads != 1 {
		t.Fatal("cancelled projection retried or returned data")
	}
}

func TestAdminSnapshotCannotRetryAcrossRevocation(t *testing.T) {
	server, root, ca := adminServerFixture(t)
	grant, pair := adminTestLeaf(t, filepath.Dir(root), ca, "demo-removed-admin", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	accepted, _, err := server.HandleOperation(t.Context(), adminPut(grant, "demo-grant"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.test/api/control/ui/snapshot", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.certificate}}}
	if !server.admin(req) {
		t.Fatal("expected the initial grant")
	}
	source := &changeDuringSnapshot{ReleaseSource: &demoReleaseSource{}}
	source.change = func() {
		op := Operation{Schema: 3, RequestID: "demo-withdraw-during-read", Operation: "admin_certificate.delete", TargetKind: "admin_certificate", TargetID: grant.ID, Dependencies: []string{accepted.MaterialID}, Payload: DeleteTarget{ID: grant.ID}}
		if _, _, err := server.HandleOperation(t.Context(), op); err != nil {
			t.Fatal(err)
		}
	}
	server.Releases = source
	w := httptest.NewRecorder()
	server.snapshot(w, req)
	if w.Code != http.StatusForbidden || source.reads != 1 || server.admin(req) {
		t.Fatalf("revoked read: HTTP %d after %d reads", w.Code, source.reads)
	}
}

func TestLiveSnapshotWaitsForNextRefreshAfterRepeatedChanges(t *testing.T) {
	server, _, _ := adminServerFixture(t)
	source := &changeDuringSnapshot{ReleaseSource: &demoReleaseSource{}}
	source.change = func() {
		if source.reads <= 2 {
			a := server.Runtime.Authority
			a.mu.Lock()
			a.changedDeviceConfigLocked()
			a.mu.Unlock()
		}
	}
	server.Releases = source
	h := httptest.NewServer(server.AdminHandler())
	defer h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	connection, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(h.URL, "http")+"/api/control/ui/live", &websocket.DialOptions{Subprotocols: []string{"loom.control.ui"}})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.CloseNow()
	_, body, err := connection.Read(ctx)
	var first webLiveMessage
	if err != nil || json.Unmarshal(body, &first) != nil || len(first.Snapshot) == 0 {
		t.Fatalf("expected a complete initial frame on the same connection: %v", err)
	}
}
