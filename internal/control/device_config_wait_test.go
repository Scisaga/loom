package control

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

// A warm response has no outstanding build. Done is first consulted when the
// handler begins waiting, allowing a mutation without sleeping or racing it.
type configWaitingContext struct {
	context.Context
	ready chan struct{}
	once  sync.Once
}

func (ctx *configWaitingContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.ready) })
	return ctx.Context.Done()
}

func TestDeviceConfigurationWaitRechecksAuthorityAndKeepsAuthenticationProgress(t *testing.T) {
	for _, action := range []string{"same-view", "revoke", "blocked", "cancel", "timeout"} {
		t.Run(action, func(t *testing.T) {
			server, invite, _, claim, _, policyDependencies := enrollmentAuthorityFixture(t)
			if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
				t.Fatal("join failed", response.Code)
			}
			request, err := server.newDeviceConfigRequest()
			if err != nil {
				t.Fatal(err)
			}
			first, err := request.get(context.Background(), invite.DeviceID)
			if err != nil {
				t.Fatal(err)
			}
			before := decodedDeviceConfig(t, first)
			parent, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx := &configWaitingContext{Context: context.WithValue(parent, tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}), ready: make(chan struct{})}
			r := httptest.NewRequest(http.MethodPost, "/device/config", nil).WithContext(ctx)
			r.Header.Set(DeviceConfigDigestHeader, first.configDigest)
			seconds := map[string]string{
				"same-view": "21", "revoke": "60", "blocked": "60", "cancel": "20", "timeout": "1",
			}
			r.Header.Set(DeviceConfigWaitHeader, seconds[action])
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); server.DeviceHandler().ServeHTTP(w, r) }()
			select {
			case <-ctx.ready:
			case <-parent.Done():
				t.Fatal("handler did not wait for a configuration change")
			}
			select {
			case <-done:
				t.Fatal("unchanged configuration was returned without waiting")
			default:
			}
			switch action {
			case "cancel":
				cancel()
			case "blocked":
				a := server.Runtime.Authority
				if err := os.WriteFile(filepath.Join(a.root, "state.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				a.mu.Lock()
				err := a.reloadLocked()
				a.mu.Unlock()
				if err == nil {
					t.Fatal("invalid protected authority did not fail closed")
				}
			case "same-view", "revoke":
				p := server.Runtime.Authority.Snapshot()
				authorization, _ := authorizationFor(p, invite.DeviceID)
				target, _ := p.CurrentTarget("device", invite.DeviceID)
				op := Operation{Schema: 3, RequestID: "demo-wait-" + action, Operation: "device.revoke", TargetKind: "device", TargetID: invite.DeviceID, Dependencies: target.MaterialIDs, Payload: DeleteTarget{ID: invite.DeviceID}}
				if action == "same-view" {
					op.Operation = "device.put"
					op.Dependencies = sortedUniqueDependencies(append(append([]string{}, target.MaterialIDs...), policyDependencies...))
					op.Payload = DevicePut{ID: authorization.ID, Name: authorization.Name, Responsibilities: authorization.Responsibilities, PolicyIDs: authorization.PolicyIDs, DistributionURLs: authorization.DistributionURLs, DNSServers: authorization.DNSServers}
				}
				if _, _, err := server.HandleOperation(parent, op); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("configuration wait was not released by its event")
			}
			if action != "timeout" && w.Header().Get("Loom-Config-Wait-Max") != "" {
				t.Fatal("wait capability advertised without a completed unchanged wait")
			}
			switch action {
			case "same-view":
				if w.Code != http.StatusOK || bytes.Equal(w.Body.Bytes(), first.body) {
					t.Fatal("authentication advance was suppressed", w.Code)
				}
				var after DeviceViewEnvelope
				if err := DecodeCanonical(w.Body.Bytes(), &after, ContractDecodeLimits{MaxBytes: 4 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
					t.Fatal(err)
				}
				if after.ViewDigest != before.ViewDigest || reflect.DeepEqual(after.FactFrontier, before.FactFrontier) || w.Header().Get(DeviceConfigDigestHeader) == first.configDigest {
					t.Fatal("unchanged View lost its new signed frontier")
				}
			case "revoke", "blocked":
				if w.Code == http.StatusOK || w.Code == http.StatusNoContent {
					t.Fatal("revoked identity received an old success")
				}
			case "cancel":
				if w.Body.Len() != 0 || w.Header().Get(DeviceConfigDigestHeader) != "" {
					t.Fatal("cancelled wait manufactured an acknowledgment")
				}
			case "timeout":
				if w.Code != http.StatusNoContent || w.Body.Len() != 0 || w.Header().Get(DeviceConfigDigestHeader) != first.configDigest || w.Header().Get(DeviceConfigWaitHeader) != "1" || len(w.Header().Values(DeviceConfigWaitMaxHeader)) != 0 {
					t.Fatal("unchanged deadline did not confirm the accepted configuration", w.Code)
				}
			}
		})
	}
}

func TestDeviceConfigurationWaitRejectsAmbiguousAndUnboundedRequests(t *testing.T) {
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("join failed", response.Code)
	}
	for _, values := range [][]string{{"0"}, {"61"}, {"01"}, {"+1"}, {"1", "1"}, {""}} {
		r := httptest.NewRequest(http.MethodPost, "/device/config", nil)
		r.Header.Set(DeviceConfigDigestHeader, ReleaseDigest([]byte("demo-known-config")))
		for _, value := range values {
			r.Header.Add(DeviceConfigWaitHeader, value)
		}
		r = r.WithContext(context.WithValue(r.Context(), tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}))
		w := httptest.NewRecorder()
		server.DeviceHandler().ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatal("noncanonical or unbounded configuration wait accepted", values, w.Code)
		}
	}
	for _, tc := range []struct {
		wait   string
		limits []string
	}{
		{"", []string{"60"}}, {"20", []string{"19"}}, {"20", []string{"61"}}, {"20", []string{"060"}}, {"20", []string{"+60"}}, {"20", []string{"60", "60"}}, {"20", []string{""}},
	} {
		r := httptest.NewRequest(http.MethodPost, "/device/config", nil)
		r.Header.Set(DeviceConfigDigestHeader, ReleaseDigest([]byte("demo-known-config")))
		if tc.wait != "" {
			r.Header.Set(DeviceConfigWaitHeader, tc.wait)
		}
		for _, value := range tc.limits {
			r.Header.Add(DeviceConfigWaitMaxHeader, value)
		}
		r = r.WithContext(context.WithValue(r.Context(), tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}))
		w := httptest.NewRecorder()
		server.DeviceHandler().ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatal("invalid wait limit accepted", tc)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/device/config", bytes.NewBufferString("{}{}"))
	r.Header.Set(DeviceConfigDigestHeader, ReleaseDigest([]byte("demo-known-config")))
	r.Header.Set(DeviceConfigWaitHeader, "60")
	r = r.WithContext(context.WithValue(r.Context(), tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}))
	w := httptest.NewRecorder()
	server.DeviceHandler().ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || w.Header().Get(DeviceConfigWaitMaxHeader) != "" {
		t.Fatal("ambiguous configuration wait body accepted", w.Code)
	}
}

func TestDeviceConfigurationWaitDoesNotAdvertiseOnAnImmediateRead(t *testing.T) {
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("join failed", response.Code)
	}
	ctx := context.WithValue(context.Background(), tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID})
	r := httptest.NewRequest(http.MethodPost, "/device/config", nil).WithContext(ctx)
	for _, status := range []int{http.StatusOK, http.StatusNoContent} {
		w := httptest.NewRecorder()
		server.DeviceHandler().ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Loom-Config-Wait-Max") != "" || w.Header().Get(DeviceConfigWaitHeader) != "" {
			t.Fatal("unexpected negotiation on immediate fetch", w.Code)
		}
		r.Header.Set(DeviceConfigDigestHeader, w.Header().Get(DeviceConfigDigestHeader))
	}
}

// Use a real HTTP/1 connection. Cancelling a synthetic request context would
// not exercise the transport's detection of an abandoned POST with a body.
func TestDeviceConfigurationWaitEndsOnClientDisconnect(t *testing.T) {
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("join failed", response.Code)
	}
	read, err := server.newDeviceConfigRequest()
	if err != nil {
		t.Fatal(err)
	}
	first, err := read.get(t.Context(), invite.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	ended := make(chan error, 1)
	stop, shutdown := context.WithCancel(t.Context())
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base, cancel := context.WithCancel(r.Context())
		defer cancel()
		remove := context.AfterFunc(stop, cancel)
		defer remove()
		auth := context.WithValue(base, tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID})
		ctx := &configWaitingContext{Context: auth, ready: ready}
		server.DeviceHandler().ServeHTTP(w, r.WithContext(ctx))
		ended <- r.Context().Err()
	}))
	defer peer.Close()
	defer shutdown()
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, peer.URL+"/device/config", bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(DeviceConfigDigestHeader, first.configDigest)
	req.Header.Set(DeviceConfigWaitHeader, "60")
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if response, err := peer.Client().Do(req); err == nil {
			response.Body.Close()
		}
	}()
	select {
	case <-ready:
	case <-finished:
		t.Fatal("configuration wait never started")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out entering the wait")
	}
	disconnect()
	select {
	case err := <-ended:
		if err != context.Canceled {
			t.Fatal("handler ended without a client disconnect", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("abandoned configuration wait still held by server")
	}
	<-finished
}

func TestDeviceConfigurationWaitConfirmsIntervalsOnlyOnRequest(t *testing.T) {
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("join failed", response.Code)
	}
	read, err := server.newDeviceConfigRequest()
	if err != nil {
		t.Fatal(err)
	}
	first, err := read.get(t.Context(), invite.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := context.WithValue(r.Context(), tunnelIdentityKey{}, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID})
		server.DeviceHandler().ServeHTTP(w, r.WithContext(auth))
	}))
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	received := make(chan int, 3)
	trace := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got1xxResponse: func(status int, h textproto.MIMEHeader) error {
		if h.Get(DeviceConfigWaitHeader) != "1" || h.Get(DeviceConfigDigestHeader) != first.configDigest || h.Get(DeviceConfigWaitMaxHeader) != "" {
			t.Error("interim acknowledgment was not bound to this wait")
		}
		select {
		case received <- status:
		default:
			return errors.New("too many interim acknowledgments")
		}
		return nil
	}})
	req, err := http.NewRequestWithContext(trace, http.MethodPost, peer.URL+"/device/config", bytes.NewBufferString("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(DeviceConfigDigestHeader, first.configDigest)
	req.Header.Set(DeviceConfigWaitHeader, "1")
	req.Header.Set(DeviceConfigWaitMaxHeader, "3")
	response, err := peer.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if len(received) != 2 || <-received != http.StatusProcessing || <-received != http.StatusProcessing || response.StatusCode != http.StatusNoContent || response.Header.Get(DeviceConfigDigestHeader) != first.configDigest || response.Header.Get(DeviceConfigWaitHeader) != "1" || response.Header.Get(DeviceConfigWaitMaxHeader) != "60" {
		t.Fatal("expected two bound receipts followed by final confirmation", response.StatusCode, len(received))
	}

	// Withdraw permission after the first receipt, on the same authenticated
	// request. Neither the old digest nor the interval can leak into a denial.
	target, _ := server.Runtime.Authority.Snapshot().CurrentTarget("device", invite.DeviceID)
	withdraw := Operation{Schema: 3, RequestID: "demo-wait-withdraw", Operation: "device.revoke", TargetKind: "device", TargetID: invite.DeviceID, Dependencies: target.MaterialIDs, Payload: DeleteTarget{ID: invite.DeviceID}}
	afterReceipt := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got1xxResponse: func(status int, h textproto.MIMEHeader) error {
		if status != http.StatusProcessing || h.Get(DeviceConfigDigestHeader) != first.configDigest {
			return errors.New("invalid interim response before withdrawal")
		}
		if _, _, err := server.HandleOperation(ctx, withdraw); err != nil {
			return err
		}
		select {
		case received <- status:
			return nil
		default:
			return errors.New("unexpected further receipt after withdrawal")
		}
	}})
	again := req.Clone(afterReceipt)
	again.Body, err = req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	again.Header.Set(DeviceConfigWaitMaxHeader, "60")
	denied, err := peer.Client().Do(again)
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Body.Close()
	if len(received) != 1 || denied.StatusCode < 400 || denied.Header.Get(DeviceConfigDigestHeader) != "" || denied.Header.Get(DeviceConfigWaitHeader) != "" || denied.Header.Get(DeviceConfigWaitMaxHeader) != "" {
		t.Fatal("earlier receipt survived a revoked authorization", denied.StatusCode)
	}
}
