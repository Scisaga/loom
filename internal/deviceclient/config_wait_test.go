package deviceclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/control"
)

func TestAwaitConfigurationDoesNotLetUnchangedMemberCancelFreshEnvelope(t *testing.T) {
	unchanged := make(chan struct{})
	var next control.DeviceViewEnvelope
	fixture := newDeviceRequestFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(control.DeviceConfigWaitHeader) == "" {
			t.Error("configuration follow did not request bounded waiting")
		}
		w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
		w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
		w.WriteHeader(http.StatusNoContent)
		close(unchanged)
	}, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-unchanged:
			writeDeviceResponse(t, w, next)
		case <-r.Context().Done():
		}
	})
	next = fixture.view(8)
	before, _ := os.ReadFile(fixture.store.path)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	follow := NewConfigurationFollow()
	defer follow.Close()
	result, err := AwaitConfiguration(WithConfigurationFollow(fixture.context(ctx), follow), fixture.store, 0)
	if follow.next != (waitRotation{}) {
		t.Fatal("full response retained a previous configuration channel")
	}
	if err != nil || result.FactFrontier[0].Sequence != 8 {
		t.Fatal("unchanged member hid the validated new configuration", err)
	}
	after, _ := os.ReadFile(fixture.store.path)
	if !bytes.Equal(before, after) {
		t.Fatal("read-only follow overwrote identity or authentication progress")
	}
}

func TestAwaitConfigurationRotatesAfterTwoUnchangedMembers(t *testing.T) {
	var visits [3]atomic.Int32
	confirm := func(index int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			visits[index].Add(1)
			w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
			w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
			w.WriteHeader(http.StatusNoContent)
		}
	}
	fixture := newDeviceRequestFixture(t, confirm(0), confirm(1), confirm(2))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := AwaitConfiguration(fixture.context(ctx), fixture.store, 0); err != nil ||
		visits[0].Load() != 1 || visits[1].Load() != 1 || visits[2].Load() != 0 {
		t.Fatal("successful waits started a second set of candidates", err)
	}
	if _, err := AwaitConfiguration(fixture.context(ctx), fixture.store, 1); err != nil ||
		visits[0].Load() != 1 || visits[1].Load() != 2 || visits[2].Load() != 1 {
		t.Fatal("the next round did not observe the due members", err)
	}
}

func TestAwaitConfigurationConfirmsOnlyAuthenticatedEmptyAcknowledgment(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing-wait-ack", true: "unchanged"}[acknowledged], func(t *testing.T) {
			fixture := newDeviceRequestFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
				if acknowledged {
					w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
				}
				w.WriteHeader(http.StatusNoContent)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			value, err := AwaitConfiguration(fixture.context(ctx), fixture.store, 0)
			if acknowledged {
				if err != nil || value.Signature != fixture.store.LKG().Signature {
					t.Fatal("verified unchanged response was lost", err)
				}
			} else if err == nil {
				t.Fatal("nonwaiting response became a successful configuration follow")
			}
		})
	}
}

func TestAwaitConfigurationRejectsFullUnchangedConfigurationIncludingAnotherSigner(t *testing.T) {
	for _, otherSigner := range []bool{false, true} {
		t.Run(map[bool]string{false: "same-envelope", true: "different-signer"}[otherSigner], func(t *testing.T) {
			var envelope control.DeviceViewEnvelope
			fixture := newDeviceRequestFixture(t, func(w http.ResponseWriter, r *http.Request) {
				writeDeviceResponse(t, w, envelope)
			})
			envelope = *fixture.store.LKG()
			if otherSigner {
				member := envelope.ControlProof.Genesis.Payload.(control.Genesis).ControlConfig.Members[0]
				seed := sha256.Sum256([]byte("demo-device-control-a"))
				envelope.IssuerControlID = member.ControlID
				envelope.IssuerKeyID, _ = control.KeyID(member.PublicKey)
				var err error
				envelope, err = control.SignDeviceViewEnvelope(envelope, ed25519.NewKeyFromSeed(seed[:]))
				if err != nil || control.VerifyDeviceViewEnvelope(envelope, fixture.store.Invite()) != nil {
					t.Fatal("test needs another valid member signature", err)
				}
			}
			before, _ := os.ReadFile(fixture.store.path)
			if _, err := AwaitConfiguration(fixture.context(context.Background()), fixture.store, 0); err == nil {
				t.Fatal("a full unchanged configuration replaced the waiting acknowledgment")
			}
			after, _ := os.ReadFile(fixture.store.path)
			if !bytes.Equal(before, after) {
				t.Fatal("rejected confirmation changed persistent identity")
			}
		})
	}
}

func TestAwaitConfigurationConfirmationKeepsConcurrentReservedSequence(t *testing.T) {
	var fixture deviceRequestFixture
	var reserved atomic.Uint64
	fixture = newDeviceRequestFixture(t, func(w http.ResponseWriter, r *http.Request) {
		sequence, err := fixture.store.ReserveReportSequence()
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		reserved.Store(uint64(sequence))
		w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
		w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
		w.WriteHeader(http.StatusNoContent)
	})
	before := fixture.store.LKG()
	value, err := AwaitConfiguration(fixture.context(context.Background()), fixture.store, 0)
	if err != nil || value.Signature != before.Signature {
		t.Fatal("authenticated confirmation did not reuse the captured original", err)
	}
	raw, err := os.ReadFile(fixture.store.path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := DecodeIdentityState(raw)
	if err != nil || reserved.Load() == 0 || uint64(state.ReportSequence) != reserved.Load() || state.LKG.Signature != before.Signature {
		t.Fatal("confirmation lost the durable concurrent report reservation", err)
	}
}

func TestAwaitConfigurationCancelsAndJoinsPrivateRequests(t *testing.T) {
	started, stopped := make(chan struct{}, 2), make(chan struct{}, 2)
	handler := func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		// This framed-tunnel fixture dispatches ReadRequest directly rather
		// than using http.Server; observe the actual TLS socket closing.
		_, _ = io.Copy(io.Discard, w.(*deviceTunnelResponse).connection)
		stopped <- struct{}{}
	}
	fixture := newDeviceRequestFixture(t, handler, handler)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	follow := NewConfigurationFollow()
	defer follow.Close()
	go func() {
		_, err := AwaitConfiguration(WithConfigurationFollow(fixture.context(ctx), follow), fixture.store, 0)
		done <- err
	}()
	for range 2 {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("private waiting requests did not start")
		}
	}
	follow.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation became a configuration result", err)
		}
	case <-time.After(time.Second):
		t.Fatal("configuration follow left a client request running")
	}
	for range 2 {
		select {
		case <-stopped:
		case <-time.After(time.Second):
			t.Fatal("cancellation did not close an authenticated tunnel")
		}
	}
}

func TestConfigurationFollowRotatesAcrossOneIdleRound(t *testing.T) {
	replies := [3]atomic.Int32{}
	confirm := func(i int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			replies[i].Add(1)
			w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
			w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
			w.WriteHeader(http.StatusNoContent)
		}
	}
	fixture := newDeviceRequestFixture(t, confirm(0), confirm(1), confirm(2))
	follow := NewConfigurationFollow()
	defer follow.Close()
	var dials atomic.Int32
	ctx := control.WithEndpointDialer(WithConfigurationFollow(t.Context(), follow), func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return fixture.dial(ctx, network, address)
	})
	for round, wantDials := range []int32{2, 3, 3} {
		if _, err := AwaitConfiguration(ctx, fixture.store, uint64(round)); err != nil || dials.Load() != wantDials {
			t.Fatalf("round %d made %d new connections in total, want %d: %v", round, dials.Load(), wantDials, err)
		}
	}
	for i := range replies {
		if replies[i].Load() != 2 {
			t.Fatalf("member %d served %d waits, want 2", i, replies[i].Load())
		}
	}
	c := follow.next[0]
	endpoint := servingDeviceEndpoints(fixture.store.LKG())[0]
	if c == nil || !control.DeviceEndpointCertificateCurrent(c.raw, endpoint, time.Now()) ||
		control.DeviceEndpointCertificateCurrent(c.raw, endpoint, time.Now().Add(2*time.Hour)) {
		t.Fatal("handoff must validate the same pinned certificate at the time of reuse")
	}
	endpoint.ServerName = "other.example"
	if control.DeviceEndpointCertificateCurrent(c.raw, endpoint, time.Now()) {
		t.Fatal("handoff accepted another certified endpoint name")
	}
	if err := fixture.store.SaveLKG(fixture.view(8)); err != nil {
		t.Fatal(err)
	}
	if _, err := AwaitConfiguration(ctx, fixture.store, 3); err != nil || dials.Load() != 5 {
		t.Fatal("changed certified configuration reused a connection", err, dials.Load())
	}
	follow.Close()
	if _, err := AwaitConfiguration(ctx, fixture.store, 4); !errors.Is(err, context.Canceled) || dials.Load() != 5 {
		t.Fatal("stopped underlay started a configuration wait", err)
	}
}

func TestConfigurationFollowThirdMemberReleasesSilentReusedChannel(t *testing.T) {
	// Only the third member has the change. In round two the middle
	// member accepts a second request on the same channel but never replies.
	var calls [3]atomic.Int32
	middle := make(chan net.Conn, 1)
	silent, closed := make(chan struct{}), make(chan struct{})
	next := make(chan control.DeviceViewEnvelope, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	handler := func(i int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			n := calls[i].Add(1)
			wait := r.Header.Get(control.DeviceConfigWaitHeader)
			if wait == "" {
				t.Error("rotation did not negotiate a wait")
			}
			if i == 1 && n == 1 {
				middle <- w.(*deviceTunnelResponse).connection
			}
			switch {
			case i == 1 && n == 2:
				conn := w.(*deviceTunnelResponse).connection
				if conn != <-middle {
					t.Error("confirmed middle channel was not reused")
				}
				close(silent)
				_, _ = io.Copy(io.Discard, conn)
				close(closed)
			case i == 2:
				select {
				case <-silent:
					if n != 1 {
						t.Error("repeated request for the new view")
						return
					}
					writeDeviceResponse(t, w, <-next)
				case <-ctx.Done():
				}
			default:
				w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
				w.Header().Set(control.DeviceConfigWaitHeader, wait)
				w.WriteHeader(http.StatusNoContent)
			}
		}
	}
	fixture := newDeviceRequestFixture(t, handler(0), handler(1), handler(2))
	next <- fixture.view(8)
	follow := NewConfigurationFollow()
	defer follow.Close()
	binding := WithConfigurationFollow(fixture.context(ctx), follow)
	before, err := os.ReadFile(fixture.store.path)
	if err != nil {
		t.Fatal(err)
	}
	for round, sequence := range []control.U64{7, 8} {
		got, err := AwaitConfiguration(binding, fixture.store, uint64(round))
		if err != nil || got.FactFrontier[0].Sequence != sequence {
			t.Fatalf("round %d failed to return the expected authenticated view: %v", round, err)
		}
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("fresh configuration did not close the silent channel")
	}
	for i, want := range []int32{1, 2, 1} {
		if calls[i].Load() != want {
			t.Fatalf("member %d served %d calls, want %d", i, calls[i].Load(), want)
		}
	}
	after, err := os.ReadFile(fixture.store.path)
	if err != nil || !bytes.Equal(before, after) || follow.next != (waitRotation{}) {
		t.Fatal("read-only follow changed durable state or kept a stale channel")
	}
}

func TestConfigurationFollowRejectsStaleAndDeniedHandoffs(t *testing.T) {
	var count, dials atomic.Int32
	fixture := newDeviceRequestFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch count.Add(1) {
		case 2:
			// Drop the first inherited stream before it returns any HTTP status.
			_ = w.(*deviceTunnelResponse).connection.Close()
			return
		case 3:
			w.Header().Set("Connection", "close")
		case 4, 7:
			w.WriteHeader(http.StatusForbidden)
			return
		case 5:
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
		w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
		w.WriteHeader(http.StatusNoContent)
	})
	follow := NewConfigurationFollow()
	defer follow.Close()
	ctx := control.WithEndpointDialer(WithConfigurationFollow(t.Context(), follow), func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return fixture.dial(ctx, network, address)
	})
	for round := range 5 {
		_, err := AwaitConfiguration(ctx, fixture.store, uint64(round))
		rejected := round == 2 || round == 3
		if (err != nil) != rejected || dials.Load() != int32(round+1) || count.Load() != int32(round+1+min(round, 1)) {
			t.Fatalf("round %d: err %v, dials %d, requests %d", round, err, dials.Load(), count.Load())
		}
		if round >= 1 && round <= 3 && follow.next != (waitRotation{}) {
			t.Fatal("close, denial or invalid acknowledgment permitted reuse")
		}
	}
	if _, err := AwaitConfiguration(ctx, fixture.store, 5); err == nil || dials.Load() != 5 || count.Load() != 7 || follow.next != (waitRotation{}) {
		t.Fatal("denied request on an inherited stream survived or retried authentication", err, dials.Load(), count.Load())
	}

}

func TestConfigurationFollowReusesOnlyDueMembers(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4, 6} {
		handlers := make([]http.HandlerFunc, n)
		calls := make([]atomic.Int32, n)
		for i := range handlers {
			handlers[i] = func(w http.ResponseWriter, r *http.Request) {
				calls[i].Add(1)
				for _, key := range []string{control.DeviceConfigWaitHeader, control.DeviceConfigDigestHeader} {
					w.Header().Set(key, r.Header.Get(key))
				}
				w.WriteHeader(http.StatusNoContent)
			}
		}
		x := newDeviceRequestFixture(t, handlers...)
		f := NewConfigurationFollow()
		var count atomic.Int32
		ctx := control.WithEndpointDialer(WithConfigurationFollow(t.Context(), f), func(ctx context.Context, n, a string) (net.Conn, error) {
			count.Add(1)
			return x.dial(ctx, n, a)
		})
		for round := range 2 * n {
			if _, err := AwaitConfiguration(ctx, x.store, uint64(round)); err != nil {
				t.Fatal(err)
			}
		}
		expected := n
		if n > 3 {
			expected = 2*n + 1
		}
		if int(count.Load()) != expected {
			t.Fatalf("%d candidates: got %d dials, want %d", n, count.Load(), expected)
		}
		for i := range calls {
			if int(calls[i].Load()) != 2*min(n, 2) {
				t.Fatalf("member %d of %d: lost or extra wait", i, n)
			}
		}
		if _, err := AwaitConfiguration(ctx, x.store, uint64(3*n)); err != nil || int(count.Load()) != expected+min(n, 2) {
			t.Fatalf("%d candidates: non-consecutive reuse: %v count %d", n, err, count.Load())
		}
		f.Close()
	}
}

func TestConfigurationFollowNeverRenewsAnUnusedSocket(t *testing.T) {
	confirm := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(control.DeviceConfigDigestHeader, r.Header.Get(control.DeviceConfigDigestHeader))
		w.Header().Set(control.DeviceConfigWaitHeader, r.Header.Get(control.DeviceConfigWaitHeader))
		w.WriteHeader(http.StatusNoContent)
	}
	x := newDeviceRequestFixture(t, confirm, confirm, confirm)
	f := NewConfigurationFollow()
	defer f.Close()
	ctx := WithConfigurationFollow(x.context(t.Context()), f)
	wait := func(round uint64) {
		t.Helper()
		if _, err := AwaitConfiguration(ctx, x.store, round); err != nil {
			t.Fatal(err)
		}
	}
	wait(0)
	parked := f.next[2]
	if parked == nil {
		t.Fatal("connection not retained for rotation")
	}
	deadline := parked.expires
	wait(1)
	if f.next[1] != parked || parked.expires != deadline {
		t.Fatal("idle rotation changed the connection or extended its lifetime")
	}
	parked.expires = time.Now().Add(-time.Second)
	wait(2)
	if f.next[0] == nil || f.next[0] == parked {
		t.Fatal("expired connection used instead of fresh authentication")
	}
	f.Close()
	if f.next != (waitRotation{}) {
		t.Fatal("idle connections survived underlay stop")
	}
}
