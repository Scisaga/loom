package loomcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestAndroidConfigurationChangeOmitsOnlyTheSameCompleteEnvelope(t *testing.T) {
	previous, body := androidFixture(t, 7, false)
	identical := previous.Clone()
	if result, err := androidConfigurationChange(*previous.LKG, *identical.LKG); err != nil || result != nil {
		t.Fatal("unchanged authenticated configuration was encoded again", err)
	}
	// The complete View is unchanged, but the signed fact frontier advanced.
	next, _ := androidFixture(t, 8, false)
	if next.LKG.ViewDigest != previous.LKG.ViewDigest {
		t.Fatal("test needs an unchanged execution View")
	}
	result, err := androidConfigurationChange(*previous.LKG, *next.LKG)
	want, _ := control.CanonicalEncode(*next.LKG)
	if err != nil || len(result) == 0 || !bytes.Equal(result, want) {
		t.Fatal("new authenticated frontier was omitted or its signed bytes changed", err)
	}
	current, sequence, err := deviceclient.AdvanceReportSequence(previous)
	if err != nil {
		t.Fatal(err)
	}
	currentBytes, _ := deviceclient.EncodeIdentityState(current)
	accepted, err := AcceptAndroidCertifiedView(currentBytes, result)
	if err != nil {
		t.Fatal(err)
	}
	state, err := decodeState(accepted)
	if err != nil || state.ReportSequence != sequence || state.PrivateKey != previous.PrivateKey ||
		!reflect.DeepEqual(state.LKG, next.LKG) || !state.AuthenticatedLatch {
		t.Fatal("configuration response lost concurrent sequence or exact authority", err)
	}
	if err := CheckAndroidDeviceStateAdvance(accepted, body); err != nil {
		t.Fatal("configuration response regressed its authenticated input", err)
	}
	damaged := next.Clone()
	damaged.LKG.Signature = previous.LKG.Signature
	if result, err := androidConfigurationChange(*previous.LKG, *damaged.LKG); err == nil || result != nil {
		t.Fatal("a different invalid envelope bypassed the normal canonical verifier")
	}
}

func TestStoppedReportBindingOwnsPublicMetadataOfTheExactPreparedOriginal(t *testing.T) {
	_, body := androidFixture(t, 7, false)
	reserved, err := ReserveAndroidReportSequence(body)
	if err != nil {
		t.Fatal(err)
	}
	runtime := []byte(`{"state":"stopped","applied_view_digest":"","error_code":""}`)
	request, err := NewAndroidReportRequest(reserved, nil, nil, []byte("[]"), []byte("[]"), runtime, []byte("[]"), nil, nil, "demo-underlay", "2030-01-01T00:00:00.000Z")
	if err != nil {
		t.Fatal(err)
	}
	defer request.Cancel()
	state, err := decodeState(reserved)
	if err != nil {
		t.Fatal(err)
	}
	report, err := androidReport(state, nil, nil, []byte("[]"), []byte("[]"), runtime, []byte("[]"), nil, "demo-underlay", "2030-01-01T00:00:00.000Z")
	if err != nil {
		t.Fatal(err)
	}
	// The existing send path filters acknowledged samples and signs again.
	// An empty stopped original stays byte-identical through that path.
	report.Observations, err = deviceclient.UnreportedObservations(report, state.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	report, err = control.SignDeviceReport(report, (&androidIdentity{state: state}).PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	original, err := control.CanonicalEncode(report)
	if err != nil {
		t.Fatal(err)
	}
	binding := request.ReportBinding()
	var fields map[string]json.RawMessage
	if json.Unmarshal(binding, &fields) != nil || len(fields) != 5 {
		t.Fatal("binding exposed more than public report coordinates")
	}
	var id string
	if json.Unmarshal(fields["report_id"], &id) != nil || id != control.ReleaseDigest(original) {
		t.Fatal("binding did not identify the actual signed original")
	}
	want, err := androidStoppedReportBinding(report)
	if err != nil || !bytes.Equal(binding, want) {
		t.Fatal("send preparation changed the stopped binding", err)
	}
	binding[0] = 'x'
	for i := range reserved {
		reserved[i] = 0
	}
	if !bytes.Equal(request.ReportBinding(), want) {
		t.Fatal("borrowed JNI inputs or getter output mutated the request binding")
	}
	report.Runtime.State = "unknown"
	if value, err := androidStoppedReportBinding(report); err != nil || value != nil {
		t.Fatal("a mutable non-stopped report claimed a final-original binding")
	}
}

func TestAndroidPrivateRequestCancellationAndConcurrentProgress(t *testing.T) {
	state, body := androidFixture(t, 7, false)
	for _, create := range []func([]byte) (*AndroidDeviceRequest, error){
		func(body []byte) (*AndroidDeviceRequest, error) {
			return NewAndroidConfigurationRequest(body, false, 0)
		},
		func(body []byte) (*AndroidDeviceRequest, error) { return NewAndroidConfigurationRequest(body, true, 1) },
		NewAndroidEnrollmentRequest,
	} {
		request, err := create(body)
		if err != nil {
			t.Fatal(err)
		}
		request.Cancel()
		if _, err := request.Run(); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled private request attempted I/O", err)
		}
	}
	// This is the state at HTTP dispatch. The actual protected record advances
	// before the signed envelope arrives and must be the acceptance input.
	current, sequence, err := deviceclient.AdvanceReportSequence(state)
	if err != nil {
		t.Fatal(err)
	}
	currentBytes, _ := deviceclient.EncodeIdentityState(current)
	reportRequest, err := NewAndroidReportRequest(currentBytes, nil, nil, []byte("[]"), []byte("[]"),
		[]byte(`{"state":"stopped","applied_view_digest":"","error_code":""}`), []byte("[]"), nil, nil, "demo-underlay", "2030-01-01T00:00:00.000Z")
	if err != nil {
		t.Fatal(err)
	}
	reportRequest.Cancel()
	if _, err := reportRequest.Run(); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled report attempted I/O", err)
	}
	if current.ReportSequence != sequence || state.ReportSequence >= sequence {
		t.Fatal("cancelled report reset or reused its reserved sequence")
	}
	response, _ := androidFixture(t, 8, false)
	envelope, _ := control.CanonicalEncode(response.LKG)
	acceptedBytes, err := AcceptAndroidCertifiedView(currentBytes, envelope)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := decodeState(acceptedBytes)
	if err != nil || accepted.ReportSequence != sequence || accepted.PrivateKey != state.PrivateKey || !accepted.AuthenticatedLatch {
		t.Fatal("configuration arrival lost concurrent persistent progress", err)
	}
	if err := deviceclient.CheckIdentityStateAdvance(accepted, current); err != nil {
		t.Fatal("configuration did not retain the current authentication floor", err)
	}
}

func TestAndroidDeviceRequestReleasesCallRegardlessOfOutcome(t *testing.T) {
	failure := errors.New("demo failure")
	for _, outcome := range []error{nil, failure, context.Canceled} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		request := &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(context.Context) ([]byte, error) {
			calls++
			return nil, outcome
		}}
		if outcome == context.Canceled {
			request.Cancel()
			if request.run != nil {
				t.Fatal("unstarted cancelled call kept its captured input")
			}
		}
		if _, err := request.Run(); err != outcome || request.run != nil || ctx.Err() != context.Canceled {
			t.Fatal("completed request retained a call or lost its result", err)
		}
		if _, err := request.Run(); !errors.Is(err, context.Canceled) {
			t.Fatal("replayed completed request", err)
		}
		if (outcome == context.Canceled && calls != 0) || (outcome != context.Canceled && calls != 1) {
			t.Fatal("wrong number of invocations", calls)
		}
	}
}

func TestAndroidDeviceRequestCancellationDuringCall(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	finished := make(chan error, 1)
	request := &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	go func() { _, err := request.Run(); finished <- err }()
	<-started
	if request.run != nil {
		t.Fatal("bridge handle still holds the active call")
	}
	if _, err := request.Run(); err == nil || ctx.Err() != nil {
		t.Fatal("another caller took over the active request")
	}
	request.Cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatal("in-flight cancellation was lost", err)
	}
}
