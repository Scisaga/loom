package loomcore

import (
	"bytes"
	"context"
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
		[]byte(`{"state":"stopped","applied_view_digest":"","error_code":""}`), []byte("[]"), nil, "demo-underlay", "2030-01-01T00:00:00.000Z")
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
