package loomcore

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"loom/internal/control"
)

func TestAndroidPolicyVisibilityUsesExistingSharedBatchAndOriginalDeadline(t *testing.T) {
	var exitView control.DeviceView
	_, stateBody := androidFixture(t, 7, false, func(p *control.Projection) {
		p.NetworkIntent.Policies[0].AllowDirect = new(false)
		owner := p.DeviceAuthorizations[0]
		owner.ID, owner.Name, owner.Responsibilities, owner.PolicyIDs = "demo-exit", "Demo exit", []string{"internet_egress"}, []string{}
		p.DeviceAuthorizations = append(p.DeviceAuthorizations, owner)
		var err error
		exitView, err = control.ProjectDeviceView(*p, owner.ID)
		if err != nil {
			t.Fatal(err)
		}
	})
	probes, err := control.EgressProbes(exitView)
	if err != nil || len(probes) != 1 {
		t.Fatal("fixture has no current exit request", err)
	}
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	sample := control.Observation{Level: "egress", Target: probes[0].Target, Action: "https_request", SpecDigest: probes[0].SpecDigest, NetworkGeneration: "demo-exit-network", Result: "unavailable", ObservedAt: at.UnixMilli(), ValidUntil: at.Add(30 * time.Second).UnixMilli(), DurationMS: new(int64(1))}
	shared := []control.DeviceLinkObservation{{DeviceID: exitView.DeviceID, ReportSequence: 1, ReportDigest: control.ReleaseDigest([]byte("demo-report")), CurrentUntil: sample.ValidUntil, Observation: sample}}
	state, err := decodeState(stateBody)
	if err != nil {
		t.Fatal(err)
	}
	batch := control.DeviceLinkObservations{
		DeviceID: state.LKG.View.DeviceID, NetworkID: state.LKG.View.NetworkID, ViewDigest: state.LKG.ViewDigest,
		Schema: 3, Reset: true, Cursor: "demo-one", Removed: []string{}, Observations: shared,
	}
	project := func(value control.DeviceLinkObservations, previous *AndroidLinkObservationSnapshot, now time.Time) *AndroidLinkObservationSnapshot {
		t.Helper()
		snapshot, err := projectAndroidLinkObservationSnapshot(state.LKG.View, value, previous, now)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	first := project(batch, nil, at.Add(time.Second))
	var hidden map[string]int64
	if json.Unmarshal(first.HiddenPolicies(), &hidden) != nil || hidden["demo-policy"] != sample.ValidUntil {
		t.Fatal("existing batch was not projected with its original expiry")
	}
	samples, err := first.ChangedObservations()
	expected, _ := control.CanonicalEncode(shared)
	if err != nil || !bytes.Equal(samples, expected) {
		t.Fatal("the bridge changed an original sample", err)
	}
	batch.Cursor = "demo-two"
	unchanged := project(batch, first, at.Add(2*time.Second))
	noSamples, err := unchanged.ChangedObservations()
	if err != nil || len(noSamples) != 0 || unchanged.batch.Cursor != batch.Cursor ||
		unchanged.visibility.from != first.visibility.from {
		t.Fatal("a cursor update didn't retain the original samples and valid projection", err)
	}
	expired := project(batch, unchanged, at.Add(30*time.Second))
	if string(expired.HiddenPolicies()) != "{}" || expired.samplesChanged {
		t.Fatal("expiry extended the old presentation or replaced the samples")
	}
	before := project(batch, unchanged, at.Add(-time.Millisecond))
	if string(before.HiddenPolicies()) != "{}" || before.visibility.until != at.UnixMilli() {
		t.Fatal("a clock rollback borrowed future evidence")
	}
	arrived := project(batch, before, at)
	if !bytes.Equal(arrived.HiddenPolicies(), first.HiddenPolicies()) {
		t.Fatal("an unchanged sample did not become current at its original time")
	}
	batch.Observations = []control.DeviceLinkObservation{}
	empty := project(batch, arrived, at)
	replacement, err := empty.ChangedObservations()
	if err != nil || string(replacement) != "[]" || string(empty.HiddenPolicies()) != "{}" {
		t.Fatal("an authenticated removal failed to replace the old samples", err)
	}

	// Keep coverage of the original maximum across the runtime adapter.
	padded := append(bytes.Repeat([]byte(" "), 5<<20), samples...)
	runtime, _, err := decodeAndroidRoutingSamples(nil, nil, nil, padded, nil, "demo-network")
	if err != nil || len(runtime.LinkObservations) != 1 || runtime.LinkObservations[0].Validate() != nil {
		t.Fatal("runtime narrowed the shared input size", err)
	}
}
