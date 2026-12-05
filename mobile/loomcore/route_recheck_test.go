package loomcore

import (
	"testing"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
)

func TestAndroidRouteRecheckUsesSampleBoundaries(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	ms := now.UnixMilli()
	state := clientadapter.State{
		ResourceObservations: []control.Observation{{ObservedAt: ms - 1, ValidUntil: ms + 400}},
		LinkObservations: []control.DeviceLinkObservation{{CurrentUntil: ms + 300,
			Observation: control.Observation{ObservedAt: ms - 1, ValidUntil: ms + 800}}},
		Observations: []clientmodel.Observation{{ObservedAt: now.Add(100*time.Millisecond + time.Nanosecond).Format(time.RFC3339Nano),
			ValidUntil: now.Add(500 * time.Millisecond).Format(time.RFC3339Nano)}},
	}
	for _, tc := range []struct{ at, want int64 }{{0, 100}, {100, 101}, {101, 300}, {300, 400}, {400, 500}, {500, 800}, {800, 0}} {
		wall, elapsed := nextAndroidRouteCheck(state, nil, ms+tc.at, 20)
		want := int64(0)
		if tc.want != 0 {
			want = ms + tc.want
		}
		if wall != want || elapsed != 0 {
			t.Fatalf("at %d ms: got recheck times %d, %d; want %d, 0", tc.at, wall, elapsed, want)
		}
	}
}

func TestAndroidRouteRecheckKeepsNativeActivityAndConfirmedHold(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	state := clientadapter.State{NativeObservations: []clientmodel.Observation{{Action: "tcp_connect",
		ObservedAt: now.Add(-time.Second).Format(time.RFC3339Nano), ValidUntil: now.Add(-time.Millisecond).Format(time.RFC3339Nano)}}}
	rule := clientmodel.DefaultPerformanceRule
	memory := map[string]clientmodel.SelectionMemory{"access": {Decisions: map[string]clientmodel.SelectionDecision{
		"":                       {Pending: "demo-better", AppliedMS: 1_000, Confirmations: rule.Confirmations},
		"tcp://demo.example:443": {Pending: "demo-needs-new-evidence", AppliedMS: 500, Confirmations: rule.Confirmations - 1},
	}}}
	wantHold := int64(1_000) + rule.MinimumInterval.Milliseconds()
	wantActivity := now.Add(-time.Second).Add(clientadapter.DefaultMeasurementTiming.SuccessValidity).UnixMilli()
	if wall, elapsed := nextAndroidRouteCheck(state, memory, now.UnixMilli(), 2_000); wall != wantActivity || elapsed != wantHold {
		t.Fatalf("got recheck times %d, %d; want %d, %d", wall, elapsed, wantActivity, wantHold)
	}
	if wall, elapsed := nextAndroidRouteCheck(state, memory, wantActivity, wantHold); wall != 0 || elapsed != 0 {
		t.Fatalf("elapsed boundaries were scheduled again: %d, %d", wall, elapsed)
	}
}
