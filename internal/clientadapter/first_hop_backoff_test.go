package clientadapter

import (
	"context"
	"strings"
	"testing"
	"time"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

// Service A uses the first entrance. Service B can also use it, but is
// currently served by the second one. Each admission has a separate proof.
func TestSharedFirstHopPolicyPriority(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	timing := DefaultMeasurementTiming
	view := control.DeviceExecution{}
	byCandidate := map[string]control.ResourceProbe{}
	samples := []control.Observation{}
	probes := []control.ResourceProbe{}
	add := func(id, policy, resource, digit string, age time.Duration) {
		p := control.ResourceProbe{PolicyID: policy, SpecDigest: "sha256:" + strings.Repeat(digit, 64), Resource: control.TransportResource{ID: resource, Kind: "hysteria2", DialHost: "192.0.2.10", DialPort: 443}}
		view.Routes = append(view.Routes, control.RouteCandidate{ID: id, Scope: "service:" + policy, ServiceID: policy, PolicyID: policy, EntryNodeID: "demo-exit", FinalExit: "demo-exit", FirstResourceID: resource})
		byCandidate[id] = p
		probes = append(probes, p)
		samples = append(samples, control.Observation{Level: "resource", Target: p.Target(), Action: p.Action(), ResourceID: resource, SpecDigest: p.SpecDigest, Result: "available", ObservedAt: now.Add(-age).UnixMilli(), ValidUntil: now.Add(5 * time.Minute).UnixMilli(), NetworkGeneration: "demo-network", DurationMS: new(int64(1))})
	}
	add("demo-a1", "demo-a", "demo-one", "a", time.Second)
	add("demo-b1", "demo-b", "demo-one", "b", 25*time.Second)
	add("demo-b2", "demo-b", "demo-two", "c", time.Second)
	required := []string{"demo-a1", "demo-b2"}
	t.Run("scheduling", func(t *testing.T) {
		for _, test := range []struct {
			selected []string
			want     time.Duration
		}{{required, 29 * time.Second}, {append(required, "demo-b1"), 5 * time.Second}} {
			var next time.Time
			ctx := WithMeasurementNextCheck(context.Background(), func(at time.Time) { next = at })
			got, err := ObserveFirstHopsWithTiming(ctx, view, probes, test.selected, samples, "demo-network", func() time.Time { return now }, timing, nil)
			if err != nil || len(got) != 3 || next.Sub(now) != test.want {
				t.Fatalf("selected %v: got %d samples, next %s, want %s, err %v", test.selected, len(got), next.Sub(now), test.want, err)
			}
		}
	})
	current := map[string]clientmodel.Selection{
		"demo-a": {PolicyID: "demo-a", CandidateID: "demo-a1"},
		"demo-b": {PolicyID: "demo-b", CandidateID: "demo-b2"},
	}
	usage := &protocol.MultipathReadback{ObservedAt: now.UnixMilli(), Paths: []protocol.MultipathPath{
		{ServiceID: "demo-a", PolicyID: "demo-a", FinalExit: "demo-exit", FirstResource: "demo-one", Nodes: []string{"demo-exit"}, State: "active", Connections: 1, Download: "0", Upload: "0", Reinjected: "0"},
	}}
	check := func(t *testing.T, required []string, want bool) {
		t.Helper()
		got := BackupFirstHops(context.Background(), view, byCandidate, current, required, samples, func() ([]control.DeviceLinkObservation, error) {
			t.Fatal("single-hop paths read relay observations")
			return nil, nil
		}, now, timing, func(context.Context) (*protocol.MultipathReadback, error) { return usage, nil })
		if got[probes[1].SpecDigest] != want || got[probes[0].SpecDigest] || got[probes[2].SpecDigest] {
			t.Fatalf("backup A1=%v B1=%v B2=%v, want B1=%v", got[probes[0].SpecDigest], got[probes[1].SpecDigest], got[probes[2].SpecDigest], want)
		}
	}
	t.Run("staggered standby has no independent deadline", func(t *testing.T) {
		timing := timing
		timing.Standby = StandbyWithActive
		history := append([]control.Observation(nil), samples...)
		history[1].ObservedAt = now.Add(-timing.IdlePeriod + time.Millisecond).UnixMilli()
		timing.BackupFirstHopSpecs = BackupFirstHops(context.Background(), view, byCandidate, current, required, history, nil, now, timing, func(context.Context) (*protocol.MultipathReadback, error) { return usage, nil })
		var next time.Time
		ctx := WithMeasurementNextCheck(context.Background(), func(x time.Time) { next = x })
		_, err := ObserveFirstHopsWithTiming(ctx, view, probes, required, history, "demo-network", func() time.Time { return now }, timing, nil)
		if err != nil || next.Sub(now) != 29*time.Second {
			t.Fatalf("staggered wake %v %v", next.Sub(now), err)
		}
	})
	samples[1].ObservedAt = now.Add(-3 * time.Minute).UnixMilli()
	timing.Standby = StandbyPaused
	t.Run("quiet", func(t *testing.T) {
		check(t, required, true)
		check(t, append(required, "demo-b1"), false)
		path := &usage.Paths[0]
		path.ServiceID, path.PolicyID = "demo-b", "demo-b"
		check(t, required, false)
		path.FirstResource = ""
		check(t, required, false)
		path.FirstResource, path.ServiceID, path.PolicyID = "demo-one", "demo-a", "demo-a"
		samples[2].ValidUntil = now.UnixMilli()
		check(t, required, false)
		samples[2].ValidUntil = now.Add(time.Minute).UnixMilli()
	})
	timing.Standby = StandbyPeriodic
	samples[1].Result = "unavailable"
	samples[1].ValidUntil = now.Add(-time.Minute).UnixMilli()
	t.Run("failed standby", func(t *testing.T) { check(t, required, true) })
}
