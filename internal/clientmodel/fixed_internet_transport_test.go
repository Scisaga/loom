package clientmodel

import (
	"slices"
	"testing"
	"time"

	"loom/internal/control"
)

func fixedInternetPaths() (time.Time, []RouteCandidate, []control.Observation) {
	at, routes, samples := fixedProbeFallbackFixture()
	for i := range routes {
		routes[i].Scope = "internet:demo-service"
		routes[i].FirstResourceID = routes[i].FirstHop.ResourceID
		routes[i].EntryNodeID = routes[i].FinalExit
	}
	relay := &routes[1]
	relay.EntryNodeID = "demo-relay"
	relay.Chain = []string{relay.EntryNodeID, relay.FinalExit}
	link := LinkSampleRef{DeviceID: relay.EntryNodeID, ResourceID: "demo-backhaul", LinkID: "demo-link",
		SpecDigest: control.ReleaseDigest([]byte("demo-backhaul")), Target: "192.0.2.2:443", Action: "hysteria2_echo"}
	relay.RelayLinks = []LinkSampleRef{link}
	samples[0].RoundTripMS, samples[1].RoundTripMS = new(int64(350)), new(int64(30))
	backhaul := samples[1]
	backhaul.Level, backhaul.LinkID, backhaul.ResourceID = "link", link.LinkID, link.ResourceID
	backhaul.Target, backhaul.SpecDigest, backhaul.Action, backhaul.RoundTripMS = link.Target, link.SpecDigest, link.Action, new(int64(310))
	samples = append(samples, backhaul)
	for i := range samples {
		samples[i].DurationMS = new(*samples[i].RoundTripMS + 1)
	}
	return at, routes, samples
}

func TestFixedInternetComparesBestCompletePathsAgainstOneHop(t *testing.T) {
	for _, tc := range []struct {
		name, scope         string
		direct, first, link int64
		fixed, wantDirect   bool
	}{
		{"near", "internet:demo-service", 350, 30, 310, true, true},
		{"equal", "internet:demo-service", 350, 40, 310, true, true},
		{"relative threshold", "internet:demo-service", 350, 30, 285, true, false},
		{"absolute threshold", "internet:demo-service", 30, 10, 16, true, true},
		{"both thresholds met", "internet:demo-service", 30, 10, 15, true, false},
		{"LAN", "local_network:demo-service", 350, 30, 310, true, false},
		{"forward", "forward:demo-policy", 350, 30, 310, true, false},
		{"auto", "internet:demo-service", 350, 30, 310, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, routes, samples := fixedInternetPaths()
			for i, rtt := range []int64{tc.direct, tc.first, tc.link} {
				samples[i].RoundTripMS, samples[i].DurationMS = new(rtt), new(rtt+1)
			}
			// A second, slower one-hop resource must not displace the best of either class.
			slower := routes[0]
			slower.ID = "demo-slower-direct"
			ref := *slower.FirstHop
			ref.ResourceID = "demo-other-entry"
			slower.FirstHop, slower.FirstResourceID = &ref, ref.ResourceID
			sample := samples[0]
			sample.ResourceID, sample.RoundTripMS, sample.DurationMS = ref.ResourceID, new(tc.direct+60), new(tc.direct+61)
			samples, routes = append(samples, sample), append(routes, slower)
			for i := range routes {
				routes[i].Scope, routes[i].FixedExit = tc.scope, tc.fixed
			}
			direct, relay := routes[0].ID, routes[1].ID
			want := relay
			if tc.wantDirect {
				want = direct
			}
			for range 2 {
				got, err := Select(routes, nil, samples, Preference{Schema: 3, PolicyID: "demo-policy"}, relay, "demo-local", at)
				if err != nil || got.CandidateID != want {
					t.Fatalf("got %s, want %s: %v", got.CandidateID, want, err)
				}
				slices.Reverse(routes)
			}
		})
	}
}

func TestFixedInternetReturnsFromRelayWithFreshEvidenceAndImmediateFailover(t *testing.T) {
	at, routes, samples := fixedInternetPaths()
	direct, relay := routes[0].ID, routes[1].ID
	pref := Preference{Schema: 3, PolicyID: routes[0].PolicyID}
	current := Selection{Scope: routes[0].Scope, CandidateID: relay, Targets: map[string]string{}}
	var memory SelectionMemory
	step := func(seconds int, want string) {
		t.Helper()
		now := at.Add(time.Duration(seconds) * time.Second)
		desired, next, err := ChooseWithStability(routes, nil, samples, nil, pref, current, memory, "demo-local", now, int64(seconds)*1000, DefaultPerformanceRule)
		if err != nil || desired.CandidateID != want {
			t.Fatalf("at %ds got %s, want %s: %v", seconds, desired.CandidateID, want, err)
		}
		memory, err = ConfirmSelection(next, desired, int64(seconds)*1000)
		if err != nil {
			t.Fatal(err)
		}
		current = desired
	}
	step(0, relay)
	step(31, relay) // Replaying the same samples cannot release the preference.
	for i := range samples {
		samples[i].ObservedAt = at.Add(32 * time.Second).UnixMilli()
	}
	step(32, direct)
	samples[0].Result, samples[0].RoundTripMS = "unavailable", nil
	step(33, relay)
	step(61, relay) // Expired evidence cannot trigger a return.
}
