//go:build windows

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

func TestWindowsBusinessDisplayKeepsTargetsTimesAndFailureScope(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 20, 0, time.UTC)
	invite, envelope := windowsFixture(t)
	public := invite.ControlProof.Genesis.Payload.(control.Genesis).ControlConfig.Members[0].PublicKey
	lkg := envelope(public, 7, func(view *control.DeviceView) {
		view.Services[0].ProbeURLs = []string{"https://web.example/", "https://web.example/extra"}
	})
	view := lkg.View
	candidate := testDeviceExecution(view).Routes[0].ID
	sample := func(candidate, target, result string) clientmodel.Observation {
		return clientmodel.Observation{CandidateID: candidate, Scope: control.AccessSelectorScope, NetworkGeneration: "demo-network", Action: "https_request", Target: target, Result: result, ObservedAt: "2030-01-01T00:00:00Z", ValidUntil: "2030-01-01T00:00:30Z"}
	}
	status := windowsRuntimeStatus{Preference: clientmodel.Preference{Schema: 3, PolicyID: view.PolicyIDs[0]}, RuntimeState: "running", NetworkGeneration: "demo-network", Observations: []clientmodel.Observation{
		sample(candidate, "https://web.example/", "available"), sample(candidate, "https://web.example/extra", "available"), sample("demo-b", "https://api.example/", "unavailable")}}
	a := windowsBusinessDetails(view, status, control.AccessSelectorScope, candidate, now)
	b := windowsBusinessDetails(view, status, control.AccessSelectorScope, "", now)
	for _, value := range []string{"https://web.example/ · 可用", "https://web.example/extra · 可用", "业务采样：2030-01-01 00:00:00 UTC", "有效至：2030-01-01 00:00:30 UTC", "候选 " + candidate, "网络 demo-network"} {
		if !strings.Contains(a, value) {
			t.Fatal("missing original business detail", value, a)
		}
	}
	if strings.Contains(a, "api.example") || strings.Contains(b, "api.example") {
		t.Fatal("Service outcomes or sources were combined", a, b)
	}
	copy := status
	copy.Observations = slices.Clone(status.Observations)
	slices.Reverse(copy.Observations)
	if windowsBusinessDetails(view, copy, control.AccessSelectorScope, candidate, now) != a {
		t.Fatal("input order changed UI evidence")
	}
	expired := windowsBusinessDetails(view, status, control.AccessSelectorScope, candidate, now.Add(10*time.Second))
	if !strings.Contains(expired, "历史可用；当前结果未知") {
		t.Fatal("expiry refreshed an original sample", expired)
	}
	for _, change := range []func(*clientmodel.Observation){
		func(o *clientmodel.Observation) { o.NetworkGeneration = "demo-other" },
		func(o *clientmodel.Observation) { o.Target = "https://other.example/" },
		func(o *clientmodel.Observation) { o.CandidateID = "demo-revoked" },
		func(o *clientmodel.Observation) { o.Scope = "service:demo-b" },
		func(o *clientmodel.Observation) { o.ObservedAt = "2030-01-01T00:00:21Z" },
	} {
		other := status
		value := status.Observations[0]
		change(&value)
		other.Observations = []clientmodel.Observation{value}
		text := windowsBusinessDetails(view, other, control.AccessSelectorScope, candidate, now)
		if strings.Contains(text, " · 可用") || strings.Contains(text, "业务采样") {
			t.Fatal("foreign or future sample created business evidence", text)
		}
	}
	conflict := status.Observations[0]
	conflict.Result = "unavailable"
	other := status
	other.Observations = append(slices.Clone(status.Observations), conflict)
	if strings.Contains(windowsBusinessDetails(view, other, control.AccessSelectorScope, candidate, now), "https://web.example/ · 可用") {
		t.Fatal("same-time conflict chose a winner")
	}
}

func TestWindowsCurrentPathsShowDirectionalBytesForCurrentPolicy(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 20, 0, time.UTC)
	view := control.DeviceView{DeviceID: "demo-client", Responsibilities: []string{"access"}, PolicyIDs: []string{"demo-policy"},
		Services: []control.Service{{ID: "demo-internet", Kind: "internet"}},
		Policies: []control.NetworkPolicy{{ID: "demo-policy", ServiceID: "demo-internet", Action: "allow",
			EntryScope: control.PolicyScope{Mode: "any", NodeIDs: []string{}}, ExitScope: &control.PolicyScope{Mode: "only", NodeIDs: []string{"demo-exit"}}}},
		Resources: []control.TransportResource{{ID: "demo-wg", Kind: "wireguard", OwnerNodeID: "demo-relay", AccessEnabled: true}},
	}
	status := windowsRuntimeStatus{RuntimeState: "running", Preference: clientmodel.Preference{Schema: 3, PolicyID: "demo-policy"},
		Multipath: &protocol.MultipathReadback{ObservedAt: now.UnixMilli(), Paths: []protocol.MultipathPath{
			{ServiceID: "demo-internet", PolicyID: "demo-policy", FinalExit: "demo-exit", FirstResource: "demo-wg",
				Nodes: []string{"demo-relay", "demo-exit"}, State: "active", Download: "1900", Upload: "20", Reinjected: "0", Connections: 1},
			{ServiceID: "demo-other-service", PolicyID: "demo-policy", FinalExit: "demo-exit", FirstResource: "demo-wg",
				Nodes: []string{"demo-relay", "demo-exit"}, State: "active", Download: "99", Upload: "0", Reinjected: "0", Connections: 1},
		}},
	}
	paths := windowsObservedPaths(view, status, control.AccessSelectorScope, now)
	detail := formatWindowsPaths([]windowsPathDisplay{{Service: "demo-internet", Observed: paths}}, false)
	if len(paths.Rows) != 1 || !strings.Contains(detail, "本机 › demo-relay › demo-exit") ||
		!strings.Contains(detail, "有效下行 1.9 KiB") || !strings.Contains(detail, "有效上行 20 B") {
		t.Fatal("Windows path summary did not use the selected service and Policy's observed bytes", detail)
	}
	if expired := windowsObservedPaths(view, status, control.AccessSelectorScope, now.Add(time.Minute)); expired.statusLabel() != "路径状态未知" || len(expired.Rows) != 0 {
		t.Fatal("old path bytes were presented as current", expired)
	}

	status.DeviceID = view.DeviceID
	status.ViewDigest = "demo-view"
	status.Selections = []clientadapter.SelectionStatus{{Scope: control.AccessSelectorScope, PolicyID: "demo-policy", CandidateID: "demo-candidate"}}
	var projection windowsPathProjection
	first := projection.project(view, status.Preference, status, now)
	status.Reported = true
	stable := projection.project(view, status.Preference, status, now.Add(time.Second))
	if len(first) != 1 || len(first[0].Observed.Rows) != 1 || &stable[0] != &first[0] {
		t.Fatal("unrelated report acknowledgement rebuilt the path display")
	}
	next := *status.Multipath
	next.Paths = slices.Clone(next.Paths)
	next.Paths[0].Download = "2048"
	status.Multipath = &next
	current := projection.project(view, status.Preference, status, now.Add(time.Second))
	if current[0].Observed.Rows[0].Down != "2 KiB" {
		t.Fatal("fresh traffic did not invalidate the display", current)
	}
	expired := projection.project(view, status.Preference, status, now.Add(windowsPathSampleLifetime))
	if expired[0].Observed.statusLabel() != "路径状态未知" {
		t.Fatal("cached traffic outlived its observation", expired)
	}
	rewound := projection.project(view, status.Preference, status, now)
	if rewound[0].Observed.Rows[0].Down != "2 KiB" {
		t.Fatal("clock adjustment did not re-evaluate the sample")
	}
}
