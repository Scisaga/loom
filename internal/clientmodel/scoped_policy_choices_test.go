package clientmodel

import (
	"slices"
	"testing"

	"loom/internal/control"
	"loom/protocol"
)

func TestScopedPolicyChoiceKeepsOtherServicesAndOneDefault(t *testing.T) {
	defaultDigest, _ := control.InternetRangeDigest(protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}})
	scopedDigest, _ := control.InternetRangeDigest(protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.demo.example"}})
	view := control.DeviceView{Responsibilities: []string{"access"}, Services: []control.Service{}, Policies: []control.NetworkPolicy{}}
	refs := []control.InternetRangeReference{}
	for _, service := range []string{"demo-default", "demo-extra", "demo-range"} {
		digest := defaultDigest
		if service == "demo-range" {
			digest = scopedDigest
		}
		refs = append(refs, control.InternetRangeReference{ServiceID: service, Digest: digest})
		view.Services = append(view.Services, control.Service{ID: service, Kind: "internet", Name: service})
		for _, suffix := range []string{"-a", "-b"} {
			id := service + suffix
			view.PolicyIDs = append(view.PolicyIDs, id)
			view.Policies = append(view.Policies, control.NetworkPolicy{ID: id, ServiceID: service, Action: "allow"})
		}
	}
	view.InternetRanges = &refs
	choose := func(previous Preference, policy string) Preference {
		t.Helper()
		next, err := ChoosePolicy(previous, view, policy)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	first := choose(choose(InitialPreference(view), "demo-range-a"), "demo-default-a")
	second := choose(first, "demo-range-b")
	if second.PolicyForScope("internet:demo-default") != "demo-default-a" || !slices.Equal(ChangedSelectorScopes(first, second, view), []string{"internet:demo-range"}) {
		t.Fatal("switching a scoped Policy changed its independent fallback")
	}
	if _, err := ChoosePolicy(second, view, "demo-extra-a"); err == nil {
		t.Fatal("a second default was enabled")
	}
	next, err := DisableInternetService(second, view, "demo-range")
	if err != nil || next.SavedPolicyID("demo-range") != "demo-range-b" || next.InternetServiceEnabled("demo-range") {
		t.Fatal("disabling a Service lost its saved choice", err)
	}
	encoded, err := control.CanonicalEncode(next)
	var restarted Preference
	if err != nil || control.DecodeCanonical(encoded, &restarted, control.ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 8, MaxItems: 256}) != nil || !restarted.Equal(next) {
		t.Fatal("independent choices did not survive canonical persisted readback", err)
	}
	restarted, err = EnableInternetService(restarted, view, "demo-range")
	if err != nil || !restarted.Equal(second) {
		t.Fatal("re-enabling a Service did not restore its saved Policy", err)
	}
	view.PolicyIDs = slices.DeleteFunc(view.PolicyIDs, func(id string) bool { return id == "demo-range-b" })
	revoked, err := ReconcilePreference(restarted, view)
	if err != nil || revoked.SavedPolicyID("demo-range") != "" || !revoked.InternetServiceEnabled("demo-default") {
		t.Fatal("revoking a scoped choice changed an unrelated fallback", err)
	}
}

func TestNewlyAuthorizedNodeServiceEnablesItsOnlyPolicy(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		view := control.DeviceView{Responsibilities: []string{"access"}, PolicyIDs: []string{"demo-policy"},
			Services: []control.Service{{ID: "demo-service", Kind: "node", NodeService: &control.NodeService{}}},
			Policies: []control.NetworkPolicy{{ID: "demo-policy", ServiceID: "demo-service", Action: "allow"}}}
		if scoped {
			view.InternetRanges = new([]control.InternetRangeReference{})
		}
		const scope = "node:demo-service"
		initial := InitialPreference(view)
		if initial.PolicyForScope(scope) != "demo-policy" || !slices.Contains(SelectorScopes(view), scope) {
			t.Fatal("first configuration did not enable the single granted Node Service policy")
		}
		before := view
		before.PolicyIDs = []string{}
		ungranted := InitialPreference(before)
		selected, err := ReconcilePreference(ungranted, view, before)
		if err != nil || !selected.Equal(initial) || !slices.Equal(ChangedSelectorScopes(ungranted, selected, view), []string{scope}) {
			t.Fatal("receiving a new grant did not select its real native scope", err)
		}
		inactive, err := DisableService(selected, view, "demo-service")
		if err != nil || !inactive.Equal(ungranted) || ValidatePreferenceChange(selected, inactive, view) != nil {
			t.Fatal("node Service did not return to its disabled choice", err)
		}
		refreshed, err := ReconcilePreference(inactive, view, view)
		if err != nil || !refreshed.Equal(inactive) {
			t.Fatal("refresh re-enabled a service the user disabled", err)
		}
		view.PolicyIDs = append(view.PolicyIDs, "demo-second")
		view.Policies = append(view.Policies, control.NetworkPolicy{ID: "demo-second", ServiceID: "demo-service", Action: "allow"})
		refreshed, err = ReconcilePreference(ungranted, view, before)
		if err != nil || refreshed.PolicyForScope(scope) != "" || InitialPreference(view).PolicyForScope(scope) != "" {
			t.Fatal("automatic activation selected between distinct granted Policies", err)
		}
	}
}
