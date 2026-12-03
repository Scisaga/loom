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
