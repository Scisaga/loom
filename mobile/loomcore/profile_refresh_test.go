package loomcore

import (
	"encoding/json"
	"testing"

	"loom/internal/control"
)

func TestAndroidNamedPolicyReusesOnlyUnchangedSource(t *testing.T) {
	render := func(body []byte, previous *AndroidRuntimeConfig) (androidProfile, *AndroidRuntimeConfig) {
		t.Helper()
		result, err := AndroidDeviceProfileWithRanges(body, "", previous)
		if err != nil {
			t.Fatal(err)
		}
		var got androidProfile
		if err := json.Unmarshal(result.Details(), &got); err != nil {
			t.Fatal(err)
		}
		if (result.RuntimeConfig() == nil) != (got.Config == "") || result.RuntimeConfig() != nil && result.RuntimeConfig().runtime.Host() != got.Config {
			t.Fatal("runtime handle diverged from its host projection")
		}
		return got, result.RuntimeConfig()
	}
	_, original := androidFixture(t, 7, false)
	_, renamed := androidFixture(t, 8, false, func(p *control.Projection) {
		p.NetworkIntent.Policies[0].Name = "Demo renamed"
	})
	initial, previous := render(original, nil)
	full, _ := render(renamed, nil)
	if initial.Config == "" || initial.Config != full.Config || initial.ViewDigest == full.ViewDigest ||
		initial.ExecutionDigest == "" || initial.ExecutionDigest != full.ExecutionDigest {
		t.Fatalf("display change should preserve source (bytes equal %t, execution equal %t)", initial.Config == full.Config, initial.ExecutionDigest == full.ExecutionDigest)
	}
	current, reused := render(renamed, previous)
	if reused != previous || current.Config != initial.Config || current.ViewDigest != full.ViewDigest || current.Policies[0].Name != "Demo renamed" ||
		current.FactFrontier[0].Sequence != 8 || current.ExecutionDigest != full.ExecutionDigest {
		t.Fatal("missing current UI or authorization metadata on reuse")
	}
	restored, _ := json.Marshal(current)
	expected, _ := json.Marshal(full)
	if string(expected) != string(restored) {
		t.Fatal("reused projection differs from a full build")
	}
	unbound, rebuilt := render(renamed, &AndroidRuntimeConfig{runtime: previous.runtime})
	if rebuilt == nil || unbound.Config != full.Config {
		t.Fatal("a prepared host was reused as an unprepared source")
	}
	_, restricted := androidFixture(t, 9, true)
	after, _ := render(restricted, previous)
	if after.Config == "" || after.ExecutionDigest == initial.ExecutionDigest || after.Config == initial.Config {
		t.Fatal("revocation retained previous access")
	}
	_, endpoint := androidFixture(t, 9, false, func(p *control.Projection) {
		p.EndpointGenerations[0].Host = "192.0.2.99"
	})
	updated, _ := render(endpoint, previous)
	if updated.Config == "" || updated.ExecutionDigest == initial.ExecutionDigest || updated.Config == initial.Config {
		t.Fatal("changed endpoint exclusions reused the old source")
	}
	if _, err := AndroidDeviceProfileWithRanges(renamed[:len(renamed)-1], "", previous); err == nil {
		t.Fatal("a digest must not authorize damaged input")
	}
}

func TestMissingAndroidProjectionCannotPrepareOrAuthorize(t *testing.T) {
	for _, config := range []*AndroidRuntimeConfig{nil, {}} {
		if _, _, err := AndroidNativeResourceBase(config); err != errMissingRuntime {
			t.Fatal("missing startup render", err)
		}
		if _, err := NewAndroidRuntimeAuthorizationRequest(config, config, "{}"); err != errMissingRuntime {
			t.Fatal("unbound permission request", err)
		}
		if _, err := NewAndroidRuntimeResourcesRequest(config, "{}"); err != errMissingRuntime {
			t.Fatal("unbound resource request", err)
		}
		if _, err := NewAndroidSelectionResourcesRequest(config, "{}", nil); err != errMissingRuntime {
			t.Fatal("unbound selection request", err)
		}
	}
}
