package loomcore

import (
	"encoding/json"
	"strings"
	"testing"

	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/protocol"
)

func TestAndroidCaptureKeepsVerifiedRangesAcrossLocalEdits(t *testing.T) {
	state, _ := androidFixture(t, 7, false)
	// Work only on a disposable execution input. Leave the signed LKG alone.
	view := state.LKG.View
	view.Services = append([]control.Service(nil), view.Services...)
	view.Services[0].RestrictToProbeTargets = nil
	view.Policies = append([]control.NetworkPolicy(nil), view.Policies...)
	view.Policies[0].ExitScope = &control.PolicyScope{Mode: "none", NodeIDs: []string{}}
	view.DNSServers = []string{"192.0.2.53"}
	const secret = "demo-selector"
	prefixes := []byte(`["198.51.100.20/24","2001:db8::2/64"]`)
	var unknown []byte
	for _, rule := range []string{"+.demo-a.example", "+.demo-b.example"} {
		manifest := protocol.InternetRangeManifest{Schema: protocol.Schema, Rules: []protocol.InternetRule{protocol.InternetRule(rule)}}
		digest, err := control.InternetRangeDigest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		view.InternetRanges = &[]control.InternetRangeReference{{ServiceID: view.Services[0].ID, Digest: digest}}
		ranges := map[string]protocol.InternetRangeManifest{digest: manifest}
		body, err := control.CanonicalEncode(manifest)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := control.VerifyInternetRangeContent(body, digest)
		if err != nil {
			t.Fatal(err)
		}
		content := map[string]control.VerifiedInternetRange{digest: verified}
		raw, err := clientadapter.ManagedRuntimeWithRanges(view, secret, ranges)
		if err != nil {
			t.Fatal(err)
		}
		source, err := androidHostConfig(view, raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range []*[]byte{nil, &prefixes, &unknown} {
			want := source
			if address != nil {
				connected, _ := androidConnectedUnderlayPrefixes(*address)
				want, err = clientadapter.WithLocalNetworkBoundary(source, connected)
				if err != nil {
					t.Fatal(err)
				}
			}
			runtime, err := androidRuntimeConfig(view, secret, content, nil, address)
			if err != nil || strings.Contains(runtime.Host(), rule) {
				t.Fatal("rules reached selector host", err)
			}
			var projected map[string]json.RawMessage
			if err := json.Unmarshal([]byte(want), &projected); err != nil || !strings.Contains(string(projected["loom_internet_ranges"]), rule) {
				t.Fatal("missing rule in independent render", err)
			}
			delete(projected, "loom_internet_ranges")
			expected, err := json.Marshal(projected)
			if err != nil || runtime.Host() != string(expected) {
				t.Fatal("capture changed local boundaries", err)
			}
			startup, err := AndroidNativeResourceBase(&AndroidRuntimeConfig{runtime: runtime})
			wantBase, baseErr := clientadapter.NativeResourceBase(want)
			if err != nil || baseErr != nil || startup != wantBase {
				t.Fatal("native startup differs from complete render", err, baseErr)
			}
		}
		_, err = clientadapter.ManagedRuntimeForHost(view, secret, content, nil, func(raw string) (string, error) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(raw), &fields); err != nil || fields["loom_internet_ranges"] != nil {
				t.Fatal("rule table reached the host editor")
			}
			fields["loom_internet_ranges"] = json.RawMessage(`{}`)
			body, err := json.Marshal(fields)
			return string(body), err
		})
		if err == nil {
			t.Fatal("host replaced the verified range table")
		}
		content[digest] = control.VerifiedInternetRange{}
		if _, err := androidRuntimeConfig(view, secret, content, nil, nil); err == nil {
			t.Fatal("substituted content was accepted")
		}
	}
}
