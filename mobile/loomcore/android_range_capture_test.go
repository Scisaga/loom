package loomcore

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/protocol"
)

func androidRangeFixture(t testing.TB, rules []protocol.InternetRule) (control.DeviceView, map[string]control.VerifiedInternetRange, protocol.InternetRangeManifest, string) {
	t.Helper()
	state, _ := androidFixture(t, 7, false)
	// Work only on a disposable execution input. Leave the signed LKG alone.
	view := state.LKG.View
	view.Services = append([]control.Service(nil), view.Services...)
	view.Services[0].RestrictToProbeTargets = nil
	view.Policies = append([]control.NetworkPolicy(nil), view.Policies...)
	view.Policies[0].ExitScope = &control.PolicyScope{Mode: "none", NodeIDs: []string{}}
	view.DNSServers = []string{"192.0.2.53"}
	manifest := protocol.InternetRangeManifest{Schema: protocol.Schema, Rules: rules}
	digest, err := control.InternetRangeDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	view.InternetRanges = &[]control.InternetRangeReference{{ServiceID: view.Services[0].ID, Digest: digest}}
	body, err := control.CanonicalEncode(manifest)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := control.VerifyInternetRangeContent(body, digest)
	if err != nil {
		t.Fatal(err)
	}
	content := map[string]control.VerifiedInternetRange{digest: verified}
	return view, content, manifest, digest
}

func BenchmarkAndroidNativeHandoff(b *testing.B) {
	for _, size := range []int{1, 120000} {
		rules := make([]protocol.InternetRule, size)
		for i := range rules {
			rules[i] = protocol.InternetRule(fmt.Sprintf("+.demo-%06d.example", i))
		}
		view, content, _, _ := androidRangeFixture(b, rules)
		config, err := androidRuntimeConfig(view, "demo-selector", content, nil, nil)
		if err != nil {
			b.Fatal(err)
		}
		// Measure just the handoff. Both inputs have already been verified.
		b.Run(fmt.Sprintf("Document/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := config.runtime.NativeResourceBase(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("Bound/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, table, err := AndroidNativeResourceBase(config); err != nil || len(table[view.Services[0].ID].Rules) != size {
					b.Fatal("incomplete rule handoff", err)
				}
			}
		})
	}
}

func TestAndroidCaptureKeepsVerifiedRangesAcrossLocalEdits(t *testing.T) {
	const secret = "demo-selector"
	prefixes := []byte(`["198.51.100.20/24","2001:db8::2/64"]`)
	var unknown []byte
	for _, rule := range []string{"+.demo-a.example", "+.demo-b.example"} {
		view, content, manifest, digest := androidRangeFixture(t, []protocol.InternetRule{protocol.InternetRule(rule)})
		ranges := map[string]protocol.InternetRangeManifest{digest: manifest}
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
			config, err := androidRuntimeConfig(view, secret, content, nil, address)
			if err != nil || strings.Contains(config.runtime.Host(), rule) {
				t.Fatal("rules reached selector host", err)
			}
			var projected map[string]json.RawMessage
			if err := json.Unmarshal([]byte(want), &projected); err != nil || !strings.Contains(string(projected["loom_internet_ranges"]), rule) {
				t.Fatal("missing rule in independent render", err)
			}
			delete(projected, "loom_internet_ranges")
			expected, err := json.Marshal(projected)
			if err != nil || config.runtime.Host() != string(expected) {
				t.Fatal("capture changed local boundaries", err)
			}
			startup, table, err := AndroidNativeResourceBase(config)
			wantBase, baseErr := clientadapter.NativeResourceBase(want)
			if err != nil || baseErr != nil || strings.Contains(startup, "loom_internet_ranges") {
				t.Fatal("native host must not carry the rule table", err, baseErr)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(startup), &fields); err != nil {
				t.Fatal(err)
			}
			fields["loom_internet_ranges"], err = json.Marshal(table)
			combined, combineErr := json.Marshal(fields)
			if err != nil || combineErr != nil || string(combined) != wantBase {
				t.Fatal("native startup differs from complete render", err, combineErr)
			}
			expectedDigest, err := config.ExpectedRangeDigest()
			if err != nil || expectedDigest != control.ReleaseDigest(fields["loom_internet_ranges"]) {
				t.Fatal("selector fixture digest differs from the bound table", err)
			}
			id := view.Services[0].ID
			table[id].Rules[0] = "+.changed.example"
			delete(table, id)
			_, next, err := AndroidNativeResourceBase(config)
			if err != nil || len(next[id].Rules) != 1 || string(next[id].Rules[0]) != rule {
				t.Fatal("native caller changed a retained rule or binding", err)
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
