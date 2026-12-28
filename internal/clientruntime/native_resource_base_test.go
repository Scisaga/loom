package clientruntime

import (
	"bytes"
	"reflect"
	"testing"

	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/protocol"
)

func TestWindowsNativeResourceBaseKeepsCertifiedTemplateAndCapture(t *testing.T) {
	view := windowsViewFixture(t, "hysteria2", "wireguard")
	for _, profile := range []WindowsRuntimeProfile{WindowsInstalledProfile, WindowsPortableTUNProfile, WindowsPortableMixedProfile} {
		full, err := DeriveWindowsRuntimeConfig(view, profile, "demo-api", clientadapter.WebsiteAccess{}, new([]string{}))
		if err != nil {
			t.Fatal(err)
		}
		original := full.Bytes()
		native, err := full.NativeResourceBase()
		if err != nil || native.profile != profile || native.validate() != nil {
			t.Fatal("native base changed the typed capture boundary", err)
		}
		if !bytes.Equal(full.Bytes(), original) {
			t.Fatal("native preparation mutated the full certified resource template")
		}
		a, b := runtimeDocument(t, original), runtimeDocument(t, native.Bytes())
		for _, field := range []string{"inbounds", "route", "dns", "experimental"} {
			if !reflect.DeepEqual(a[field], b[field]) {
				t.Fatal("native base changed capture, DNS or API identity", field)
			}
		}
		for _, raw := range b["outbounds"].([]any) {
			outbound := raw.(map[string]any)
			if outbound["type"] == "hysteria2" || outbound["type"] == "direct" && outbound["detour"] == "wg-shared" && outbound["execution"] != nil {
				t.Fatal("native startup eagerly constructed a sender resource")
			}
		}
		fullPermissions, err := clientadapter.RuntimePermissionProjections(string(original))
		if err != nil {
			t.Fatal(err)
		}
		basePermissions, err := clientadapter.RuntimePermissionProjections(string(native.Bytes()))
		if err != nil || !reflect.DeepEqual(fullPermissions, basePermissions) {
			t.Fatal("stripping sender constructors changed accepted permission", err)
		}
		native.Clear()
		if full.validate() != nil {
			t.Fatal("clearing temporary native bytes cleared the full template")
		}
		full.Clear()
		if _, err := full.NativeResourceBase(); err == nil {
			t.Fatal("cleared projection was accepted at the native process boundary")
		}
	}
}

func TestWindowsRangeCaptureMatchesCompleteAuthorization(t *testing.T) {
	view := windowsViewFixture(t, "hysteria2")
	view.Services[0].RestrictToProbeTargets = nil
	view.Policies[0].ExitScope = &control.PolicyScope{Mode: "only", NodeIDs: []string{"demo-exit"}}
	view.Policies[0].AllowDirect = new(false)
	view.DNSServers = []string{"192.0.2.53"}
	const secret = "demo-selector"
	prefixes := []string{"198.51.100.0/24"}
	for _, rule := range []string{"one.example:443", "+.demo.example"} {
		manifest := protocol.InternetRangeManifest{Schema: protocol.Schema, Rules: []protocol.InternetRule{protocol.InternetRule(rule)}}
		raw, err := control.CanonicalEncode(manifest)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := control.InternetRangeDigest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		value, err := control.VerifyInternetRangeContent(raw, digest)
		if err != nil {
			t.Fatal(err)
		}
		view.InternetRanges = &[]control.InternetRangeReference{{ServiceID: view.Services[0].ID, Digest: digest}}
		verified := map[string]control.VerifiedInternetRange{digest: value}
		source, err := clientadapter.AccessRuntimeSource(view, secret, map[string]protocol.InternetRangeManifest{digest: manifest})
		if err != nil {
			t.Fatal(err)
		}
		source, err = clientadapter.WithBlockedSelectors(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, profile := range []WindowsRuntimeProfile{WindowsInstalledProfile, WindowsPortableMixedProfile, WindowsPortableTUNProfile} {
			expected, err := deriveWindowsCapture(source, profile, view.DNSServers, view.NodeServiceDNS(view.PolicyIDs), clientadapter.WebsiteAccess{}, &prefixes, secret)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := DeriveWindowsRuntimeConfig(view, profile, secret, clientadapter.WebsiteAccess{}, &prefixes, verified)
			if err != nil || !bytes.Equal(cfg.Bytes(), expected) {
				t.Fatal("complete capture differs", profile, err)
			}
			original, host, err := cfg.LocalInput()
			if err != nil || bytes.Contains(host, []byte(rule)) || bytes.Contains([]byte(original.Host()), []byte(rule)) {
				t.Fatal("table entered local edits", profile, err)
			}
			base, err := cfg.NativeResourceBase()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := base.LocalInput(); err == nil {
				t.Fatal("sender-free base was used as a source")
			}
			cfg.Clear()
			if _, _, err := cfg.LocalInput(); err == nil {
				t.Fatal("cleared source was accepted")
			}
			bound, err := original.WithRangeTable(string(host))
			if err != nil || bound != string(expected) {
				t.Fatal("source or prepared facilities lost", profile, err)
			}
			if _, err = original.WithRangeTable(string(expected)); err == nil {
				t.Fatal("host supplied a range table")
			}
			want, err := clientadapter.NativeResourceBase(string(expected))
			if err != nil || string(base.Bytes()) != want {
				t.Fatal("wrong process projection", profile, err)
			}
			base.Clear()
		}
		if _, err := DeriveWindowsRuntimeConfig(view, WindowsPortableMixedProfile, secret, clientadapter.WebsiteAccess{}, nil); err == nil {
			t.Fatal("missing verified content was accepted")
		}
	}
}
