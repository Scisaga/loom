package protocol

import (
	"errors"
	"sort"
	"testing"
)

func TestInternetRuleNormalization(t *testing.T) {
	for input, want := range map[string]InternetRule{
		"https://API.example./health?id=1": "api.example:443",
		"https://api.example:443/v1":       "api.example:443",
		"http://api.example":               "api.example:80",
		"api.example:08443":                "api.example:8443",
		"BÜCHER.example.":                  "xn--bcher-kva.example",
		"\u1c8a.example":                   "xn--d4f.example",
		"+.EXAMPLE.":                       "+.example",
		"192.0.2.9":                        "192.0.2.9/32",
		"192.0.2.9/24":                     "192.0.2.0/24",
		"2001:0DB8::0001":                  "2001:db8::1/128",
		"[2001:0DB8::0001]:443":            "[2001:db8::1]:443",
		"[::ffff:192.0.2.9]:443":           "192.0.2.9:443",
		"::ffff:192.0.2.9/120":             "192.0.2.0/24",
	} {
		got, err := NormalizeInternetRule(input)
		if err != nil || got != want || got.Validate() != nil {
			t.Errorf("NormalizeInternetRule(%q) = %q, %v; want %q", input, got, err, want)
		}
		if got != InternetRule(input) && InternetRule(input).Validate() == nil {
			t.Errorf("accepted noncanonical rule %q", input)
		}
	}
	for _, input := range []string{
		"", "api.example:0", "api.example:65536", "*.example", "+.192.0.2.9",
		"api..example", "api.example:", "https://api.example:", "https://[api.example]/",
		"https://user@api.example/", "https://api.example/#fragment",
		"192.000.2.9", "[2001:db8::1%demo]:443", "::ffff:192.0.2.9/64",
	} {
		if _, err := NormalizeInternetRule(input); err == nil || InternetRule(input).Validate() == nil {
			t.Errorf("accepted invalid rule %q", input)
		}
	}
}

func internetRangeFixture(rules ...InternetRule) InternetRangeManifest {
	values := append([]InternetRule{}, rules...)
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	return InternetRangeManifest{Rules: values, Schema: 3}
}

func TestInternetRangeMatchSpecificityAndEligibility(t *testing.T) {
	index, err := NewInternetRangeIndex(map[string]InternetRangeManifest{
		"demo-wide":     internetRangeFixture("+.example", "192.0.2.0/24", "2001:db8::/32"),
		"demo-narrow":   internetRangeFixture("+.media.example", "192.0.2.0/28", "2001:db8:1::/48"),
		"demo-host":     internetRangeFixture("api.media.example"),
		"demo-endpoint": internetRangeFixture("api.media.example:443", "192.0.2.9:443", "[2001:db8:1::1]:443"),
		"demo-default":  internetRangeFixture(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		host     string
		port     uint16
		disabled string
		rule     InternetRule
		service  string
	}{
		{"api.media.example", 443, "", "api.media.example:443", "demo-endpoint"},
		{"api.media.example", 8443, "", "api.media.example", "demo-host"},
		{"api.media.example", 443, "demo-endpoint", "api.media.example", "demo-host"},
		{"api.media.example", 8443, "demo-host", "+.media.example", "demo-narrow"},
		{"media.example", 443, "", "+.media.example", "demo-narrow"},
		{"othermedia.example", 443, "", "+.example", "demo-wide"},
		{"example", 443, "", "+.example", "demo-wide"},
		{"noyexample.invalid", 443, "", "", ""},
		{"192.0.2.9", 443, "", "192.0.2.9:443", "demo-endpoint"},
		{"192.0.2.9", 8443, "", "192.0.2.0/28", "demo-narrow"},
		{"192.0.2.9", 8443, "demo-narrow", "192.0.2.0/24", "demo-wide"},
		{"2001:db8:1::1", 443, "", "[2001:db8:1::1]:443", "demo-endpoint"},
		{"2001:db8:1::1", 8443, "", "2001:db8:1::/48", "demo-narrow"},
		{"2001:db8:1::1", 8443, "demo-narrow", "2001:db8::/32", "demo-wide"},
	} {
		got, ok := index.Match(tt.host, tt.port, func(id string) bool { return id != tt.disabled })
		if ok != (tt.service != "") || got.Rule != tt.rule || got.ServiceID != tt.service {
			t.Errorf("Match(%q, %d, disabled %q) = %+v", tt.host, tt.port, tt.disabled, got)
		}
	}
	if match, found := index.Match("api.media.example", 443, func(id string) bool { return id == "demo-default" }); found {
		t.Errorf("a scoped rule leaked into a device with only fallback enabled: %+v", match)
	}
}

func TestInternetRangeRejectsDuplicateOwnershipAndMissingManifest(t *testing.T) {
	first := internetRangeFixture("api.example:443")
	equivalent, _ := NormalizeInternetRule("https://api.example/health")
	index, err := NewInternetRangeIndex(map[string]InternetRangeManifest{
		"demo-a": first,
		"demo-b": internetRangeFixture("api.example:8443", equivalent),
	})
	var conflict *InternetRangeConflict
	if index != nil || !errors.As(err, &conflict) || conflict.Rule != equivalent || conflict.OwnerServiceID != "demo-a" {
		t.Fatalf("duplicate ownership returned index %v, error %v", index != nil, err)
	}
	if _, err := NewInternetRangeIndex(map[string]InternetRangeManifest{"demo-a": {Schema: 3}}); err == nil {
		t.Fatal("missing rules became an empty fallback")
	}
	if !first.AllowsAuto() || internetRangeFixture("api.example").AllowsAuto() || internetRangeFixture("+.example").AllowsAuto() ||
		internetRangeFixture("192.0.2.9/32").AllowsAuto() || internetRangeFixture().AllowsAuto() {
		t.Fatal("Auto did not require exactly one endpoint with a port")
	}
}

func TestInternetRangeSelectionUsesEachDevicesOwnFallback(t *testing.T) {
	index, err := NewInternetRangeIndex(map[string]InternetRangeManifest{
		"demo-domestic":      internetRangeFixture("+.local-sites.example"),
		"demo-international": internetRangeFixture("+.media.example"),
		"demo-default":       internetRangeFixture(),
		"demo-other-default": internetRangeFixture(),
	})
	if err != nil {
		t.Fatal(err)
	}
	enabled := map[string]string{"demo-domestic": "demo-a", "demo-international": "demo-b", "demo-default": "demo-c"}
	first, err := index.SelectServices(enabled)
	if err != nil {
		t.Fatal(err)
	}
	second, err := index.SelectServices(map[string]string{"demo-default": "demo-d"})
	if err != nil {
		t.Fatal(err)
	}
	enabled["demo-international"] = "demo-new-b"
	updated, err := index.SelectServices(enabled)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		selection InternetRangeSelection
		host      string
		service   string
		policy    string
	}{
		{first, "CDN.media.example.", "demo-international", "demo-b"},
		{second, "cdn.media.example", "demo-default", "demo-d"},
		{updated, "cdn.media.example", "demo-international", "demo-new-b"},
		{updated, "local-sites.example", "demo-domestic", "demo-a"},
		{updated, "unmatched.example", "demo-default", "demo-c"},
	} {
		match, policy, err := tt.selection.Pick(tt.host, 443)
		if err != nil || match.ServiceID != tt.service || policy != tt.policy {
			t.Errorf("Pick(%q) = %+v, %q, %v", tt.host, match, policy, err)
		}
	}
	onlyScoped, err := index.SelectServices(map[string]string{"demo-international": "demo-b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := onlyScoped.Pick("unmatched.example", 443); !errors.Is(err, ErrNoDefaultInternetExit) {
		t.Fatal("unmatched request did not report a missing default exit")
	}
	if _, err := index.SelectServices(map[string]string{"demo-default": "demo-c", "demo-other-default": "demo-d"}); err == nil {
		t.Fatal("accepted two default Services on one device")
	}
	if _, err := index.SelectServices(map[string]string{"demo-missing": "demo-d"}); err == nil {
		t.Fatal("missing manifest was treated as an empty fallback")
	}
}
