package protocol

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

func domainRules(n int, prefix string) []InternetRule {
	rules := make([]InternetRule, n)
	for i := range rules {
		rules[i] = InternetRule(fmt.Sprintf("%sd%06d.example", prefix, i))
	}
	return rules
}

func TestInternetRangeDomainIndexKeepsOwnersAndExactKeys(t *testing.T) {
	const count = 4096
	exact, suffix := domainRules(count, ""), domainRules(count, "+.")
	table := map[string]InternetRangeManifest{
		"demo-exact":  {Schema: Schema, Rules: exact},
		"demo-suffix": {Schema: Schema, Rules: suffix},
	}
	index, err := NewInternetRangeIndex(table)
	if err != nil {
		t.Fatal(err)
	}
	// A caller may replace or discard the manifests after publication.
	clear(exact)
	clear(suffix)
	enabled := func(id string) bool { return id == "demo-suffix" }
	check := func(host, service, rule string, eligible func(string) bool) {
		t.Helper()
		got, ok := index.Match(host, 443, eligible)
		if ok != (service != "") || got != (InternetRangeMatch{ServiceID: service, Rule: InternetRule(rule)}) {
			t.Fatalf("lookup %q returned %+v, %t", host, got, ok)
		}
	}
	for i := range count {
		host := fmt.Sprintf("d%06d.example", i)
		check(host, "demo-exact", host, nil)
		check(host, "demo-suffix", "+."+host, enabled)
		check("sub."+host, "demo-suffix", "+."+host, nil)
		check("x"+host, "", "", nil)
	}
	for _, prefix := range []string{"", "+."} {
		rules := domainRules(count, prefix)
		key := rules[count/2]
		_, err := NewInternetRangeIndex(map[string]InternetRangeManifest{
			"demo-a": {Schema: Schema, Rules: rules},
			"demo-b": {Schema: Schema, Rules: []InternetRule{key}},
		})
		var conflict *InternetRangeConflict
		if !errors.As(err, &conflict) || conflict.OwnerServiceID != "demo-a" || conflict.RequestedServiceID != "demo-b" || conflict.Rule != key {
			t.Fatalf("duplicate owner accepted or misidentified: %v", err)
		}
	}
}

func TestInternetRangeDomainIndexStorage(t *testing.T) {
	rules := slices.Concat(domainRules(4096, "+."), domainRules(4096, ""))
	table := map[string]InternetRangeManifest{"demo-a": {Schema: Schema, Rules: rules}}
	index, err := NewInternetRangeIndex(table)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []*internetDomainRules{&index.suffixes, &index.domains} {
		n := len(d.matches)
		if n != len(rules)/2 || cap(d.matches) != n || len(d.slots) <= n || len(d.slots) > 3*n {
			t.Fatal("unexpected index storage", n, cap(d.matches), len(d.slots))
		}
	}
}

func BenchmarkInternetRangeDomainIndex(b *testing.B) {
	for _, n := range []int{2, 120000} {
		table := map[string]InternetRangeManifest{"demo-a": {Schema: Schema, Rules: domainRules(n, "+.")}}
		b.Run(fmt.Sprintf("Build/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := NewInternetRangeIndex(table); err != nil {
					b.Fatal(err)
				}
			}
		})
		index, err := NewInternetRangeIndex(table)
		if err != nil {
			b.Fatal(err)
		}
		for _, lookup := range []struct {
			name, host string
			want       bool
		}{
			{"Hit", "www.d000001.example", true}, {"Miss", "www.demo.example", false},
		} {
			b.Run(fmt.Sprintf("%s/%d", lookup.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, ok := index.Match(lookup.host, 443, nil); ok != lookup.want {
						b.Fatal("unexpected match")
					}
				}
			})
		}
	}
}
