package clientadapter

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"loom/protocol"
)

func rangeCostSource(t testing.TB, n int) string {
	t.Helper()
	rules := make([]protocol.InternetRule, n)
	for i := range rules {
		rules[i] = protocol.InternetRule(fmt.Sprintf("+.r%06d.example", i))
	}
	data, err := json.Marshal(map[string]protocol.InternetRangeManifest{"demo-service": {Schema: protocol.Schema, Rules: rules}})
	if err != nil {
		t.Fatal(err)
	}
	return `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:61800","secret":"demo-secret"}},"loom_internet_ranges":` + string(data) + "," + strings.Replace(resourcePoolSource[1:], `"reject","demo-wg-a","demo-wg-b","demo-hy2"`, `"demo-hy2","demo-wg-a","demo-wg-b","reject"`, 1)
}

func TestResourceProjectionsPreserveRangeOwnership(t *testing.T) {
	before := rangeCostSource(t, 3)
	after := rangeCostSource(t, 4)
	base, err := NativeResourceBase(before)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := runtimeRangeTable(base)
	expected, _ := runtimeRangeTable(before)
	if err != nil || string(raw) != string(expected) {
		t.Fatal("native base lost rule content", err)
	}
	updated, ok, err := RuntimePermissionChanges(before, after)
	if err != nil || !ok {
		t.Fatal("same services must support in-place replacement", err)
	}
	withPermissions, err := WithRuntimePermissions(before, updated)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := WithRuntimeResourceDescriptions(withPermissions, after)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = runtimeRangeTable(retained)
	if err != nil || string(raw) != string(expected) {
		t.Fatal("resources must not install or drop rules", err)
	}
	if _, ok, err = RuntimePermissionChanges(before, strings.Replace(after, "demo-service", "demo-other", 1)); err != nil || ok {
		t.Fatal("different service cannot reuse range table", err)
	}
}

func BenchmarkRuntimeRangeProjection(b *testing.B) {
	for _, n := range []int{1, 120000} {
		config := rangeCostSource(b, n)
		b.Run(fmt.Sprintf("Selector/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := NewHTTPSelector(config); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("Permissions/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, hot, err := RuntimePermissionChanges(config, config); err != nil || !hot {
					b.Fatal(hot, err)
				}
			}
		})
	}
}

func TestRuntimeDocumentRejectsAmbiguousProjections(t *testing.T) {
	for _, invalid := range []string{
		`null`, `[]`, `{} {}`, `{"name":1,"name":2}`, `{"loom_internet_ranges":null}`,
		`{"loom_internet_ranges":[]}`, `{"loom_internet_ranges":{"demo-a":{},"demo-a":{}}}`,
		`{"loom_internet_ranges":{"demo-a":{"rules":[],"rules":[]}}}`, `{"a":1`,
	} {
		if _, err := RuntimeDocument(invalid); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
}

func BenchmarkInternetTargetDispatch(b *testing.B) {
	rules := make([]protocol.InternetRule, 119964)
	for i := range rules {
		rules[i] = protocol.InternetRule(fmt.Sprintf("+.r%06d.example", i))
	}
	table, err := protocol.NewInternetRangeIndex(map[string]protocol.InternetRangeManifest{"demo-service": {Schema: protocol.Schema, Rules: rules}})
	if err != nil {
		b.Fatal(err)
	}
	for _, test := range []struct {
		host    string
		matched bool
	}{
		{"media.r117521.example", true}, {"unmatched.example", false}, {"192.0.2.1", false},
	} {
		b.Run(test.host, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				host, err := protocol.NormalizeInternetTarget(test.host)
				if err != nil {
					b.Fatal(err)
				}
				if _, ok := table.Match(host, 443, func(string) bool { return true }); ok != test.matched {
					b.Fatal("unexpected dispatch")
				}
			}
		})
	}
}

// Inspect the finished configuration with the ordinary JSON decoder, independent
// of the runtime field splitter.
func runtimeRangeTable(source string) (json.RawMessage, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(source), &document); err != nil {
		return nil, err
	}
	return document[runtimeRangeTableKey], nil
}

// A raw range field can grow in bytes. Its rule count must not make a host
// projection allocate one object per rule. Compare both sizes in one process
// so compiler and allocator changes don't impose a fixed timing budget.
func TestRangeProjectionDoesNotAllocatePerRule(t *testing.T) {
	small, large := rangeCostSource(t, 1), rangeCostSource(t, 120000)
	for name, project := range map[string]func(string) error{
		"selector": func(s string) error { _, err := NewHTTPSelector(s); return err },
		"permissions": func(s string) error {
			_, hot, err := RuntimePermissionChanges(s, s)
			if !hot {
				t.Fatal("lost hot update")
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			count := func(s string) float64 {
				return testing.AllocsPerRun(3, func() {
					if err := project(s); err != nil {
						t.Fatal(err)
					}
				})
			}
			base, full := count(small), count(large)
			if full > base+128 {
				t.Fatalf("unexpected allocations as rules grow: %.0f -> %.0f", base, full)
			}
		})
	}
}
