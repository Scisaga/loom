package clientadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"loom/internal/control"
)

// Exercise the normal selector, including the final independent GET. No
// sockets, real resources or generated credentials enter this comparison.
func rangeApplicationSelector(t testing.TB, source string, table *receiverReadback, reads, puts *int, stale bool) *HTTPSelector {
	t.Helper()
	selector, err := NewHTTPSelector(source)
	if err != nil {
		t.Fatal(err)
	}
	permissions, err := RuntimePermissionProjections(source)
	if err != nil || len(permissions) != 1 {
		t.Fatal("invalid access fixture", err)
	}
	hash, err := permissionProjectionHash(permissions[0].Projection)
	if err != nil {
		t.Fatal(err)
	}
	selector.client.Transport = forwardTestTransport(func(req *http.Request) (*http.Response, error) {
		var response any
		switch req.URL.Path {
		case "/loom/access/access":
			if req.Method != http.MethodGet {
				t.Fatal("unexpected permission write")
			}
			response = receiverReadback{Revision: "demo-access", ConfigHash: hash}
		case runtimeRangeTablePath:
			if req.Method == http.MethodPut {
				*puts++
				var write struct {
					Revision string          `json:"expected_revision"`
					Ranges   json.RawMessage `json:"ranges"`
				}
				if json.NewDecoder(req.Body).Decode(&write) != nil || write.Revision != table.Revision {
					t.Fatal("wrong range CAS base")
				}
				*table = receiverReadback{Revision: "demo-updated", ConfigHash: control.ReleaseDigest(write.Ranges)}
				response = *table
			} else {
				*reads++
				response = *table
				if stale && *reads == 2 {
					response = receiverReadback{Revision: "demo-late", ConfigHash: "demo-stale"}
				}
			}
		case "/loom/resources":
			response = resourceReadback{Revision: "demo-resource", AuthorizationRevisions: map[string]string{"access": "demo-access"}, Outbounds: map[string]string{}, DescribedOutbounds: map[string]string{}, Forwarding: map[string]string{}}
		default:
			t.Fatal("unexpected selector request")
		}
		body, err := json.Marshal(response)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	return selector
}

func rangeApplicationState(t testing.TB, source string) receiverReadback {
	t.Helper()
	table, err := runtimeRangeTable(source)
	if err != nil || table == nil {
		t.Fatal("missing range fixture", err)
	}
	value := jsontext.Value(table)
	if err := value.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	return receiverReadback{Revision: "demo-initial", ConfigHash: control.ReleaseDigest(value)}
}

func TestRangeApplicationConfirmsCurrentContent(t *testing.T) {
	before := rangeCostSource(t, 3)
	running := strings.Replace(before, `"final":"reject"`, `"final":"reject","auto_detect_interface":true`, 1)
	for _, tc := range []struct {
		name   string
		after  string
		stale  bool
		writes int
	}{
		{"resource", strings.Replace(before, "demo-credential", "demo-next", 1), false, 0},
		{"rules", rangeCostSource(t, 4), false, 1},
		{"superseded", rangeCostSource(t, 4), true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := rangeApplicationState(t, before)
			table.Revision = `demo-"revision\&`
			reads, puts := 0, 0
			selector := rangeApplicationSelector(t, before, &table, &reads, &puts, tc.stale)
			got, err := selector.ApplyRuntimeAuthorization(context.Background(), before, tc.after, running)
			if reads != 2 || puts != tc.writes || table.ConfigHash != rangeApplicationState(t, tc.after).ConfigHash {
				t.Fatal("range confirmation changed", reads, puts, err)
			}
			if tc.stale {
				if !errors.Is(err, ErrSelectionSuperseded) || got.PermissionCurrent || got.Config != running {
					t.Fatal("accepted superseded range table", err)
				}
				return
			}
			if err != nil || !got.Supported || !got.PermissionCurrent || got.ResourcesReady || !strings.Contains(got.Config, `"auto_detect_interface":true`) {
				t.Fatal("lost host boundary or false application", err)
			}
			if rangeApplicationState(t, got.Config).ConfigHash != table.ConfigHash || strings.Contains(tc.after, "demo-next") != strings.Contains(got.Config, "demo-next") {
				t.Fatal("incorrect prepared content")
			}
		})
	}
}

func BenchmarkRangeApplication(b *testing.B) {
	for _, n := range []int{3, 119964} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			before := rangeCostSource(b, n)
			after := strings.Replace(before, "demo-credential", "demo-next", 1)
			table := rangeApplicationState(b, before)
			reads, puts := 0, 0
			selector := rangeApplicationSelector(b, before, &table, &reads, &puts, false)
			b.ReportAllocs()
			for b.Loop() {
				got, err := selector.ApplyRuntimeAuthorization(context.Background(), before, after, before)
				if err != nil || !got.PermissionCurrent || got.ResourcesReady || puts != 0 {
					b.Fatal("bad application", err)
				}
			}
		})
	}
}

func TestRangeApplicationRejectsDifferentFacilitiesBeforeIO(t *testing.T) {
	before := rangeCostSource(t, 3)
	other := strings.Replace(before, "demo-service", "demo-other", 1)
	duplicate := strings.Replace(before, `"rules":`, `"rules":[],"rules":`, 1)
	for _, pair := range [][2]string{{other, before}, {before, other}, {duplicate, before}, {before, duplicate}} {
		// Any request would require an initialized client. Reject the incompatible
		// or ambiguous input before any of the native permissions can be written.
		selector := new(HTTPSelector)
		got, err := selector.ApplyRuntimeAuthorization(context.Background(), before, pair[0], pair[1])
		if got.Supported || got.PermissionCurrent || got.Config != pair[1] || (err == nil && (pair[0] == duplicate || pair[1] == duplicate)) {
			t.Fatal("ambiguous or incompatible table accepted", err)
		}
	}
}

func TestRuntimeRangeFieldPreservesExactValue(t *testing.T) {
	const table = `{ "demo-service": { "rules" : [ "+.demo.example" ], "schema":3 } }`
	source := `  { "a" : "中文", "loom_internet_\u0072anges" : ` + table + `  , "b": [1,2] }  `
	host, got, err := splitRuntimeRanges(source)
	if err != nil || string(got) != table || cap(got) != len(got) || host != `{"a":"中文","b":[1,2]}` {
		t.Fatal("runtime field boundaries shifted", err)
	}
	if _, err := withRuntimeRangeTable(source, got); err == nil {
		t.Fatal("host supplied a second table")
	}
}

func runtimeConfigFromTestDocument(config string) (*RuntimeConfig, error) {
	host, table, err := splitRuntimeRanges(config)
	if err != nil {
		return nil, err
	}
	return runtimeConfig(host, table)
}

func TestRuntimeConfigKeepsRulesOutOfHostAndConfirmsBeforeUse(t *testing.T) {
	before := rangeCostSource(t, 3)
	after := rangeCostSource(t, 4)
	prior, err := runtimeConfigFromTestDocument(before)
	if err != nil {
		t.Fatal(err)
	}
	target, err := runtimeConfigFromTestDocument(after)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*RuntimeConfig{prior, target} {
		if strings.Contains(v.Host(), runtimeRangeTableKey) || strings.Contains(v.Host(), "r000000.example") {
			t.Fatal("rules escaped to the host")
		}
		full, err := v.NativeResourceBase()
		if err != nil || rangeApplicationState(t, full).ConfigHash != v.expected {
			t.Fatal("native startup lost its table", err)
		}
	}
	if _, err := NewHostSelector(after); err == nil {
		t.Fatal("selector accepted another table from the host")
	}
	other, err := runtimeConfigFromTestDocument(strings.Replace(after, "demo-service", "demo-other", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.Apply(context.Background(), prior, prior.Host()); err != nil || got.Supported {
		t.Fatal("different service reused the instance", err)
	}
	table := rangeApplicationState(t, before)
	reads, puts := 0, 0
	selector := rangeApplicationSelector(t, before, &table, &reads, &puts, false)
	next, ok, err := prepareRuntimeHost(prior, target, prior.Host())
	if err != nil || !ok {
		t.Fatal("cannot retain host", err)
	}
	got, err := target.applyAuthorization(context.Background(), selector, prior.Host(), next)
	if err != nil || !got.PermissionCurrent || got.ResourcesReady || got.Config != target.Host() || reads != 2 || puts != 1 {
		t.Fatal("incomplete application", err, reads, puts)
	}
	if err := target.Confirm(context.Background(), selector, got.Config); err != nil {
		t.Fatal(err)
	}
	if err := prior.Confirm(context.Background(), selector, got.Config); !errors.Is(err, ErrSelectionSuperseded) || reads != 4 || puts != 1 {
		t.Fatal("old input qualified current table", err, reads, puts)
	}
}

func TestRuntimeConfigSharesOnlyIdenticalRangeBytes(t *testing.T) {
	original := jsontext.Value(`{"demo-a":{"rules":["one.example"],"schema":3}}`)
	before := runtimeWithCanonicalTable("demo-initial", original, nil)
	if before.expected != control.ReleaseDigest(original) {
		t.Fatal("wrong original table digest")
	}
	after := runtimeWithCanonicalTable("demo-changed", original.Clone(), before)
	if after == before || after.Host() != "demo-changed" || after.expected != before.expected || &after.ranges[0] != &before.ranges[0] {
		t.Fatal("resource-only render did not retain exactly the immutable table")
	}
	for _, changed := range []jsontext.Value{
		nil,
		jsontext.Value(`{}`),
		jsontext.Value(`{"demo-a":{"rules":["two.example"],"schema":3}}`),
		jsontext.Value(`{"demo-b":{"rules":["one.example"],"schema":3}}`),
	} {
		next := runtimeWithCanonicalTable("demo-next", changed, after)
		want := ""
		if changed != nil {
			want = control.ReleaseDigest(changed)
		}
		if next.expected != want || !bytes.Equal(next.ranges, changed) || next.expected == before.expected {
			t.Fatal("changed content or Service binding reused the previous table")
		}
	}
}

func TestNativeRangeDigestUsesActualProcessKeyEncoding(t *testing.T) {
	for _, ids := range [][]string{{"demo-a&b"}, {"demo-<>", "demo-\u2028next", "demo-\u2029next"}, {"demo-\U00010000", "demo-\ue000"}} {
		table := map[string]map[string]any{}
		for _, id := range ids {
			table[id] = map[string]any{"schema": 3, "rules": []string{"demo.example"}}
		}
		native, err := json.Marshal(table)
		if err != nil {
			t.Fatal(err)
		}
		// Force alternate escaping and key order on the input side.
		input := jsontext.Value(bytes.Clone(native))
		if err := input.Canonicalize(); err != nil {
			t.Fatal(err)
		}
		got, digest, err := nativeRangeDigest(json.RawMessage(input))
		if err != nil || !bytes.Equal(got, native) || digest != control.ReleaseDigest(native) {
			t.Fatal("native table hash mismatch", err)
		}
	}
	if _, _, err := nativeRangeDigest(json.RawMessage(`{"demo-&":{},"demo-\u0026":{}}`)); err == nil {
		t.Fatal("duplicate decoded Service ID lost in native digest conversion")
	}
}

func TestNativeRangeServicesCompareDecodedKeysOnly(t *testing.T) {
	const a = `{"demo-&":{"rules":["one.example"]},"demo-b":{}}`
	for _, tc := range []struct {
		b    string
		same bool
	}{
		{`{"demo-b":{},"demo-\u0026":{"rules":["two.example"]}}`, true},
		{`{"demo-c":{},"demo-&":{}}`, false},
		{`{"demo-b":{}}`, false},
		{`{"demo-b":{},"demo-&":{},"demo-\u0026":{}}`, false},
		{`{"demo-b":{},"demo-&":{"rules":[],"rules":[]}}`, false},
		{a + `{}`, false},
		{`null`, false},
	} {
		if sameNativeRangeServices([]byte(a), []byte(tc.b)) != tc.same || sameNativeRangeServices([]byte(tc.b), []byte(a)) != tc.same {
			t.Fatalf("incorrect service comparison for %s", tc.b)
		}
	}
	if !sameNativeRangeServices(nil, nil) || sameNativeRangeServices(nil, []byte(`{}`)) {
		t.Fatal("absent table confused with an empty table")
	}
}
