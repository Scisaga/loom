package control

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"loom/protocol"
)

func rangeWriteFixture(t testing.TB, rules []protocol.InternetRule) InternetRangeOperation {
	t.Helper()
	delta, err := DiffInternetRanges(emptyInternetRangeManifest(), protocol.InternetRangeManifest{Schema: 3, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{{
		ServiceID: "demo-service", Delta: delta, Metadata: &InternetServiceMetadata{Name: "Demo \"name\""},
		Definition: &InternetRangeDefinition{Additions: rules, Removals: []protocol.InternetRule{}},
	}}}
	digest, err := edits.Digest()
	if err != nil {
		t.Fatal(err)
	}
	proposal := InternetRangeProposal{
		Schema: 3, RequestID: "demo-write", ChangesDigest: digest,
		Position: InternetRangePosition{NetworkID: "demo-network", ControlConfigID: endpointByteDigest([]byte("demo-control")), Sequence: 1, PreviousDigest: emptyInternetRangeDigest},
		Services: []InternetRangeServiceChange{{ServiceID: "demo-service", ReviewedMaterialIDs: []string{}, AfterDigest: delta.ResultDigest}},
	}
	return InternetRangeOperation{Schema: 3, Operation: "internet_range.put",
		Payload: InternetRangeSubmission{Value: InternetRangeValue{Edits: edits, Proposal: proposal}}}
}

func TestRangeWriteCanonicalBytesAndRevalidation(t *testing.T) {
	op := rangeWriteFixture(t, []protocol.InternetRule{"+.demo.example", "192.0.2.0/24", "[2001:db8::1]:443", "demo.example:443"})
	op.Payload.Sources = map[string]string{"demo": "demo"}
	tree, err := contractJSONValue(reflect.ValueOf(op))
	if err != nil {
		t.Fatal(err)
	}
	body, err := CanonicalEncode(op)
	if err != nil || !bytes.Equal(body, appendContractJSON(nil, tree)) {
		t.Fatalf("range write differs from generic canonical encoding: %v", err)
	}
	limits := ContractDecodeLimits{MaxBytes: len(body), MaxItems: 256, MaxDepth: 12}
	var got InternetRangeOperation
	if err := DecodeCanonical(body, &got, limits); err != nil || !reflect.DeepEqual(got, op) {
		t.Fatalf("range write did not round trip: %v", err)
	}
	for _, replacement := range []string{"demo.invalid", "DEMO.example", "demo\\u002eexample", "demo\",\""} {
		bad := bytes.Replace(body, []byte("demo.example"), []byte(replacement), 1)
		limits.MaxBytes = len(bad)
		if err := DecodeCanonical(bad, &got, limits); err == nil || !reflect.DeepEqual(got, op) {
			t.Errorf("accepted %q or changed output on failure", replacement)
		}
	}
	clear(body)
	if !reflect.DeepEqual(got, op) {
		t.Fatal("decoded rules retained caller bytes")
	}
	for _, invalid := range []map[string]string{{}, {"démo": "demo"}, {"demo": "\xff"}} {
		got.Payload.Sources = invalid
		if _, err := CanonicalEncode(got); err == nil {
			t.Fatal("invalid source outside the edits digest was accepted")
		}
	}
	got.Payload.Sources = nil
	edit := &got.Payload.Value.Edits.Services[0]
	edit.Definition.Additions[0] = "+.other.example"
	if _, err := CanonicalEncode(got); err == nil {
		t.Fatal("reused digest after a valid rule changed")
	}
	edit.Definition.Additions[0] = "+.DEMO.example"
	if _, err := got.Payload.Value.Edits.Digest(); err == nil {
		t.Fatal("digested an invalid definition")
	}
	edit.Definition.Additions[0] = "+.demo.example"
	edit.Delta.Removals = nil
	if _, err := got.Payload.Value.Edits.Digest(); err == nil {
		t.Fatal("digested an implicit rule set")
	}
}

func TestRangeRuleArrayBoundsAndAllocations(t *testing.T) {
	type batch struct {
		Rules []protocol.InternetRule `json:"rules"`
	}
	check := func(count int) float64 {
		original := batch{Rules: demoRangeWriteRules(count)}
		body, err := CanonicalEncode(original)
		if err != nil {
			t.Fatal(err)
		}
		limits := ContractDecodeLimits{MaxBytes: len(body), MaxDepth: 3, MaxItems: count + 2}
		var decoded batch
		allocs := testing.AllocsPerRun(3, func() {
			if err := DecodeCanonical(body, &decoded, limits); err != nil {
				t.Fatal(err)
			}
		})
		if !reflect.DeepEqual(decoded, original) {
			t.Fatal("rule array changed")
		}
		for _, tooSmall := range []ContractDecodeLimits{{len(body) - 1, 3, count + 2}, {len(body), 2, count + 2}, {len(body), 3, count + 1}} {
			if err := DecodeCanonical(body, &decoded, tooSmall); err == nil {
				t.Fatal("accepted a rule list above the entry-point bound")
			}
		}
		return allocs
	}
	if small, large := check(2), check(4096); large > small+10 {
		t.Fatalf("allocations grow per decoded rule: %g -> %g", small, large)
	}
}

func demoRangeWriteRules(n int) []protocol.InternetRule {
	rules := make([]protocol.InternetRule, n)
	for i := range rules {
		rules[i] = protocol.InternetRule(fmt.Sprintf("+.r%06d.example", i))
	}
	return rules
}

func BenchmarkRangeWrite120K(b *testing.B) {
	op := rangeWriteFixture(b, demoRangeWriteRules(120000))
	body, err := CanonicalEncode(op)
	if err != nil {
		b.Fatal(err)
	}
	limits := ContractDecodeLimits{MaxBytes: len(body), MaxDepth: 64, MaxItems: 1 << 20}
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		var got InternetRangeOperation
		if err := DecodeCanonical(body, &got, limits); err != nil {
			b.Fatal(err)
		}
	}
}
