package control

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"loom/protocol"
)

func rangeDeliveryFixture(t testing.TB, service string, base, next protocol.InternetRangeManifest) (func() []byte, []byte) {
	t.Helper()
	root := t.TempDir()
	original, err := encodeInternetRangeManifest(base)
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodeInternetRangeManifest(next)
	if err != nil {
		t.Fatal(err)
	}
	request := DeviceInternetRangeRequest{
		Schema: 3, ServiceID: "demo-service",
		Digest: internetRangeContentDigest(body), BaseDigest: internetRangeContentDigest(original),
	}
	path, err := rangeOriginalPath(root, "manifests", request.BaseDigest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	change := InternetRangeServiceChange{ServiceID: service, AfterDigest: request.BaseDigest}
	proposal := InternetRangeProposal{Services: []InternetRangeServiceChange{change}}
	ranges := confirmedInternetRanges{proof: []InternetRangeCertificate{{Proposal: proposal}}}
	return func() []byte { return ranges.smallerDelta(root, request, next, len(body)) }, body
}

func TestRangeDeliverySkipsOversizedDeltas(t *testing.T) {
	tiny := protocol.InternetRangeManifest{Schema: 3, Rules: demoRangeWriteRules(2)}
	large := protocol.InternetRangeManifest{Schema: 3, Rules: demoRangeWriteRules(4096)}
	for _, pair := range [][2]protocol.InternetRangeManifest{{tiny, large}, {large, tiny}, {tiny, tiny}, {emptyInternetRangeManifest(), large}} {
		respond, _ := rangeDeliveryFixture(t, "demo-service", pair[0], pair[1])
		if respond() != nil {
			t.Fatal("expected the full body when a delta cannot be shorter")
		}
	}
	// Shrinking to a tiny result must not even open the previous table.
	shrink, _ := rangeDeliveryFixture(t, "demo-service", large, tiny)
	if got := testing.AllocsPerRun(5, func() { shrink() }); got != 0 {
		t.Fatalf("unnecessary work for a tiny reply: %v allocations", got)
	}
	// A useful delta must keep its exact schema, independent of this shortcut.
	next := protocol.InternetRangeManifest{Schema: 3, Rules: demoRangeWriteRules(4097)}
	reply, body := rangeDeliveryFixture(t, "demo-service", large, next)
	// Even an otherwise valid original on disk cannot act as a base
	// for another service. Removed rules would disclose its history.
	foreign, _ := rangeDeliveryFixture(t, "demo-other", next, large)
	if foreign() != nil {
		t.Fatal("returned a delta against another service's base")
	}
	change, err := DiffInternetRanges(large, next)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := CanonicalEncode(change)
	if err != nil || len(expected) >= len(body) || !bytes.Equal(reply(), expected) {
		t.Fatal("lost the canonical one-rule delta", err)
	}
}

func BenchmarkRangeDelivery120K(b *testing.B) {
	small := protocol.InternetRangeManifest{Schema: 3, Rules: demoRangeWriteRules(2)}
	large := protocol.InternetRangeManifest{Schema: 3, Rules: demoRangeWriteRules(120000)}
	for _, tc := range []struct {
		name       string
		base, next protocol.InternetRangeManifest
	}{
		{"grow", small, large},
		{"shrink", large, small},
		{"one", large, protocol.InternetRangeManifest{Schema: 3, Rules: large.Rules[:119999]}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			respond, _ := rangeDeliveryFixture(b, "demo-service", tc.base, tc.next)
			b.ReportAllocs()
			for b.Loop() {
				respond()
			}
		})
	}
}
