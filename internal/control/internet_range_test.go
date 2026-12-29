package control

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"

	"loom/protocol"
)

func TestInternetRangeBatchRejectsDuplicateWithoutPartialChanges(t *testing.T) {
	fixture := newMaterialFixture(t)
	existing := materialTestService("demo-z-owner")
	original := fixture.sign(t, 0, 1, nil, "demo-create", "service.put", "service", existing.ID, existing)
	ordinary, err := Project(fixture.genesis, nil, []Material{original})
	if err != nil {
		t.Fatal(err)
	}
	empty := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
	owned := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"api.example:443"}}
	distinct := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.demo.example"}}
	addOwned, err := DiffInternetRanges(empty, owned)
	if err != nil {
		t.Fatal(err)
	}
	addDistinct, err := DiffInternetRanges(empty, distinct)
	if err != nil {
		t.Fatal(err)
	}
	newEdit := func(id string, delta InternetRangeDelta) InternetRangeEdit {
		return InternetRangeEdit{
			ServiceID: id, Delta: delta, Metadata: &InternetServiceMetadata{Name: "Demo new"},
			Definition: &InternetRangeDefinition{Additions: delta.Additions, Removals: []protocol.InternetRule{}},
		}
	}
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{
		newEdit("demo-a", addOwned), newEdit("demo-b", addDistinct),
	}}
	digest, err := edits.Digest()
	if err != nil {
		t.Fatal(err)
	}
	proposal := InternetRangeProposal{Schema: 3,
		Position:  InternetRangePosition{NetworkID: ordinary.NetworkID, ControlConfigID: ordinary.ControlConfigID, Sequence: 2, PreviousDigest: endpointByteDigest([]byte("demo-previous"))},
		RequestID: "demo-edit", ChangesDigest: digest, Services: []InternetRangeServiceChange{
			{ServiceID: "demo-a", ReviewedMaterialIDs: []string{}, AfterDigest: addOwned.ResultDigest},
			{ServiceID: "demo-b", ReviewedMaterialIDs: []string{}, AfterDigest: addDistinct.ResultDigest},
		},
	}
	base := map[string]protocol.InternetRangeManifest{existing.ID: owned}
	updated, index, err := applyInternetRangeEdits(proposal, edits, ordinary, base, nil)
	var collision *protocol.InternetRangeConflict
	if updated != nil || index != nil || !errors.As(err, &collision) || collision.OwnerServiceID != existing.ID ||
		collision.RequestedServiceID != "demo-a" || len(base) != 1 {
		t.Fatalf("duplicate claim did not reject the complete batch with original ownership: %v", err)
	}
	release, err := DiffInternetRanges(owned, empty)
	if err != nil {
		t.Fatal(err)
	}
	edits.Services = append(edits.Services, InternetRangeEdit{
		ServiceID: existing.ID, Delta: release,
		Definition: &InternetRangeDefinition{Additions: []protocol.InternetRule{}, Removals: []protocol.InternetRule{}},
	})
	proposal.Services = append(proposal.Services, InternetRangeServiceChange{
		ServiceID: existing.ID, ReviewedMaterialIDs: []string{materialTestID(t, original)},
		BeforeDigest: release.BaseDigest, AfterDigest: release.ResultDigest,
	})
	proposal.ChangesDigest, err = edits.Digest()
	if err != nil {
		t.Fatal(err)
	}
	updated, index, err = applyInternetRangeEdits(proposal, edits, ordinary, base, nil)
	if err != nil || len(updated) != 3 || len(base) != 1 {
		t.Fatalf("explicit release and claim did not apply as one batch: %v", err)
	}
	if match, found := index.Match("api.example", 443, nil); !found || match.ServiceID != "demo-a" {
		t.Fatal("confirmed candidate did not have one owner")
	}
}

func TestInternetRangeManifestContract(t *testing.T) {
	const canonical = `{"rules":["+.example","192.0.2.0/24","api.example:443"],"schema":3}`
	var manifest protocol.InternetRangeManifest
	limits := ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 4, MaxItems: 16}
	if err := DecodeCanonical([]byte(canonical), &manifest, limits); err != nil {
		t.Fatal(err)
	}
	generic, err := newContractCodec().encode(manifest)
	if err != nil || string(generic) != canonical {
		t.Fatalf("range manifest codec differs from schema-3 JSON: %v", err)
	}
	if err := DecodeCanonical([]byte(canonical), &manifest, ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 3, MaxItems: 5}); err == nil {
		t.Fatal("range manifest bypassed the canonical item bound")
	}
	digest, err := InternetRangeDigest(manifest)
	if err != nil || digest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("loom-internet-range-v3\x00"+canonical))) {
		t.Fatalf("manifest digest did not bind canonical bytes: %v", err)
	}
	decoded, err := DecodeInternetRangeContent([]byte(canonical), digest)
	if err != nil || !reflect.DeepEqual(decoded, manifest) {
		t.Fatalf("authenticated range does not round-trip: %v", err)
	}
	if _, err := DecodeInternetRangeContent([]byte(canonical), endpointByteDigest([]byte("different rule content"))); err == nil {
		t.Fatal("range content was accepted under a different digest")
	}
	for _, invalid := range []string{
		`{"schema":3}`,
		`{"rules":null,"schema":3}`,
		`{"rules":["api.example:443","+.example"],"schema":3}`,
		`{"rules":["api.example:443","api.example:443"],"schema":3}`,
		`{"rules":["https://api.example/"],"schema":3}`,
		`{"rules":["192.0.2.9/24"],"schema":3}`,
		`{"rules":["api.example\u003a443"],"schema":3}`,
		`{"rules":["api.example:443",],"schema":3}`,
	} {
		if err := DecodeCanonical([]byte(invalid), &manifest, limits); err == nil {
			t.Errorf("accepted invalid manifest: %s", invalid)
		}
		if _, err := DecodeInternetRangeContent([]byte(invalid), internetRangeContentDigest([]byte(invalid))); err == nil {
			t.Errorf("accepted noncanonical range with a matching byte digest: %s", invalid)
		}
	}
}

func TestVerifiedInternetRangeChecksExactOwnedBytes(t *testing.T) {
	const canonical = `{"rules":["one.example:443"],"schema":3}`
	input := []byte(canonical)
	verified, err := VerifyInternetRangeContent(input, internetRangeContentDigest(input))
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	if err := verified.CheckBytes(iotest.OneByteReader(strings.NewReader(canonical))); err != nil {
		t.Fatal("exact bytes exposed in small reads were rejected", err)
	}
	for _, content := range []string{
		strings.Replace(canonical, "one.example", "two.example", 1),
		canonical[:len(canonical)-1],
		canonical + "\n",
	} {
		if err := verified.CheckBytes(strings.NewReader(content)); !errors.Is(err, errInternetRangeContentMismatch) {
			t.Fatal("changed or incomplete file was not rejected", err)
		}
	}
	readFailure := errors.New("demo read failure")
	reader := io.MultiReader(strings.NewReader(canonical), iotest.ErrReader(readFailure))
	if err := verified.CheckBytes(reader); !errors.Is(err, readFailure) {
		t.Fatal("failure at the file boundary was not propagated", err)
	}
}

func TestInternetRangePresetImportAndManualEdits(t *testing.T) {
	files := fstest.MapFS{
		"geoip/demo.list":     {Data: []byte("192.0.2.0/24\n2001:db8::/32")},
		"geosite/demo.list":   {Data: []byte("+.example\napi.example\nmedia.example\n")},
		"geosite/demo@x.list": {Data: []byte("media.example\n")},
	}
	source := func(name, mode string) InternetRangeSource {
		return InternetRangeSource{Path: name, Mode: mode, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(files[name].Data))}
	}
	definition := InternetRangeDefinition{
		Preset: &InternetRangePreset{Revision: strings.Repeat("a", 40), Sources: []InternetRangeSource{
			source("geoip/demo.list", "include"),
			source("geosite/demo.list", "include"),
			source("geosite/demo@x.list", "exclude"),
		}},
		Additions: []protocol.InternetRule{"api.example:443"},
		Removals:  []protocol.InternetRule{"api.example"},
	}
	want := []protocol.InternetRule{"+.example", "192.0.2.0/24", "2001:db8::/32", "api.example:443"}
	got, err := CompileInternetRange(definition, files)
	if err != nil || !reflect.DeepEqual(got.Rules, want) {
		t.Fatalf("CompileInternetRange: %+v, %v", got, err)
	}
	index, err := protocol.NewInternetRangeIndex(map[string]protocol.InternetRangeManifest{"demo-service": got})
	if err != nil {
		t.Fatal(err)
	}
	if fallback, ok := index.Match("api.example", 8443, nil); !ok || fallback.Rule != "+.example" {
		t.Fatal("removing an exact key also removed the independently applicable parent")
	}
	files["geosite/demo.list"].Data = []byte("+.different.example")
	if invalid, err := CompileInternetRange(definition, files); err == nil || invalid.Rules != nil {
		t.Fatal("digest mismatch returned a partial manifest")
	}
	files["geosite/demo.list"].Data = []byte("regexp:demo")
	definition.Preset.Sources[1] = source("geosite/demo.list", "include")
	if invalid, err := CompileInternetRange(definition, files); err == nil || invalid.Rules != nil {
		t.Fatal("unsupported rule returned a partial manifest")
	}
}

func TestManualInternetRangeCompilation(t *testing.T) {
	check := func(n int) float64 {
		t.Helper()
		definition := InternetRangeDefinition{
			Additions: demoRangeWriteRules(n),
			Removals:  []protocol.InternetRule{"unused.example"},
		}
		var got protocol.InternetRangeManifest
		allocs := testing.AllocsPerRun(3, func() {
			var err error
			got, err = CompileInternetRange(definition, nil)
			if err != nil {
				t.Fatal(err)
			}
		})
		if got.Schema != 3 || !reflect.DeepEqual(got.Rules, definition.Additions) {
			t.Fatal("manual range changed the canonical rules")
		}
		if n > 0 {
			definition.Additions[0] = "other.example"
			if got.Rules[0] == definition.Additions[0] {
				t.Fatal("manifest retained a mutable input slice")
			}
		}
		return allocs
	}
	check(0)
	if small, large := check(2), check(4096); large > small+1 {
		t.Fatalf("manual range compilation allocations grew with the rule count: %g -> %g", small, large)
	}
	for _, rules := range [][]protocol.InternetRule{
		nil, {"invalid.EXAMPLE"}, {"b.example", "a.example"}, {"a.example", "a.example"}, {"unused.example"},
	} {
		definition := InternetRangeDefinition{Additions: rules, Removals: []protocol.InternetRule{"unused.example"}}
		if got, err := CompileInternetRange(definition, nil); err == nil || got.Rules != nil {
			t.Fatal("invalid manual edits returned a manifest")
		}
	}
}

func BenchmarkCompileManualInternetRange120K(b *testing.B) {
	definition := InternetRangeDefinition{Additions: demoRangeWriteRules(120000), Removals: []protocol.InternetRule{}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := CompileInternetRange(definition, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestInternetRangeDeltaRequiresAnAuthenticatedBaseAndResult(t *testing.T) {
	base := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.example", "api.example:443"}}
	next := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.example", "api.example:8443"}}
	delta, err := DiffInternetRanges(base, next)
	if err != nil {
		t.Fatal(err)
	}
	nextDigest, err := InternetRangeDigest(next)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ApplyInternetRangeDelta(base, delta, nextDigest)
	if err != nil || !reflect.DeepEqual(result, next) {
		t.Fatalf("delta did not reconstruct verified rules: %+v, %v", result, err)
	}
	wrongBase := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
	if _, err := ApplyInternetRangeDelta(wrongBase, delta, nextDigest); err == nil {
		t.Fatal("delta accepted a missing baseline")
	}
	if _, err := ApplyInternetRangeDelta(base, delta, delta.BaseDigest); err == nil {
		t.Fatal("delta replaced the digest expected by the signed View")
	}
	delta.Additions = []protocol.InternetRule{"api.example:8080"}
	if result, err := ApplyInternetRangeDelta(base, delta, nextDigest); err == nil || result.Rules != nil {
		t.Fatal("changed delta returned an unverified partial result")
	}
}

func TestInternetRangeExitModeAndMigrationEquivalence(t *testing.T) {
	services := map[string]Service{"demo-service": materialTestService("demo-service")}
	manifests := map[string]protocol.InternetRangeManifest{
		"demo-service": {Schema: 3, Rules: []protocol.InternetRule{"+.example"}},
		"demo-default": {Schema: 3, Rules: []protocol.InternetRule{}},
	}
	auto := materialTestPolicy("demo-auto", "demo-service")
	auto.ExitScope = &PolicyScope{Mode: "only", NodeIDs: []string{"demo-a", "demo-b"}}
	auto.LocalEgressDevices = new([]string{"demo-a"})
	fixed := fixedMigrationPolicy(auto, "demo-a")
	fixed.ID = "demo-fixed"
	restricted := fixedMigrationPolicy(auto, "demo-b")
	restricted.ID = "demo-other"
	restricted.EntryScope = PolicyScope{Mode: "only", NodeIDs: []string{"demo-b"}}
	single := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"api.example:443"}}
	if auto.ValidateForInternetRange(single) != nil || auto.ValidateForInternetRange(manifests["demo-default"]) == nil ||
		fixed.ValidateForInternetRange(manifests["demo-service"]) != nil || fixed.ValidateForInternetRange(protocol.InternetRangeManifest{}) == nil {
		t.Fatal("Policy mode was inferred from anything other than explicit exit permissions and verified range shape")
	}
	var preview InternetRangeMigrationPreview
	if err := preview.mapPolicies([]NetworkPolicy{auto, fixed, restricted}, services, manifests, "demo-default", map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if !preview.Policies[0].RequiresChoice || len(preview.Policies[0].Alternatives) != 3 {
		t.Fatal("multi-exit access did not split into its allowed fixed alternatives")
	}
	if first := preview.Policies[0].Alternatives[0]; first.FinalExit != "demo-a" || first.ScopePolicyID != fixed.ID {
		t.Fatal("equivalent fixed Policy was replaced")
	}
	if second := preview.Policies[0].Alternatives[1]; second.FinalExit != "demo-b" || second.ScopePolicyID == restricted.ID {
		t.Fatal("different entry limit was treated as an equivalent grant")
	}
	for _, policy := range preview.AddedPolicies {
		name := "Direct"
		if !policy.permitsDirect() {
			name = "Fixed exit · " + policy.ExitScope.NodeIDs[0]
		}
		key, err := migrationPolicyKey(policy)
		if err != nil || policy.Name != name || policy.ID != "internet-fixed-"+strings.TrimPrefix(key, "sha256:") {
			t.Fatal("generated Policy did not describe its fixed exit or changed its rule-based ID")
		}
		if policy.permitsLocalEgress("demo-b") || policy.permitsLocalEgress("demo-a") && !policy.ExitScope.Allows("demo-a") {
			t.Fatal("split or fallback Policy widened the device-bound local egress")
		}
	}
	grant, changed := preview.mapGrant("demo-device", []string{"demo-lan"})
	if changed || !reflect.DeepEqual(grant.PolicyIDs, []string{"demo-lan"}) {
		t.Fatal("a device without the original internet assignment got a new grant")
	}
}

func TestVerifiedRangeTableMatchesNativeCanonicalJSON(t *testing.T) {
	manifest := protocol.InternetRangeManifest{Schema: protocol.Schema, Rules: []protocol.InternetRule{"+.demo.example", "192.0.2.0/24"}}
	body, err := CanonicalEncode(manifest)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := InternetRangeDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	value, err := VerifyInternetRangeContent(body, digest)
	if err != nil {
		t.Fatal(err)
	}
	content := map[string]VerifiedInternetRange{digest: value}
	var view DeviceView
	if absent, err := verifiedRangeTable(view, content, nil); err != nil || absent != nil {
		t.Fatal("absent table was added", err)
	}
	refs := []InternetRangeReference{}
	view.InternetRanges = &refs
	if empty, err := verifiedRangeTable(view, content, nil); err != nil || string(empty) != "{}" {
		t.Fatal("explicit empty table was lost", err)
	}
	want := make(map[string]protocol.InternetRangeManifest)
	// Native map keys retain UTF-8 order and JSON HTML escaping.
	for _, id := range []string{"demo-\"<&", "demo-\ue000", "demo-\U00010000"} {
		view.Services = append(view.Services, Service{ID: id, Kind: "internet"})
		refs = append(refs, InternetRangeReference{ServiceID: id, Digest: digest})
		want[id] = manifest
	}
	if err := CheckInternetRangePolicies(view, content); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	table, err := verifiedRangeTable(view, content, nil)
	if err != nil || string(table) != string(canonical) || refs[1].ServiceID != "demo-\ue000" {
		t.Fatal("native order, shared digest, quoting or signed order changed", err)
	}
	shared, err := verifiedRangeTable(view, content, table)
	if err != nil || len(shared) == 0 || &shared[0] != &table[0] {
		t.Fatal("matching table was rebuilt", err)
	}
	for _, old := range [][]byte{table[:len(table)-1], append([]byte(string(table)), '!'), []byte(strings.Replace(string(table), "demo-", "demo_", 1))} {
		before := string(old)
		next, err := verifiedRangeTable(view, content, old)
		if err != nil || string(next) != string(canonical) || string(old) != before {
			t.Fatal("different table was reused or mutated", err)
		}
	}
	table[0] = '!'
	recreated, err := verifiedRangeTable(view, content, table)
	if err != nil || string(recreated) != string(canonical) {
		t.Fatal("rendered bytes were retained", err)
	}
}
