package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"loom/protocol"
)

func TestInternetRangeVotingReusesOnlyVerifiedOriginals(t *testing.T) {
	fixture := newMaterialFixtureWithMembers(t, "a")
	authorities, configs := materialAuthorities(t, fixture)
	writer := authorities[0]
	runtime := &Runtime{Authority: writer, Config: configs[0]}
	service := Service{ID: "demo-service", Kind: "internet", Name: "Demo"}
	create := Operation{Schema: 3, RequestID: "demo-create", TargetKind: "service", TargetID: service.ID,
		Operation: "service.put", Dependencies: []string{}, Payload: service}
	ordinary, err := writer.Submit(t.Context(), create, configs[0])
	if err != nil {
		t.Fatal(err)
	}
	source := []byte("+.demo-range.example\n")
	sourceID := endpointByteDigest(source)
	preset := &InternetRangePreset{Revision: initialMetaCubeXRevision, Sources: []InternetRangeSource{
		{Path: "geosite/demo.list", Mode: "include", Digest: sourceID},
	}}
	commit := func(request string, additions []protocol.InternetRule, metadata *InternetServiceMetadata) {
		t.Helper()
		target, _ := writer.Snapshot().CurrentTarget("service", service.ID)
		before, exists := writer.internetRanges.byService[service.ID]
		if !exists {
			before = emptyInternetRangeManifest()
		}
		rules := append([]protocol.InternetRule{"+.demo-range.example"}, additions...)
		delta, err := DiffInternetRanges(before, protocol.InternetRangeManifest{Schema: 3, Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{{ServiceID: service.ID, Delta: delta,
			Metadata: metadata, Definition: &InternetRangeDefinition{
				Preset: preset, Additions: additions, Removals: []protocol.InternetRule{}},
		}}}
		digest, err := edits.Digest()
		if err != nil {
			t.Fatal(err)
		}
		proposal := InternetRangeProposal{Schema: 3, Position: writer.rangePositionLocked(), RequestID: request,
			ChangesDigest: digest, Services: []InternetRangeServiceChange{{ServiceID: service.ID, ReviewedMaterialIDs: target.MaterialIDs,
				BeforeDigest: delta.BaseDigest, AfterDigest: delta.ResultDigest}}}
		_, err = runtime.ChangeInternetRange(t.Context(), InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits},
			Sources: map[string]string{sourceID: base64.StdEncoding.EncodeToString(source)}}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	commit("demo-first", []protocol.InternetRule{}, &InternetServiceMetadata{Name: "Demo first"})
	reader, err := OpenAuthority(writer.root)
	if err != nil {
		t.Fatal(err)
	}
	prepare := func() error {
		_, err := reader.rangePrepare(t.Context(), internetRangePrepare{Position: writer.rangePositionLocked(),
			Round: ControlRound{Counter: 1, ProposerControlID: configs[0].ControlID}}, configs[0])
		return err
	}
	prefix, revision := reader.internetRanges, reader.deviceConfigRevision
	if err := prepare(); err != nil || reader.internetRanges.index != prefix.index || reader.deviceConfigRevision != revision {
		t.Fatal("unchanged ballots must reuse the verified range projection", err)
	}
	other := Service{ID: "demo-other", Kind: "internet", Name: "Demo other"}
	create.TargetID, create.RequestID, create.Payload = other.ID, "demo-other-create", other
	if _, err := reader.Submit(t.Context(), create, configs[0]); err != nil || reader.internetRanges.index != prefix.index {
		t.Fatal("an unrelated ordinary fact rebuilt the verified rules", err)
	}
	commit("demo-next", []protocol.InternetRule{"demo-next.example"}, nil)
	if err := prepare(); err != nil {
		t.Fatal("another process's confirmed suffix was not incorporated", err)
	}
	cold, err := OpenAuthority(writer.root)
	if err != nil || !reflect.DeepEqual(reader.Snapshot(), cold.Snapshot()) || len(prefix.metadata) != 1 || len(prefix.proof) != 1 ||
		len(prefix.originals) != 3 || len(reader.internetRanges.proof) != 2 {
		t.Fatal("extending a verified prefix mutated an earlier snapshot or diverged from cold replay", err)
	}
	// Deliver the same certificate after its reviewed Service has been renamed
	// on another receiver. The late ordinary value survives the historical review.
	replicas, replicaConfigs := materialAuthorities(t, fixture)
	replica := replicas[0]
	initial, err := writer.Material(ordinary.MaterialID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replica.PutMaterial(initial); err != nil {
		t.Fatal(err)
	}
	deliver := func(position U64) {
		t.Helper()
		original, err := writer.rangeConfirmationAt(position)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := replica.confirmInternetRange(t.Context(), original); err != nil {
			t.Fatal(err)
		}
	}
	deliver(1)
	target, _ := replica.Snapshot().CurrentTarget("service", service.ID)
	service.Name = "Demo late name"
	rename := Operation{Schema: 3, RequestID: "demo-late-name", TargetKind: "service", TargetID: service.ID,
		Operation: "service.put", Dependencies: target.MaterialIDs, Payload: service}
	if _, err := replica.Submit(t.Context(), rename, replicaConfigs[0]); err != nil {
		t.Fatal(err)
	}
	deliver(2)
	if replica.Snapshot().NetworkIntent.Services[0].Name != service.Name || replica.internetRanges.frontier != cold.internetRanges.frontier {
		t.Fatal("historical range confirmation overwrote a later ordinary branch")
	}
	first := reader.internetRanges.proof[0]
	valueDigest, _ := first.Proposal.Digest()
	valuePath, _ := rangeOriginalPath(reader.root, "values", valueDigest)
	sourcePath, _ := rangeOriginalPath(reader.root, "sources", sourceID)
	ordinaryPath, _ := reader.materialPath(ordinary.MaterialID)
	confirmed := filepath.Join(reader.root, "internet-ranges", "confirmed")
	for _, path := range []string{valuePath, sourcePath, filepath.Join(confirmed, rangeCertificateName(1)), ordinaryPath, filepath.Join(confirmed, rangeCertificateName(2))} {
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if path == ordinaryPath || path == filepath.Join(confirmed, rangeCertificateName(2)) {
			err = os.Remove(path)
		} else {
			changed := bytes.Clone(original)
			changed[0] ^= 1
			err = os.WriteFile(path, changed, 0600)
		}
		if err != nil || prepare() == nil || reader.blocked == nil || reader.internetRanges.frontier != cold.internetRanges.frontier {
			t.Fatal("a ballot escaped original verification or discarded its authenticated frontier", path, err)
		}
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		if err := prepare(); err != nil {
			t.Fatal("restoring the exact original did not recover", err)
		}
	}
	fork := fixture.sign(t, 0, 1, nil, "demo-fork", "service.put", "service", other.ID, other)
	body, id, err := EncodeMaterial(fork)
	if err != nil {
		t.Fatal(err)
	}
	path, _ := reader.materialPath(id)
	if err := putControlBytes(path, body); err != nil {
		t.Fatal(err)
	}
	if err := prepare(); !errors.Is(err, ErrMaterialEquivocation) {
		t.Fatal("the warmed prefix hid a fork of a reviewed ordinary dependency", err)
	}
}

func TestInternetRangeAdminQuorumRecoversAndReplaysReview(t *testing.T) {
	fixture := newMaterialFixtureWithMembers(t, "a", "b", "c")
	var partition atomic.Bool
	partition.Store(true)
	peers, _ := membershipTLSPeersWithHandler(t, fixture, -1, func(index int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if index > 0 && partition.Load() && r.URL.Path == "/internal/ranges/accept" {
				http.Error(w, "demo range vote lost", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	operation := func(request, service string) InternetRangeOperation {
		t.Helper()
		body := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.demo.example"}}
		delta, err := DiffInternetRanges(emptyInternetRangeManifest(), body)
		if err != nil {
			t.Fatal(err)
		}
		edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{{ServiceID: service, Delta: delta,
			Definition: &InternetRangeDefinition{Additions: body.Rules, Removals: []protocol.InternetRule{}},
			Metadata:   &InternetServiceMetadata{Name: "Demo Internet"},
		}}}
		changes, err := edits.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return InternetRangeOperation{Schema: 3, Operation: "internet_range.put", Payload: InternetRangeSubmission{Value: InternetRangeValue{
			Proposal: InternetRangeProposal{Schema: 3, Position: InternetRangePosition{NetworkID: fixture.genesis.NetworkID,
				ControlConfigID: fixture.configID, Sequence: 1, PreviousDigest: EmptyInternetRangeFrontier().Digest},
				RequestID: request, ChangesDigest: changes, Services: []InternetRangeServiceChange{{ServiceID: service,
					ReviewedMaterialIDs: []string{}, AfterDigest: delta.ResultDigest}}},
			Edits: edits,
		}}}
	}
	commit := func(index int, operation InternetRangeOperation) *httptest.ResponseRecorder {
		t.Helper()
		body, err := CanonicalEncode(operation)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/control/operations", bytes.NewReader(body))
		response := httptest.NewRecorder()
		peers[index].server.AdminHandler().ServeHTTP(response, request)
		return response
	}
	first := operation("demo-first-range", "demo-media")
	if response := commit(0, first); response.Code != http.StatusConflict {
		t.Fatalf("minority range commit returned %d: %s", response.Code, response.Body.String())
	}
	for _, peer := range peers {
		if snapshot := peer.server.Runtime.Authority.Snapshot(); snapshot.InternetRangeFrontier != nil {
			t.Fatal("minority acceptance changed the active range")
		}
	}
	partition.Store(false)
	competing := operation("demo-other-range", "demo-other")
	response := commit(1, competing)
	if response.Code != http.StatusConflict || !bytes.Contains(response.Body.Bytes(), []byte(`"owner_service_id":"demo-media"`)) {
		t.Fatalf("the recovered ownership did not reach the conflicting admin request: %d %s", response.Code, response.Body.String())
	}
	response = commit(2, first)
	if response.Code != http.StatusOK {
		t.Fatalf("the original request response did not survive lost replies: %d %s", response.Code, response.Body.String())
	}
	var proof InternetRangeCertificate
	if err := decodeRawStrict(response.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	digest, err := proof.Proposal.Digest()
	if err != nil || len(proof.Votes) < 2 {
		t.Fatal("admin did not receive a canonical majority certificate", err)
	}
	for _, peer := range peers {
		before := peer.server.Runtime.Authority.Snapshot()
		if before.InternetRangeFrontier == nil || *before.InternetRangeFrontier != (InternetRangeFrontier{Sequence: 1, Digest: digest}) ||
			len(before.NetworkIntent.Services) != 1 || before.NetworkIntent.Services[0].ID != "demo-media" {
			t.Fatal("member did not publish the complete reviewed range")
		}
		reopened, err := OpenAuthority(peer.server.Runtime.Authority.root)
		if err != nil || !reflect.DeepEqual(before, reopened.Snapshot()) {
			t.Fatal("confirmed range changed on restart", err)
		}
	}
	owner := peers[0].server
	target, _ := owner.Runtime.Authority.Snapshot().CurrentTarget("service", "demo-media")
	probe := []string{"https://demo-media.example/health"}
	update := Operation{Schema: 3, RequestID: "demo-metadata", TargetKind: "service", TargetID: "demo-media",
		Operation: "service.put", Dependencies: target.MaterialIDs, Payload: Service{ID: "demo-media", Name: "Demo renamed", Kind: "internet", ProbeURLs: probe}}
	result, err := owner.Runtime.Authority.Submit(context.Background(), update, owner.Config)
	if err != nil || result.Projection.NetworkIntent.Services[0].Name != "Demo renamed" ||
		!slices.Equal(result.Projection.NetworkIntent.Services[0].ProbeURLs, probe) || result.Projection.InternetRangeFrontier.Digest != digest {
		t.Fatal("ordinary metadata must extend the verified range coedit without changing ownership", err)
	}
	badDefault := Operation{Schema: 3, RequestID: "demo-default-with-probe", TargetKind: "service", TargetID: "demo-default",
		Operation: "service.put", Dependencies: []string{}, Payload: Service{ID: "demo-default", Name: "Demo default", Kind: "internet", ProbeURLs: probe}}
	if _, err := owner.Runtime.Authority.Submit(t.Context(), badDefault, owner.Config); err == nil {
		t.Fatal("accepted probe URLs for a new Service with an empty range")
	}
	if _, found := owner.Runtime.Authority.Snapshot().CurrentTarget("service", badDefault.TargetID); found {
		t.Fatal("rejected default probe configuration changed the authority")
	}
	// An alternate valid majority proves the same position. It still has to
	// be verified from disk, and subsequent delivery must use that proof.
	authority := owner.Runtime.Authority
	alternate := proof
	alternate.Votes = []InternetRangeVote{
		signRangeTestVote(t, fixture, 0, proof.Proposal.Position, proof.Round, digest),
		signRangeTestVote(t, fixture, 2, proof.Proposal.Position, proof.Round, digest),
	}
	if reflect.DeepEqual(alternate.Votes, proof.Votes) {
		alternate.Votes[1] = signRangeTestVote(t, fixture, 1, proof.Proposal.Position, proof.Round, digest)
	}
	body, err := CanonicalEncode(alternate)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(authority.root, "internet-ranges", "confirmed", rangeCertificateName(1))
	if err := atomicWrite(path, body); err != nil {
		t.Fatal(err)
	}
	revision := authority.deviceConfigRevision
	if err := authority.withRangeLock(t.Context(), func() error { return nil }); err != nil ||
		!reflect.DeepEqual(authority.internetRanges.proof[0], alternate) || authority.deviceConfigRevision == revision {
		t.Fatal("a changed original majority proof was not revalidated and published", err)
	}
}

func TestInternetRangeDeviceDeliveryAppliesDeltaFromAuthenticatedBase(t *testing.T) {
	server, invite, _, claim, key, dependencies := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatalf("claim failed: %d", response.Code)
	}
	authority := server.Runtime.Authority
	policy := authority.Snapshot().NetworkIntent.Policies[0]
	policy.ExitScope = &PolicyScope{Mode: "none", NodeIDs: []string{}}
	submitAuthority(t, server.Runtime, Operation{Schema: 3, RequestID: "demo-fixed-exit", Operation: "policy.put",
		TargetKind: "policy", TargetID: policy.ID, Dependencies: sortedUniqueDependencies(dependencies), Payload: policy})
	anchor, err := server.bootstrapInvite(invite.ID)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(id string, previous protocol.InternetRangeManifest, rules []protocol.InternetRule, initial bool) string {
		t.Helper()
		current := authority.Snapshot()
		target, _ := current.CurrentTarget("service", "demo-service")
		next := protocol.InternetRangeManifest{Schema: 3, Rules: rules}
		delta, err := DiffInternetRanges(previous, next)
		if err != nil {
			t.Fatal(err)
		}
		edit := InternetRangeEdit{ServiceID: target.TargetID, Delta: delta, Definition: &InternetRangeDefinition{Additions: rules, Removals: []protocol.InternetRule{}}}
		before := delta.BaseDigest
		if initial {
			edit.Metadata = &InternetServiceMetadata{Name: "Demo scoped service"}
			before = ""
		}
		edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{edit}}
		digest, err := edits.Digest()
		if err != nil {
			t.Fatal(err)
		}
		authority.mu.RLock()
		position := authority.rangePositionLocked()
		authority.mu.RUnlock()
		proposal := InternetRangeProposal{Schema: 3, RequestID: id, ChangesDigest: digest, Position: position,
			Services: []InternetRangeServiceChange{{ServiceID: target.TargetID, ReviewedMaterialIDs: target.MaterialIDs, BeforeDigest: before, AfterDigest: delta.ResultDigest}}}
		if _, err := server.Runtime.ChangeInternetRange(context.Background(), InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits}}, server.now()); err != nil {
			t.Fatal(err)
		}
		return delta.ResultDigest
	}
	rules := []protocol.InternetRule{}
	for i := range 80 {
		rules = append(rules, protocol.InternetRule(fmt.Sprintf("demo-%03d.example", i)))
	}
	first := commit("demo-first-device-range", emptyInternetRangeManifest(), rules, true)
	identity := tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}
	getView := func() DeviceViewEnvelope {
		t.Helper()
		response := enrollmentHTTP(t, server, "/device/config", map[string]any{}, identity)
		var view DeviceViewEnvelope
		if response.Code != http.StatusOK || decodeRawStrict(response.Body.Bytes(), &view) != nil || VerifyDeviceViewEnvelope(view, anchor) != nil {
			t.Fatalf("formal config did not return the authenticated device range: %d", response.Code)
		}
		return view
	}
	firstView := getView()
	if firstView.RangeFrontier == nil || firstView.RangeFrontier.Sequence != 1 || len(*firstView.View.InternetRanges) != 1 {
		t.Fatal("signed View does not bind the confirmed range")
	}
	request := DeviceInternetRangeRequest{Schema: 3, ServiceID: "demo-service", Digest: first}
	response := enrollmentHTTP(t, server, "/device/internet-range", request, identity)
	base, err := DecodeInternetRangeContent(response.Body.Bytes(), first)
	if err != nil || response.Code != http.StatusOK || !slices.Equal(base.Rules, rules) {
		t.Fatal("private range body differs from the authenticated contents", err)
	}
	updated := append(slices.Clone(rules), "demo-new.example")
	ordinaryGraph := authority.projectionGraph
	second := commit("demo-second-device-range", base, updated, false)
	if ordinaryGraph == nil || authority.projectionGraph != ordinaryGraph {
		t.Fatal("a current rule-only confirmation rebuilt the ordinary fact graph")
	}
	secondView := getView()
	if err := CheckDeviceViewAdvance(secondView, firstView, firstView.FactFrontier); err != nil || CheckDeviceViewAdvance(firstView, secondView, secondView.FactFrontier) == nil {
		t.Fatal("signed range progress did not accept a forward move and reject rollback", err)
	}
	request.BaseDigest, request.Digest = first, second
	response = enrollmentHTTP(t, server, "/device/internet-range", request, identity)
	var delta InternetRangeDelta
	if response.Code != http.StatusOK || response.Header().Get(InternetRangeDeltaHeader) != "1" || decodeRawStrict(response.Body.Bytes(), &delta) != nil {
		t.Fatalf("private device route did not return the requested delta: %d", response.Code)
	}
	result, err := ApplyInternetRangeDelta(base, delta, second)
	if err != nil || !slices.Equal(result.Rules, updated) {
		t.Fatal("delta did not reproduce the independently authenticated successor", err)
	}
	request.Digest = first
	if response := enrollmentHTTP(t, server, "/device/internet-range", request, identity); response.Code != http.StatusNotFound {
		t.Fatalf("device could fetch a digest absent from its current View: %d", response.Code)
	}
	report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: secondView.NetworkID, DeviceID: invite.DeviceID,
		ReportSequence: 1, ViewDigest: secondView.ViewDigest, NetworkGeneration: "demo-underlay", ReportedAt: server.now().UnixMilli(),
		ServicePolicyIDs: new(map[string]string{"demo-service": "demo-policy"}), EnabledInternetServiceIDs: new([]string{"demo-service"}),
		Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{}, Runtime: RuntimeReadback{State: "unknown"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if response := enrollmentHTTP(t, server, "/device/report", report, identity); response.Code != http.StatusOK {
		t.Fatalf("device report failed: %d %s", response.Code, response.Body.String())
	}
	for host, expected := range map[string]string{"demo-new.example": `"rule":"demo-new.example"`, "demo-unmatched.example": `"status":"missing_default"`, "control.loom": `"status":"outside_internet"`} {
		response := httptest.NewRecorder()
		path := "/api/control/services/range-match?device=" + invite.DeviceID + "&host=" + host + "&port=443"
		server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(expected)) {
			t.Fatalf("administrator lookup for %v did not match signed device settings: %d %s", host, response.Code, response.Body.String())
		}
	}
	projected := authority.Snapshot()
	legacy := Service{ID: "demo-legacy-internet", Name: "Demo old scope", Kind: "internet", RestrictToProbeTargets: new(false)}
	legacyPolicy := policy
	legacyPolicy.ID, legacyPolicy.ServiceID = "demo-legacy-policy", legacy.ID
	projected.NetworkIntent.Services = append(slices.Clone(projected.NetworkIntent.Services), legacy)
	projected.NetworkIntent.Policies = append(slices.Clone(projected.NetworkIntent.Policies), legacyPolicy)
	projected.DeviceAuthorizations = slices.Clone(projected.DeviceAuthorizations)
	projected.DeviceAuthorizations[0].PolicyIDs = []string{legacyPolicy.ID, "demo-policy"}
	current, err := ProjectDeviceView(projected, invite.DeviceID)
	if err != nil || len(current.Services) != 1 || current.Services[0].ID != "demo-service" {
		t.Fatal("historical ordinary Internet blocked or bypassed current scope projection", err)
	}

	// A tiny body cannot pay for both digest strings, whether it is
	// the base or the result. Verify the exact authorized response in
	// both directions and when the claimed digest is outside this chain.
	full := func(old, next string, want protocol.InternetRangeManifest) {
		t.Helper()
		request.BaseDigest, request.Digest = old, next
		response := enrollmentHTTP(t, server, "/device/internet-range", request, identity)
		expected, err := encodeInternetRangeManifest(want)
		if err != nil || response.Code != http.StatusOK || response.Header().Get(InternetRangeDeltaHeader) != "" ||
			!bytes.Equal(response.Body.Bytes(), expected) {
			t.Fatalf("expected the complete canonical Internet range: %v, status %d", err, response.Code)
		}
	}
	tiny := protocol.InternetRangeManifest{Schema: 3, Rules: rules[:2]}
	third := commit("demo-shrink-device-range", result, tiny.Rules, false)
	full(second, third, tiny)
	larger := protocol.InternetRangeManifest{Schema: 3, Rules: append(slices.Clone(updated), "demo-next.example")}
	fourth := commit("demo-grow-device-range", tiny, larger.Rules, false)
	full(third, fourth, larger)
	full(emptyInternetRangeManifestDigest, fourth, larger)
	unknown, err := InternetRangeDigest(protocol.InternetRangeManifest{Schema: 3, Rules: updated[:len(updated)-2]})
	if err != nil {
		t.Fatal(err)
	}
	full(unknown, fourth, larger)
}

func TestInternetRangeMemberChangeRecoversAndTransfersSealedPrefix(t *testing.T) {
	fixture := newMaterialFixtureWithMembers(t, "a", "b", "c")
	var step atomic.Int32
	peers, _ := membershipTLSPeersWithHandler(t, fixture, -1, func(index int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if step.Load() == 0 && index != 0 && path == "/internal/ranges/accept" ||
				step.Load() == 1 && index == 2 && (path == "/internal/ranges/accept" || path == "/internal/ranges/confirm" || path == "/internal/control-vote" || path == "/internal/control-proof" && r.Method == http.MethodPut) {
				http.Error(w, "demo member is behind", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	submit := func(rt *Runtime, id, host string) (InternetRangeCertificate, error) {
		rt.Authority.mu.RLock()
		position := rt.Authority.rangePositionLocked()
		rt.Authority.mu.RUnlock()
		rules := []protocol.InternetRule{protocol.InternetRule(host)}
		delta, err := DiffInternetRanges(emptyInternetRangeManifest(), protocol.InternetRangeManifest{Schema: 3, Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{{ServiceID: id, Delta: delta,
			Definition: &InternetRangeDefinition{Additions: rules, Removals: []protocol.InternetRule{}}, Metadata: &InternetServiceMetadata{Name: "Demo scope"}}}}
		digest, err := edits.Digest()
		if err != nil {
			t.Fatal(err)
		}
		proposal := InternetRangeProposal{Schema: 3, RequestID: id, Position: position, ChangesDigest: digest,
			Services: []InternetRangeServiceChange{{ServiceID: id, ReviewedMaterialIDs: []string{}, AfterDigest: delta.ResultDigest}}}
		return rt.ChangeInternetRange(t.Context(), InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits}}, peers[1].server.now())
	}
	if _, err := submit(peers[0].server.Runtime, "demo-before-handoff", "first.example"); err == nil {
		t.Fatal("one vote confirmed an Internet range")
	}
	step.Store(1)
	member := peers[1].server
	response := memberAdminHTTP(t, member, ControlChangeRequest{Schema: 3, BaseConfigID: fixture.configID,
		Operation: "revoke", TargetNodeID: fixture.members[0].NodeID})
	if response.Code != http.StatusOK {
		t.Fatalf("membership change did not recover the old accepted range: %s", response.Body.String())
	}
	var result ControlChangeResult
	if err := decodeRawStrict(response.Body.Bytes(), &result); err != nil || !result.RequestedChangeApplied {
		t.Fatal("administrator response lacked the decided member successor", err)
	}
	seal := result.Certificate.Config.RangeSeal
	if seal == nil || seal.Sequence != 1 || !reflect.DeepEqual(seal, member.Runtime.Authority.Snapshot().InternetRangeFrontier) {
		t.Fatal("member certificate did not seal the recovered range position")
	}
	if snapshot := peers[2].server.Runtime.Authority.Snapshot(); snapshot.ControlConfigID != fixture.configID || snapshot.InternetRangeFrontier != nil {
		t.Fatal("third control advanced despite loss of the range and member certificates")
	}
	step.Store(2)
	if err := member.Runtime.reconcilePeer(t.Context(), fixture.members[2]); err != nil {
		t.Fatal("outgoing reconciliation could not deliver the range prefix before the member certificate", err)
	}
	if snapshot := peers[2].server.Runtime.Authority.Snapshot(); snapshot.ControlConfigID == fixture.configID || !reflect.DeepEqual(snapshot.InternetRangeFrontier, seal) {
		t.Fatal("third control did not activate the same sealed predecessor")
	}
	next, err := submit(member.Runtime, "demo-after-handoff", "second.example")
	if err != nil || next.Proposal.Position.Sequence != 2 || next.Proposal.Position.PreviousDigest != seal.Digest || len(next.Votes) != 2 {
		t.Fatal("new member table did not extend the sealed range sequence", err)
	}
	for _, peer := range peers[1:] {
		authority := peer.server.Runtime.Authority
		reopened, err := OpenAuthority(authority.root)
		if err != nil || !reflect.DeepEqual(authority.Snapshot(), reopened.Snapshot()) {
			t.Fatal("range and membership authority did not survive restart together", err)
		}
	}
}
