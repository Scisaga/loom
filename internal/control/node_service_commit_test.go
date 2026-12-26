package control

import (
	"context"
	"path/filepath"
	"testing"
)

func nodePortSubmitFixture(t *testing.T) (*Server, Operation) {
	t.Helper()
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t, func(v *Invite) {
		v.Responsibilities = []string{"access", "forward"}
		v.Medium = "ssh"
	})
	response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite))
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	rt := server.Runtime
	ctx := context.Background()
	if err := rt.reconcileNodeScopes(ctx, server.now()); err != nil {
		t.Fatal(err)
	}
	state := rt.Authority.Snapshot()
	device, _ := state.CurrentTarget("device", invite.DeviceID)
	resource := hy2ProjectionFixture(t).NetworkIntent.Resources[0]
	resource.OwnerNodeID = invite.DeviceID
	submitAuthority(t, rt, Operation{Schema: 3, RequestID: "demo-open-resource", Operation: "resource.put", TargetKind: "resource", TargetID: resource.ID, Dependencies: device.MaterialIDs, Payload: resource})
	svc := Service{ID: "demo-node-service", Kind: "node", Name: "Demo service", NodeService: &NodeService{NodeID: invite.DeviceID, Loopback: "127.0.0.1", TCPPorts: []uint16{1234}}}
	op := Operation{Schema: 3, RequestID: "demo-create-node-service", Operation: "service.put", TargetKind: "service", TargetID: svc.ID, Dependencies: device.MaterialIDs, Payload: svc}
	initial, _, err := server.HandleOperation(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	op.Dependencies = sortedUniqueDependencies(append([]string{initial.MaterialID}, device.MaterialIDs...))
	op.RequestID = "demo-replace-port"
	svc.NodeService.TCPPorts = []uint16{1235}
	op.Payload = svc
	return server, op
}

func TestNodePortSubmit(t *testing.T) {
	server, op := nodePortSubmitFixture(t)
	a := server.Runtime.Authority
	rev, _ := a.deviceConfigurationChanges()
	result, _, err := server.HandleOperation(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := a.deviceConfigurationChanges()
	if after != rev+1 {
		t.Fatalf("one port move published %d changes", after-rev)
	}
	if result.MaterialID == "" {
		t.Fatal("no Service fact")
	}
}

func portReplica(t *testing.T, server *Server) *Authority {
	t.Helper()
	a := server.Runtime.Authority
	var pairs []InternetRangeCommitOriginal
	for i := U64(1); i <= a.internetRanges.frontier.Sequence; i++ {
		original, err := a.rangeConfirmationAt(i)
		if err != nil {
			t.Fatal(err)
		}
		pairs = append(pairs, original)
	}
	copy, err := initializeAuthority(filepath.Join(t.TempDir(), "replica"), server.Config, ControlProof{Genesis: a.genesis, Successors: a.certificates}, a.materials, pairs)
	if err != nil {
		t.Fatal(err)
	}
	return copy
}
func checkPort(t *testing.T, a *Authority, want uint16) {
	t.Helper()
	for _, v := range a.Snapshot().NetworkIntent.Services {
		if v.ID != "demo-node-service" {
			continue
		}
		if want == 0 || v.NodeService == nil || len(v.NodeService.TCPPorts) != 1 || v.NodeService.TCPPorts[0] != want {
			t.Fatal("unexpected grant", want)
		}
		return
	}
	if want != 0 {
		t.Fatal("lost node Service", want)
	}
}
func reopenPort(t *testing.T, a *Authority) *Authority {
	t.Helper()
	reopened, err := OpenAuthority(a.root)
	if err != nil {
		t.Fatal(err)
	}
	return reopened
}

func TestNodePortSubmitDelayedDeliveryAndReplay(t *testing.T) {
	server, op := nodePortSubmitFixture(t)
	ctx := context.Background()
	a := server.Runtime.Authority
	delayed := portReplica(t, server)
	gap := portReplica(t, server)
	prior, err := a.rangeConfirmationAt(a.internetRanges.frontier.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := server.HandleOperation(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	checkPort(t, reopenPort(t, a), 1235)
	pair, err := a.rangeConfirmationAt(a.internetRanges.frontier.Sequence)
	if err != nil || pair.NodeServiceMaterial == "" {
		t.Fatal("missing paired material", err)
	}
	body, err := CanonicalEncode(pair)
	if err != nil {
		t.Fatal(err)
	}
	var delivered InternetRangeCommitOriginal
	if err := DecodeCanonical(body, &delivered, materialDecodeLimits()); err != nil {
		t.Fatal(err)
	}
	checkPort(t, delayed, 1234)
	invalid := delivered
	invalid.NodeServiceMaterial = prior.NodeServiceMaterial
	if invalid.NodeServiceMaterial == "" || invalid.Validate() == nil {
		t.Fatal("wrong ordinary original accepted")
	}
	rev, _ := delayed.deviceConfigurationChanges()
	if _, err = delayed.confirmInternetRange(ctx, delivered); err != nil {
		t.Fatal(err)
	}
	after, _ := delayed.deviceConfigurationChanges()
	if after != rev+1 {
		t.Fatal("received grant split from its ordinary fact")
	}
	checkPort(t, reopenPort(t, delayed), 1235)
	if _, err = delayed.confirmInternetRange(ctx, delivered); err != nil {
		t.Fatal(err)
	}
	if next, _ := delayed.deviceConfigurationChanges(); next != after {
		t.Fatal("duplicate publication")
	}
	// A member can receive the majority certificate alone after a signer
	// failure. No prior grant survives that gap, including after restart.
	missing := delivered
	missing.NodeServiceMaterial = ""
	if _, err = gap.confirmInternetRange(ctx, missing); err != nil {
		t.Fatal(err)
	}
	checkPort(t, gap, 0)
	gap = reopenPort(t, gap)
	checkPort(t, gap, 0)
	if _, err = gap.confirmInternetRange(ctx, delivered); err != nil {
		t.Fatal(err)
	}
	checkPort(t, gap, 1235)
	again, _, err := server.HandleOperation(ctx, op)
	if err != nil || again.MaterialID != res.MaterialID {
		t.Fatal("non-idempotent submit", err)
	}
}

func TestNodePortSubmitFailureInvalidatesOldPort(t *testing.T) {
	server, op := nodePortSubmitFixture(t)
	a := server.Runtime.Authority
	op.Dependencies = []string{}
	if _, _, err := server.HandleOperation(context.Background(), op); err == nil {
		t.Fatal("signed with missing dependency")
	}
	checkPort(t, a, 0)
	checkPort(t, reopenPort(t, a), 0)
}
