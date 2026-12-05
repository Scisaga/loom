package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Shared with the external test so it can use the production client adapter.
var NodeServiceProjectionFixture = nodeServiceProjectionFixture

func NodeServiceTestTLS(t *testing.T, dir string) (ResourceAuthentication, TLSFiles) {
	t.Helper()
	ca := testTransportCA(t, dir)
	files, _, _ := testTransportIdentity(t, dir, "demo-gateway", 2, testKey(t), ca, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	return ResourceAuthentication{ServerName: new("demo.example"), CACertificates: new([]string{base64.RawURLEncoding.EncodeToString(ca.certificate.Raw)})}, files
}

func nodeServiceProjectionFixture(t *testing.T, resource TransportResource, service NodeService) Projection {
	t.Helper()
	_, _, p := deviceContractFixture(t)
	source := &p.DeviceAuthorizations[0]
	source.Name = "demo-access"
	target, gateway := *source, *source
	target.ID, target.Name, target.PolicyIDs = service.NodeID, service.NodeID, []string{}
	gateway.ID, gateway.Name, gateway.PolicyIDs = resource.OwnerNodeID, resource.OwnerNodeID, []string{}
	gateway.Responsibilities = []string{"forward"}
	for _, device := range []*DeviceAuthorization{source, &target, &gateway} {
		key := sha256.Sum256([]byte(device.ID))
		device.RuntimeKey = base64.RawURLEncoding.EncodeToString(key[:])
	}
	p.DeviceAuthorizations = append(p.DeviceAuthorizations, gateway, target)
	if resource.Kind == "wireguard" {
		key, err := DerivedWireGuardPublicKey(p.NetworkID, gateway)
		if err != nil {
			t.Fatal(err)
		}
		resource.Authentication = ResourceAuthentication{PublicKey: &key, LocalAddresses: new([]string{"198.51.100.53/32"})}
	}
	p.NetworkIntent.Resources = []TransportResource{resource}
	p.NetworkIntent.Services = []Service{{ID: "demo-service", Kind: "node", Name: "Demo service", NodeService: &service}}
	p.NetworkIntent.Policies = []NetworkPolicy{{ID: "demo-policy", Name: "Demo Policy", ServiceID: "demo-service", Action: "allow",
		EntryScope: PolicyScope{Mode: "any", NodeIDs: []string{}}, RelayScope: PolicyScope{Mode: "any", NodeIDs: []string{}}, MaxHops: 1}}
	p.scopeOwnership = scopeOwnership{
		{"node", source.ID}:              {keys: []string{source.Name + ".loom"}},
		{"node", target.ID}:              {keys: []string{target.Name + ".loom"}},
		{"node", gateway.ID}:             {keys: []string{gateway.Name + ".loom"}},
		{"node_service", "demo-service"}: {keys: service.ownershipKeys()},
	}
	registerTestWireGuardIdentities(t, &p)
	return p
}

func TestNodeServiceProjectionRequiresItsGrantAndCurrentGateway(t *testing.T) {
	resource := TransportResource{ID: "demo-resource", Kind: "wireguard", OwnerNodeID: "demo-gateway",
		ListenerID: "demo-resource", DialHost: "192.0.2.10", DialPort: 4567, AccessEnabled: true}
	service := NodeService{NodeID: "demo-target", Loopback: "127.0.0.1", TCPPorts: []uint16{4321}, UDPPorts: []uint16{4321}}
	p := nodeServiceProjectionFixture(t, resource, service)
	view, err := ProjectDeviceView(p, "demo-access")
	if err != nil {
		t.Fatal(err)
	}
	route, ok := view.NodeServiceRoute(service.NodeID)
	if !ok || route.Name != "demo-target.loom" || route.GatewayNodeID != "demo-gateway" || len(view.NodeServiceDNS(nil)) != 0 {
		t.Fatalf("unexpected node route or unselected DNS: %+v", route)
	}
	if got := view.NodeServiceDNS(view.PolicyIDs); len(got) != 1 || got[0].Name != route.Name || len(got[0].Addresses) != 1 {
		t.Fatalf("missing selected node DNS: %+v", got)
	}
	if execution := testDeviceExecution(view); len(execution.Routes) != 1 || execution.Routes[0].FinalExit != route.GatewayNodeID {
		t.Fatalf("unexpected route candidates: %+v", execution.Routes)
	}
	for _, id := range []string{service.NodeID, resource.OwnerNodeID} {
		receiver, err := ProjectDeviceView(p, id)
		if err != nil || len(receiver.NodeServiceRoutes) != 1 || len(receiver.PolicyIDs) != 0 {
			t.Fatalf("%s receiver needs delivery configuration without source grants: %+v %v", id, receiver.NodeServiceRoutes, err)
		}
		if execution := testDeviceExecution(receiver); execution.RuntimeProfile == nil || len(execution.Routes) != 0 {
			t.Fatalf("%s did not compile an independent receiving runtime", id)
		}
	}
	p.DeviceAuthorizations[0].PolicyIDs = []string{}
	view, err = ProjectDeviceView(p, "demo-access")
	if err != nil || len(view.NodeServiceRoutes) != 0 || len(view.NodeServiceDNS([]string{"demo-policy"})) != 0 {
		t.Fatalf("withdrawn grant retained the node route: %+v %v", view.NodeServiceRoutes, err)
	}
	p.DeviceAuthorizations[0].PolicyIDs = []string{"demo-policy"}
	p.NetworkIntent.Resources = []TransportResource{}
	view, err = ProjectDeviceView(p, "demo-access")
	if err != nil || len(view.NodeServiceRoutes) != 0 {
		t.Fatalf("topology with no gateway retained a route: %+v %v", view.NodeServiceRoutes, err)
	}
}

func TestScopeOwnershipUsesExistingCertifiedHistory(t *testing.T) {
	f := newMaterialFixtureWithMembers(t, "a")
	authorities, configs := materialAuthorities(t, f)
	a := authorities[0]
	runtime := &Runtime{Authority: a, Config: configs[0]}
	now := time.Now()
	member := a.Snapshot().Config.Members[0]
	if err := runtime.reconcileNodeScopes(t.Context(), now); err != nil || a.Snapshot().NodeDNSName(member.NodeID) != member.NodeID+".loom" {
		t.Fatalf("control-only name was not initialized: %v", err)
	}
	initial := a.internetRanges.proof[0]
	if err := runtime.reconcileNodeScopes(t.Context(), now); err != nil || len(a.internetRanges.proof) != 1 {
		t.Fatalf("could not retry activation: %v", err)
	}
	old := a.Snapshot().NodeDNSName(member.NodeID)
	rename := scopeNameOperation{Schema: 3, Operation: "node_name.put", RequestID: "demo-rename", NodeID: member.NodeID, Name: "demo-renamed"}
	cert, err := runtime.changeNodeName(t.Context(), rename, now)
	if err != nil || cert.Proposal.Position.Sequence != initial.Proposal.Position.Sequence+1 || a.Snapshot().NodeDNSName(member.NodeID) != "demo-renamed.loom" {
		t.Fatalf("rename failed to advance existing history: %+v, %v", cert.Proposal.Position, err)
	}
	proof := []InternetRangeCertificate{initial, cert}
	projection := a.Snapshot()
	if projection.InternetRanges != nil {
		t.Fatal("initializing names implicitly changed Internet execution")
	}
	view := DeviceViewEnvelope{RangeFrontier: projection.InternetRangeFrontier, RangeProof: &proof, ControlProof: ControlProof{Genesis: f.genesis, Successors: []ControlCertificate{}},
		View: DeviceView{NodeServiceRoutes: []NodeServiceRoute{{NodeID: member.NodeID, Name: "demo-renamed.loom", GatewayNodeID: "demo-gateway"}}}}
	if err := verifyDeviceRangeProof(view); err != nil {
		t.Fatalf("device could not verify the certified name: %v", err)
	}
	view.View.NodeServiceRoutes[0].Name = old
	if verifyDeviceRangeProof(view) == nil {
		t.Fatal("one signed view revived the retired name")
	}
	occupied := ScopeOwnershipEdit{Kind: "dns_record", ID: "demo-dns", Before: []string{}, After: []string{"demo-renamed.loom"}}
	_, err = applyScopeOwnership(a.Snapshot().scopeOwnership, []ScopeOwnershipEdit{occupied})
	var conflict *ScopeOwnershipConflict
	if !errors.As(err, &conflict) || conflict.Owner != member.NodeID {
		t.Fatalf("record could take the active node name: %v", err)
	}
	occupied.After[0] = old
	if ownership, err := applyScopeOwnership(a.Snapshot().scopeOwnership, []ScopeOwnershipEdit{occupied}); err != nil || !slices.Equal(ownership[occupied.owner()].keys, []string{old}) {
		t.Fatalf("rename did not release the old name: %v", err)
	}
	server := &Server{Runtime: runtime, Config: configs[0]}
	request := func(operation Operation, status int) {
		t.Helper()
		body, err := EncodeOperation(operation)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/control/operations", bytes.NewReader(body))
		w := httptest.NewRecorder()
		server.AdminHandler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s got HTTP %d: %s", operation.Operation, w.Code, w.Body.String())
		}
	}
	dns := DNSRecord{ID: "demo-dns", Name: "demo-renamed.loom", Addresses: []string{"192.0.2.41"}}
	request(Operation{Schema: 3, RequestID: "demo-conflict", Operation: "dns_record.put", TargetKind: "dns_record", TargetID: dns.ID, Dependencies: []string{}, Payload: dns}, http.StatusConflict)
	dns.Name = old
	request(Operation{Schema: 3, RequestID: "demo-dns-new", Operation: "dns_record.put", TargetKind: "dns_record", TargetID: dns.ID, Dependencies: []string{}, Payload: dns}, http.StatusOK)
	state, _ := a.Snapshot().CurrentTarget("dns_record", dns.ID)
	request(Operation{Schema: 3, RequestID: "demo-dns-delete", Operation: "dns_record.delete", TargetKind: "dns_record", TargetID: dns.ID, Dependencies: state.MaterialIDs, Payload: DeleteTarget{ID: dns.ID}}, http.StatusOK)
	if len(a.Snapshot().scopeOwnership[occupied.owner()].keys) != 0 {
		t.Fatal("deleted DNS record still held its name")
	}
	reopened, err := OpenAuthority(a.root)
	if err != nil || reopened.Snapshot().NodeDNSName(member.NodeID) != "demo-renamed.loom" {
		t.Fatalf("durable scope history failed to reproduce the rename: %v", err)
	}
	if normalized, err := NodeDNSName("BÜCHER"); err != nil || normalized != "xn--bcher-kva.loom" {
		t.Fatalf("IDNA name did not normalize: %q %v", normalized, err)
	}
	for _, label := range []string{"", "Control", "demo.loom", "demo。loom", "a/b"} {
		if _, err := NodeDNSName(label); err == nil {
			t.Fatalf("accepted reserved or invalid node label %q", label)
		}
	}
}

func TestControlAutomaticallyRegistersAnExistingNode(t *testing.T) {
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatalf("could not enroll the fixture before name registration: %d", response.Code)
	}
	record := DNSRecord{ID: "demo-legacy-dns", Name: "demo-access.loom", Addresses: []string{"192.0.2.41"}}
	submitAuthority(t, server.Runtime, Operation{Schema: 3, RequestID: "demo-create-legacy-dns",
		Operation: "dns_record.put", TargetKind: "dns_record", TargetID: record.ID, Dependencies: []string{}, Payload: record})
	a := server.Runtime.Authority
	server.AdminSocket = filepath.Join(a.root, "admin.sock")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	name := availableNodeName(invite.DeviceID, invite.Name, map[string]bool{record.Name: true})
	for deadline := time.Now().Add(5 * time.Second); a.Snapshot().NodeDNSName(invite.DeviceID) != name; {
		if time.Now().After(deadline) {
			t.Fatal("starting control did not register the existing device")
		}
		time.Sleep(10 * time.Millisecond)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", server.AdminSocket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get("http://localhost/api/control/ui/snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var snapshot WebSnapshot
	if err := json.NewDecoder(response.Body).Decode(&snapshot); response.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("name readback failed: %d %v", response.StatusCode, err)
	}
	if name == record.Name || !slices.ContainsFunc(snapshot.DNSRecords, func(value DNSRecord) bool { return value.Name == record.Name }) {
		t.Fatal("automatic registration took a name held by an existing DNS record")
	}
	for _, device := range snapshot.Devices {
		if device.ID == invite.DeviceID && device.DomainName == name {
			return
		}
	}
	t.Fatal("the registered name was missing from the normal management readback")
}

func TestAutomaticNodeScopeProposersTakeTurns(t *testing.T) {
	members := newMaterialFixtureWithMembers(t, "a", "b", "c").members
	now := time.Unix(0, 0)
	for _, member := range members {
		if proposer := nodeScopeProposer(members, now); proposer != member.ControlID {
			t.Fatalf("unexpected automatic proposer: %s", proposer)
		}
		if proposer := nodeScopeProposer(members, now.Add(nodeScopeAttemptDuration)); proposer != "" {
			t.Fatal("automatic proposal started too late to finish before the next slot")
		}
		now = now.Add(nodeScopeSlotDuration)
	}
}
