package control

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func localNetworkWriteFixture(t *testing.T) (*Server, ed25519.PrivateKey) {
	t.Helper()
	server, invite, _, claim, key, _ := enrollmentAuthorityFixture(t, func(v *Invite) {
		v.DeviceID = "demo-gateway"
		v.Name = "Demo gateway"
		v.Responsibilities = []string{"forward"}
		v.PolicyIDs = []string{}
		v.Medium = "sh"
	})
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("gateway enrollment failed", response.Body.String())
	}
	return server, key
}

func reportLocalNetworks(t *testing.T, server *Server, key ed25519.PrivateKey, sequence U64, prefixes []string) DeviceReport {
	t.Helper()
	sort.Strings(prefixes)
	networks := make([]LocalNetworkPrefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		networks = append(networks, LocalNetworkPrefix{Prefix: prefix, LAN: prefix == "192.0.2.0/24"})
	}
	return reportLocalNetworkValues(t, server, key, sequence, networks)
}

func reportLocalNetworkValues(t *testing.T, server *Server, key ed25519.PrivateKey, sequence U64, networks []LocalNetworkPrefix) DeviceReport {
	t.Helper()
	view, err := ProjectDeviceView(server.Runtime.Authority.Snapshot(), "demo-gateway")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := DeviceViewDigest(view)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(networks, func(i, j int) bool { return networks[i].Prefix < networks[j].Prefix })
	report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: view.NetworkID, DeviceID: view.DeviceID, ReportSequence: sequence, ViewDigest: digest, NetworkGeneration: "demo-network-generation", ReportedAt: server.now().UnixMilli(), Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{}, LocalNetworks: &networks, Runtime: RuntimeReadback{State: "unknown"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	response := enrollmentHTTP(t, server, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: view.DeviceID})
	if response.Code != http.StatusOK {
		t.Fatal("authenticated prefix report failed", response.Body.String())
	}
	return report
}

func TestLocalNetworkIdentityAllocationSurvivesLocalOverlap(t *testing.T) {
	server, key := localNetworkWriteFixture(t)
	networks := []LocalNetworkPrefix{{Prefix: "10.64.8.0/24", LAN: true}}
	reportLocalNetworkValues(t, server, key, 1, networks)
	request := LocalNetworkAllocationRequest{Schema: 3, RequestID: "demo-identity-allocation", ID: "demo-lan", Name: "Demo LAN", GatewayNodeID: "demo-gateway", LocalPrefix: networks[0].Prefix}
	response := localNetworkAdminHTTP(t, server, "/api/control/services/local-network-allocation", request)
	operation, err := DecodeOperation(response.Body.Bytes())
	if response.Code != http.StatusOK || err != nil {
		t.Fatal("identity preview failed", response.Body.String(), err)
	}
	want := operation.Payload.(Service)
	if want.LocalNetwork.VirtualPrefix != request.LocalPrefix {
		t.Fatal("the gateway's authenticated source was unnecessarily translated")
	}
	networks = append(networks, LocalNetworkPrefix{Prefix: "10.64.0.0/16"})
	reportLocalNetworkValues(t, server, key, 2, networks)
	if response := localNetworkAdminHTTP(t, server, "/api/control/operations", operation); response.Code != http.StatusOK {
		t.Fatal("a runtime overlap invalidated the reviewed mapping", response.Body.String())
	}
	reportLocalNetworkValues(t, server, key, 3, networks)
	root := server.Runtime.Authority.root
	server.Runtime.Close()
	server.Runtime, err = OpenRuntime(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Runtime.Close() })
	if actual := currentLocalNetwork(t, server, request.ID); !reflect.DeepEqual(actual, want) {
		t.Fatal("identity mapping was lost on restart")
	}
	request.RequestID = "demo-identity-allocation-review"
	response = localNetworkAdminHTTP(t, server, "/api/control/services/local-network-allocation", request)
	operation, err = DecodeOperation(response.Body.Bytes())
	if response.Code != http.StatusOK || err != nil || !reflect.DeepEqual(operation.Payload, want) {
		t.Fatal("report overlap changed the explicit allocation", response.Body.String(), err)
	}
}

func localNetworkAdminHTTP(t *testing.T, server *Server, path string, value any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := CanonicalEncode(value)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	return response
}

func previewLocalNetwork(t *testing.T, server *Server, id, request string) Operation {
	t.Helper()
	response := localNetworkAdminHTTP(t, server, "/api/control/services/local-network-allocation", LocalNetworkAllocationRequest{Schema: 3, RequestID: request, ID: id, Name: "Demo LAN", GatewayNodeID: "demo-gateway", LocalPrefix: "192.0.2.0/24"})
	if response.Code != http.StatusOK {
		t.Fatal("allocation preview failed", response.Body.String())
	}
	op, err := DecodeOperation(response.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func currentLocalNetwork(t *testing.T, server *Server, id string) Service {
	t.Helper()
	for _, value := range server.Runtime.Authority.Snapshot().NetworkIntent.Services {
		if value.ID == id {
			return value
		}
	}
	t.Fatal("missing persisted LAN Service")
	return Service{}
}

func TestLocalNetworkFormalAllocationPreservesRetryAfterReportChange(t *testing.T) {
	server, key := localNetworkWriteFixture(t)
	reportLocalNetworks(t, server, key, 1, []string{"192.0.2.0/24"})
	op := previewLocalNetwork(t, server, "demo-lan", "demo-create-lan")
	for _, value := range server.Runtime.Authority.Snapshot().NetworkIntent.Services {
		if value.ID == op.TargetID {
			t.Fatal("read-only preview created authority")
		}
	}
	invalid := op
	withProbe := op.Payload.(Service)
	withProbe.ProbeURLs = []string{"https://" + strings.Split(withProbe.LocalNetwork.VirtualPrefix, "/")[0] + "/health"}
	invalid.Payload = withProbe
	if response := localNetworkAdminHTTP(t, server, "/api/control/operations", invalid); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "Shared LAN does not accept probe URLs") {
		t.Fatalf("Shared LAN probe configuration accepted or incorrectly rejected: %d %s", response.Code, response.Body)
	}
	if response := localNetworkAdminHTTP(t, server, "/api/control/operations", op); response.Code != http.StatusOK {
		t.Fatal("reviewed creation failed", response.Body.String())
	}
	want := op.Payload.(Service)
	if actual := currentLocalNetwork(t, server, want.ID); !reflect.DeepEqual(actual, want) {
		t.Fatal("persisted mapping differs from reviewed exact address")
	}
	reportLocalNetworkValues(t, server, key, 2, []LocalNetworkPrefix{{Prefix: "192.0.2.0/24"}})
	if response := localNetworkAdminHTTP(t, server, "/api/control/operations", op); response.Code != http.StatusOK {
		t.Fatal("accepted request could not be retried after report change", response.Body.String())
	}
	root := server.Runtime.Authority.root
	server.Runtime.Close()
	var err error
	server.Runtime, err = OpenRuntime(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Runtime.Close() })
	if actual := currentLocalNetwork(t, server, want.ID); !reflect.DeepEqual(actual, want) {
		t.Fatal("mapping changed on restart")
	}
	response := httptest.NewRecorder()
	server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/control/ui/snapshot", nil))
	var snapshot WebSnapshot
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &snapshot) != nil {
		t.Fatal("normal management readback failed")
	}
	found := false
	for _, service := range snapshot.Services {
		found = found || service.ID == want.ID && reflect.DeepEqual(service, want)
	}
	if !found {
		t.Fatal("management entry lost persisted mapping")
	}
}

func TestLocalNetworkConflictEvidenceCannotAuthorizeSharing(t *testing.T) {
	server, key := localNetworkWriteFixture(t)
	report := reportLocalNetworks(t, server, key, 1, []string{"192.0.2.0/24"})
	op := previewLocalNetwork(t, server, "demo-lan", "demo-create-lan")
	(*report.LocalNetworks)[0].LAN = false
	report.ReportSequence++
	report, err := SignDeviceReport(report, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := CanonicalEncode(report)
	var decoded DeviceReport
	decodeErr := DecodeCanonical(body, &decoded, materialDecodeLimits())
	if err != nil || decodeErr != nil || !reflect.DeepEqual(decoded, report) {
		t.Fatal("signed LAN report did not round trip", err, decodeErr)
	}
	if response := enrollmentHTTP(t, server, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: report.DeviceID}); response.Code != http.StatusOK {
		t.Fatal("conflict-only evidence was not accepted", response.Body.String())
	}
	request := LocalNetworkAllocationRequest{Schema: 3, RequestID: "demo-review", ID: "demo-lan", Name: "Demo LAN", GatewayNodeID: "demo-gateway", LocalPrefix: "192.0.2.0/24"}
	if response := localNetworkAdminHTTP(t, server, "/api/control/services/local-network-allocation", request); response.Code != http.StatusUnprocessableEntity {
		t.Fatal("a tunnel/conflict prefix became shareable", response.Code)
	}
	if response := localNetworkAdminHTTP(t, server, "/api/control/operations", op); response.Code != http.StatusUnprocessableEntity {
		t.Fatal("an earlier LAN preview bypassed the new non-LAN report", response.Code)
	}
}

func TestLocalNetworkHistoricalReallocationAllowsExplicitRestoration(t *testing.T) {
	server, key := localNetworkWriteFixture(t)
	networks := []LocalNetworkPrefix{{Prefix: "10.64.8.0/24", LAN: true}}
	reportLocalNetworkValues(t, server, key, 1, networks)
	const previewPath = "/api/control/services/local-network-allocation"
	const operationPath = "/api/control/operations"
	request := LocalNetworkAllocationRequest{Schema: 3, RequestID: "demo-identity-create", ID: "demo-lan", Name: "Demo LAN", GatewayNodeID: "demo-gateway", LocalPrefix: "10.64.8.0/24"}
	response := localNetworkAdminHTTP(t, server, previewPath, request)
	original, err := DecodeOperation(response.Body.Bytes())
	if response.Code != http.StatusOK || err != nil {
		t.Fatal("identity preview failed", response.Body.String(), err)
	}
	if response := localNetworkAdminHTTP(t, server, operationPath, original); response.Code != http.StatusOK {
		t.Fatal(response.Body.String())
	}
	authority := server.Runtime.Authority
	target, _ := authority.Snapshot().CurrentTarget("service", request.ID)
	prior := original.Payload.(Service)
	historical := prior
	historical.LocalNetwork = new(*prior.LocalNetwork)
	historical.LocalNetwork.VirtualPrefix = "10.64.9.0/24"
	historical.LocalNetwork.AllocationAttempt = 1
	legacy := original
	legacy.RequestID = "demo-historical-reallocation"
	legacy.Dependencies = sortedUniqueDependencies(append(append([]string{}, original.Dependencies...), target.MaterialIDs...))
	legacy.Payload = historical
	reportLocalNetworkValues(t, server, key, 2, networks)
	if response := localNetworkAdminHTTP(t, server, operationPath, legacy); response.Code != http.StatusUnprocessableEntity {
		t.Fatal("the live write API accepted an old automatic allocation")
	}
	// Retain the original signed transition that an older control could issue.
	signed, err := authority.Submit(t.Context(), legacy, server.Config)
	if err != nil {
		t.Fatal("could not verify a historical allocation transition", err)
	}
	raw, err := authority.Material(signed.MaterialID)
	if err != nil {
		t.Fatal(err)
	}
	reportLocalNetworkValues(t, server, key, 3, networks)
	request.RequestID = "demo-restore-identity"
	response = localNetworkAdminHTTP(t, server, previewPath, request)
	restore, err := DecodeOperation(response.Body.Bytes())
	if response.Code != http.StatusOK || err != nil || !reflect.DeepEqual(restore.Payload, prior) {
		t.Fatal("restoration preview differs from the original mapping", response.Body.String(), err)
	}
	if response := localNetworkAdminHTTP(t, server, operationPath, restore); response.Code != http.StatusOK {
		t.Fatal("explicit restoration failed", response.Body.String())
	}
	reopened, err := OpenAuthority(authority.root)
	if err != nil || !reflect.DeepEqual(reopened.Snapshot().NetworkIntent.Services, authority.Snapshot().NetworkIntent.Services) {
		t.Fatal("restored mapping did not survive reopening the signed originals", err)
	}
	preserved, err := reopened.Material(signed.MaterialID)
	if err != nil || !bytes.Equal(raw, preserved) {
		t.Fatal("restoration modified the original signed allocation", err)
	}
}
