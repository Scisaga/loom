package control

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"loom/protocol"
)

func TestMultipathReportKeepsCanonicalOriginalAndBindsFixedExit(t *testing.T) {
	key := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	view := DeviceView{
		DeviceID: "demo-access", Responsibilities: []string{"access"}, PolicyIDs: []string{"demo-policy"},
		Services: []Service{{ID: "demo-service", Kind: "internet"}},
		Policies: []NetworkPolicy{{ID: "demo-policy", ServiceID: "demo-service", Action: "allow",
			EntryScope: PolicyScope{Mode: "any", NodeIDs: []string{}},
			RelayScope: PolicyScope{Mode: "only", NodeIDs: []string{"demo-middle"}},
			ExitScope:  new(PolicyScope{Mode: "only", NodeIDs: []string{"demo-exit"}})}},
		Resources: []TransportResource{{ID: "demo-wg", Kind: "wireguard", OwnerNodeID: "demo-relay", AccessEnabled: true}},
	}
	digest := "sha256:" + strings.Repeat("0", 64)
	report := DeviceReport{Schema: 3, NetworkID: "demo-network", DeviceID: view.DeviceID, ReportSequence: 1,
		ViewDigest: digest, NetworkGeneration: "demo-underlay", PolicyID: "demo-policy", ReportedAt: 2,
		Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{},
		Runtime: RuntimeReadback{State: "running", AppliedViewDigest: digest}}
	original, err := SignDeviceReport(report, key)
	if err != nil {
		t.Fatal(err)
	}
	oldBytes, err := CanonicalEncode(original)
	if err != nil || bytes.Contains(oldBytes, []byte(`"multipath"`)) {
		t.Fatal("the previous report changed shape", err)
	}
	path := protocol.MultipathPath{ServiceID: "demo-service", PolicyID: "demo-policy", FinalExit: "demo-exit",
		FirstResource: "demo-wg", Nodes: []string{"demo-relay", "demo-exit"}, Download: "18446744073709551615", Upload: "0", Reinjected: "9", State: "active", Connections: 1}
	report.Multipath = &protocol.MultipathReadback{ObservedAt: 1, Paths: []protocol.MultipathPath{path}}
	report, err = SignDeviceReport(report, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := CanonicalEncode(report)
	var decoded DeviceReport
	if err != nil || !bytes.Contains(body, []byte(`"18446744073709551615"`)) || decodeStoredReport(body, &decoded) != nil || decoded.Verify(public) != nil {
		t.Fatal("the signed multipath counters lost precision or provenance", err)
	}
	newBytes, err := CanonicalEncode(decoded)
	if err != nil || !bytes.Equal(body, newBytes) || len(MultipathPathsForView(view, decoded.Multipath.Paths)) != 1 {
		t.Fatal("multipath observation did not round trip with its fixed exit", err)
	}
	decoded.Multipath.Paths[0].Download = "32"
	if decoded.Verify(public) == nil {
		t.Fatal("counter changes escaped the signature")
	}
	foreign := path
	foreign.Nodes = slices.Clone(path.Nodes)
	foreign.Nodes[1], foreign.FinalExit = "demo-rejected", "demo-rejected"
	if foreign.Validate() != nil || len(MultipathPathsForView(view, []protocol.MultipathPath{foreign})) != 0 {
		t.Fatal("a different exit entered the current policy readback")
	}
	relayed := path
	relayed.Nodes = []string{"demo-relay", "demo-middle", "demo-exit"}
	if relayed.Validate() != nil || len(MultipathPathsForView(view, []protocol.MultipathPath{relayed})) != 1 {
		t.Fatal("the authorized middle relay was missing from the current policy readback")
	}
	relayed.Nodes[1] = "demo-rejected"
	if relayed.Validate() != nil || len(MultipathPathsForView(view, []protocol.MultipathPath{relayed})) != 0 {
		t.Fatal("an unauthorized middle relay entered the current policy readback")
	}
	path.Upload = "01"
	if path.Validate() == nil {
		t.Fatal("noncanonical counter accepted")
	}
}
