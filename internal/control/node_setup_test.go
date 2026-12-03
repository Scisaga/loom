package control

import (
	"bytes"
	"context"
	"testing"

	"loom/internal/localconfig"
)

func demoNodeSetup() NodeSetup {
	return NodeSetup{Ingress: []localconfig.IngressMapping{
		{Purpose: "control", Protocol: "tcp", PublicHost: "demo-node.example", PublicPorts: localconfig.PortRange{First: 443, Last: 443}, HostAddress: "192.0.2.20", HostPorts: localconfig.PortRange{First: 9443, Last: 9443}},
		{Purpose: "hysteria2", Protocol: "udp", PublicHost: "demo-node.example", PublicPorts: localconfig.PortRange{First: 443, Last: 443}, HostAddress: "192.0.2.20", HostPorts: localconfig.PortRange{First: 5443, Last: 5443}},
		{Purpose: "wireguard", Protocol: "udp", PublicHost: "demo-node.example", PublicPorts: localconfig.PortRange{First: 40000, Last: 40003}, HostAddress: "192.0.2.20", HostPorts: localconfig.PortRange{First: 50000, Last: 50003}},
	}, Hysteria2ServerName: "demo-node.example", ControlServerName: "demo-node.example", Website: true}
}

func TestNodeSetupEqualWidthUDPMappingSelectionAndReadback(t *testing.T) {
	setup := NodeSetup{Ingress: []localconfig.IngressMapping{{Purpose: "wireguard", Protocol: "udp",
		PublicHost: "demo-node.example", HostAddress: "192.0.2.10",
		PublicPorts: localconfig.PortRange{First: 40000, Last: 40010},
		HostPorts:   localconfig.PortRange{First: 50000, Last: 50010}}}}
	check := CheckNodeSetupPorts(setup, nil, nil)
	if len(check.Conflicts) != 0 || check.WireGuardPort != 40000 || check.WireGuardListenPort != 50000 {
		t.Fatal("public and local port selection were conflated", check)
	}
	check = CheckNodeSetupPorts(setup, []int{50000}, nil)
	if len(check.Conflicts) != 0 || check.WireGuardPort != 40001 || check.WireGuardListenPort != 50001 {
		t.Fatal("an occupied listener prevented selecting the next mapped port", check)
	}
	mapped, err := localconfig.ResolveIngress(setup.Ingress, "udp", "demo-node.example", 40010)
	if err != nil || mapped.Port() != 50010 {
		t.Fatal("public endpoint was not resolved at the same offset", mapped, err)
	}
	setup.Ingress[0].HostPorts.Last = setup.Ingress[0].HostPorts.First
	if setup.Validate() == nil {
		t.Fatal("accepted multiple public ports with one local port")
	}
}

func TestNodeSetupCanonicalMappingAndPortSelection(t *testing.T) {
	setup := demoNodeSetup()
	body, err := CanonicalEncode(setup)
	if err != nil {
		t.Fatal(err)
	}
	var decoded NodeSetup
	if err = DecodeCanonical(body, &decoded, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 8, MaxItems: 512}); err != nil {
		t.Fatal(err)
	}
	again, err := CanonicalEncode(decoded)
	if err != nil || !bytes.Equal(body, again) {
		t.Fatal("node setup changed during canonical round trip", err)
	}
	mapping, port, err := SelectSetupWireGuardPort(decoded, []int{50000, 50001})
	if err != nil || port != 40002 || mapping.HostPorts.First+port-mapping.PublicPorts.First != 50002 {
		t.Fatal("did not select first free mapped local port", port, err)
	}
	if err = setup.ValidateRoles([]string{"control", "forward", "internet_egress"}); err != nil {
		t.Fatal(err)
	}
	if setup.ValidateRoles([]string{"access"}) == nil || setup.ValidateRoles([]string{"forward"}) == nil {
		t.Fatal("node setup granted absent responsibilities")
	}
	if _, _, err = SelectSetupWireGuardPort(setup, []int{50000, 50001, 50002, 50003}); err == nil {
		t.Fatal("selected a port outside supplied range")
	}
}

func TestNodeSetupRejectsAmbiguousAndNonCanonicalMappings(t *testing.T) {
	for _, mutate := range []func(*NodeSetup){
		func(s *NodeSetup) { s.Ingress[0], s.Ingress[1] = s.Ingress[1], s.Ingress[0] },
		func(s *NodeSetup) { s.Ingress[2].HostPorts.Last++ },
		func(s *NodeSetup) { s.Ingress[1].PublicPorts.First = 40000; s.Ingress[1].PublicPorts.Last = 40000 },
		func(s *NodeSetup) { s.Ingress[0].Purpose = "unknown" },
		func(s *NodeSetup) { s.Ingress[0].HostAddress = "::ffff:192.0.2.20" },
		func(s *NodeSetup) { s.Hysteria2ServerName = "" },
		func(s *NodeSetup) { s.Ingress[0].PublicPorts.First = 0 },
	} {
		setup := demoNodeSetup()
		mutate(&setup)
		if setup.Validate() == nil {
			t.Fatal("accepted ambiguous node installation input", setup)
		}
	}
	setup := demoNodeSetup()
	setup.Ingress[2].HostAddress = "192.0.2.21"
	setup.Ingress[2].HostPorts = localconfig.PortRange{First: 5443, Last: 5446}
	_, port, err := SelectSetupWireGuardPort(setup, nil)
	if err != nil || port != 40001 {
		t.Fatal("did not exclude Hy2 wildcard collision", port, err)
	}
}

func TestNodeSetupRoleCombinationsSinglePortRangesAndIPv6(t *testing.T) {
	for _, test := range []struct {
		roles    []string
		purposes []string
	}{
		{[]string{"forward"}, []string{"wireguard"}},
		{[]string{"internet_egress"}, []string{"hysteria2"}},
		{[]string{"control"}, []string{"control"}},
		{[]string{"forward", "internet_egress"}, []string{"hysteria2", "wireguard"}},
		{[]string{"control", "forward", "internet_egress"}, []string{"control", "hysteria2", "wireguard"}},
		{[]string{"access", "control", "forward", "internet_egress"}, []string{"control", "hysteria2", "wireguard"}},
	} {
		setup := demoNodeSetup()
		setup.Ingress = nil
		for _, mapping := range demoNodeSetup().Ingress {
			if containsString(test.purposes, mapping.Purpose) {
				mapping.PublicHost, mapping.HostAddress = "2001:db8::10", "::"
				setup.Ingress = append(setup.Ingress, mapping)
			}
		}
		setup.Hysteria2ServerName, setup.ControlServerName, setup.Website = "", "", false
		if containsString(test.purposes, "control") {
			setup.ControlServerName, setup.Website = "2001:db8::10", true
		}
		if containsString(test.purposes, "hysteria2") {
			setup.Hysteria2ServerName = "2001:db8::10"
		}
		if err := setup.ValidateRoles(test.roles); err != nil {
			t.Fatal(test.roles, err)
		}
	}
	setup := demoNodeSetup()
	setup.Ingress = setup.Ingress[2:]
	setup.Hysteria2ServerName, setup.ControlServerName, setup.Website = "", "", false
	setup.Ingress[0].PublicPorts.Last = setup.Ingress[0].PublicPorts.First
	setup.Ingress[0].HostPorts.Last = setup.Ingress[0].HostPorts.First
	mapping, port, err := SelectSetupWireGuardPort(setup, nil)
	if err != nil || port != mapping.PublicPorts.First {
		t.Fatal("single-port WG range was rejected", err)
	}
	extra := mapping
	extra.PublicPorts = localconfig.PortRange{First: 41000, Last: 41000}
	setup.Ingress = append(setup.Ingress, extra)
	if err := setup.Validate(); err == nil {
		t.Fatal("accepted two public entries with the same local target")
	}
	extra.HostPorts = localconfig.PortRange{First: 51000, Last: 51000}
	setup.Ingress[1] = extra
	_, port, err = SelectSetupWireGuardPort(setup, []int{mapping.HostPorts.First})
	if err != nil || port != 41000 {
		t.Fatal("ascending multi-range selection failed", err)
	}
}

func TestNodeSetupInviteIsSignedAndHistoricalAbsenceIsUnchanged(t *testing.T) {
	server, invite, _, _, _, _ := enrollmentAuthorityFixture(t)
	before, err := CanonicalEncode(invite)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte("node_setup")) {
		t.Fatal("historical absence gained a field")
	}
	invite.ID = "demo-server-setup"
	invite.DeviceID = "demo-server-setup"
	invite.Responsibilities = []string{"control", "forward", "internet_egress"}
	invite.PolicyIDs = []string{}
	invite.Medium = "sh"
	setup := demoNodeSetup()
	invite.NodeSetup = &setup
	head, _ := server.Runtime.Authority.Snapshot().CurrentTarget("endpoint", invite.Endpoint.ID)
	result, err := server.Runtime.Authority.Submit(context.Background(), Operation{Schema: 3, RequestID: "demo-server-setup", Operation: "invite.issue", TargetKind: "invite", TargetID: invite.ID, Dependencies: head.MaterialIDs, Payload: invite}, server.Config)
	if err != nil {
		t.Fatal(err)
	}
	original, err := server.Runtime.Authority.Material(result.MaterialID)
	if err != nil {
		t.Fatal(err)
	}
	material, err := DecodeMaterial(original)
	if err != nil {
		t.Fatal(err)
	}
	wire, id, err := EncodeMaterial(material)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeMaterial(wire)
	if err != nil {
		t.Fatal(err)
	}
	again, afterID, err := EncodeMaterial(decoded)
	if err != nil || !bytes.Equal(wire, again) || id != afterID {
		t.Fatal("signed node setup did not round trip", err)
	}
	material.Payload.(Invite).NodeSetup.Ingress[2].HostPorts.First++
	material.Payload.(Invite).NodeSetup.Ingress[2].HostPorts.Last++
	public, _ := server.Config.PublicKey()
	if VerifyMaterial(material, public) == nil {
		t.Fatal("modified installation intent passed signature verification")
	}
}
