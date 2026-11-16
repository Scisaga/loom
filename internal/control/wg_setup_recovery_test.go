package control

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"loom/internal/localconfig"
)

type demoSetupRecoverySSH struct {
	value NodeSetupLocalInputs
	calls int
}

func (v *demoSetupRecoverySSH) Identity() (SSHKeyInfo, error) {
	return sshKeyInfoForDemo(demoSSHConnection().ClientKey), nil
}
func (v *demoSetupRecoverySSH) Probe(context.Context, SSHConnection) (SSHKeyInfo, error) {
	return SSHKeyInfo{}, errors.New("unexpected discovery")
}
func (v *demoSetupRecoverySSH) Run(_ context.Context, target SSHConnection, script string) ([]byte, error) {
	v.calls++
	if !strings.Contains(script, "client node-setup inspect") || target.HostKey != demoSSHConnection().HostKey {
		return nil, errors.New("unexpected management operation")
	}
	body, err := CanonicalEncode(v.value)
	return append(body, '\n'), err
}

func TestDirectNodeWGRecoveryReadsFullProtectedMappingsWithoutDeploymentAliases(t *testing.T) {
	setup := demoNodeSetup()
	setup.Ingress = setup.Ingress[1:]
	setup.ControlServerName = ""
	setup.Website = false
	connection := demoSSHConnection()
	server, invite, _, claim, _, _ := enrollmentAuthorityFixture(t, func(invite *Invite) {
		invite.Responsibilities = []string{"forward", "internet_egress"}
		invite.PolicyIDs = []string{}
		invite.Medium = "ssh"
		invite.NodeSetup = &setup
		invite.SSHConnection = connection
	})
	response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite))
	if response.Code != http.StatusOK {
		t.Fatal("node fixture did not join", response.Code)
	}
	transport := &demoSetupRecoverySSH{value: NodeSetupLocalInputs{Schema: 3, NetworkID: server.Config.NetworkID, NodeID: invite.DeviceID, DevicePublicKey: claim.DevicePublicKey, Ingress: setup.Ingress}}
	server.EnrollmentSSH = transport
	executor := server.wgRecoveryExecutor()
	nodes, local, err := executor.WGPortMappings()
	if err != nil || len(nodes) != 1 || local != server.Config.NodeID || nodes[0].ID != invite.DeviceID || len(nodes[0].Ingress) != 1 {
		t.Fatal("new direct node did not supply its full mapped range", err)
	}
	resource := TransportResource{OwnerNodeID: invite.DeviceID, DialHost: setup.Ingress[1].PublicHost, DialPort: 40003}
	mapped, err := executor.(*setupWGRecovery).mapping(invite.DeviceID, resource)
	if err != nil || mapped.Port() != 50003 {
		t.Fatal("new node lost its non-current WG reserve ports", err)
	}
	if transport.calls != 1 || server.SSH != nil {
		t.Fatal("recovery depended on an SSH alias inventory")
	}
	transport.value.DevicePublicKey = server.Config.GenesisID
	if _, _, err = server.wgRecoveryExecutor().WGPortMappings(); err == nil {
		t.Fatal("mapping from another device identity was accepted")
	}
}

func TestSetupWGRecoveryReservesPendingHy2PublicAndLocalPorts(t *testing.T) {
	ingress := []localconfig.IngressMapping{
		{Purpose: "hysteria2", Protocol: "udp", PublicHost: "demo-node.example", PublicPorts: localconfig.PortRange{First: 443, Last: 443}, HostAddress: "0.0.0.0", HostPorts: localconfig.PortRange{First: 50002, Last: 50002}},
		{Purpose: "wireguard", Protocol: "udp", PublicHost: "demo-node.example", PublicPorts: localconfig.PortRange{First: 40000, Last: 40004}, HostAddress: "0.0.0.0", HostPorts: localconfig.PortRange{First: 50000, Last: 50004}},
	}
	got := setupWGRecoveryIngress(ingress)
	if len(got) != 2 || got[0].PublicPorts != (localconfig.PortRange{First: 40000, Last: 40001}) || got[1].PublicPorts != (localconfig.PortRange{First: 40003, Last: 40004}) {
		t.Fatal("recovery admitted the Hy2 public entry or its reserved mapped local port", got)
	}
	if got[0].HostPorts.Last != 50001 || got[1].HostPorts.First != 50003 {
		t.Fatal("recovery changed the declared mapping offset", got)
	}
}
