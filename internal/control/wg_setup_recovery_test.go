package control

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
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
	if err != nil || len(nodes) != 1 || local != server.Config.NodeID || nodes[0].ID != invite.DeviceID || len(nodes[0].Ingress) != 2 {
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
