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
	key   string
}

func (v *demoSetupRecoverySSH) Identity() (SSHKeyInfo, error) {
	if v.key != "" {
		return SSHKeyInfo{PublicKey: v.key}, nil
	}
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

func TestDirectNodeWGRecoveryUsesPinnedInvitationManagement(t *testing.T) {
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
	body, err := executor.Run(context.Background(), invite.DeviceID, "loom client node-setup inspect")
	if err != nil || !strings.Contains(string(body), invite.DeviceID) || transport.calls != 1 || server.SSH != nil {
		t.Fatal("direct enrollment management read depended on an alias inventory", err)
	}
	transport.key = server.Config.GenesisID
	if _, err := executor.Run(context.Background(), invite.DeviceID, "loom client node-setup inspect"); err == nil {
		t.Fatal("a replaced installation SSH identity was accepted")
	}
}
