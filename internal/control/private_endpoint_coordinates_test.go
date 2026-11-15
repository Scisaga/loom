package control

import (
	"context"
	"net"
	"reflect"
	"strconv"
	"testing"

	"loom/internal/localconfig"
)

func TestMemberDialCoordinatesFollowSignedEndpointLifecycle(t *testing.T) {
	f := newEndpointFixture(t)
	address := net.JoinHostPort(f.endpoint.Host, strconv.Itoa(f.endpoint.Port))
	channel := &PrivateChannel{config: PrivateChannelConfig{Node: "demo-observer", Peers: []PrivatePeer{{Node: f.server.Config.NodeID, Addresses: []string{address}}}}}
	channel.AttachAuthority(f.server.Runtime.Authority)
	if got := channel.endpoints(f.server.Config.NodeID); !reflect.DeepEqual(got, []string{address}) {
		t.Fatal("explicit and signed coordinates did not deduplicate", got)
	}
	channel.config.Peers = []PrivatePeer{}
	if got := channel.endpoints(f.server.Config.NodeID); len(got) != 0 {
		t.Fatal("ordinary historical device endpoint was assumed to receive member ALPN", got)
	}
	endpoint := f.endpoint
	endpoint.ID = SetupObjectID(f.server.Config.NodeID, "control")
	endpoint.State = "prepared"
	inputs, err := ReadEndpointInputs(f.server.Runtime.Authority.root, f.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err = InstallEndpointInputs(f.server.Runtime.Authority.root, endpoint, inputs); err != nil {
		t.Fatal(err)
	}
	setup := NodeSetup{ControlServerName: endpoint.ServerName, Ingress: []localconfig.IngressMapping{{Purpose: "control", Protocol: "tcp", PublicHost: endpoint.Host, PublicPorts: localconfig.PortRange{First: endpoint.Port, Last: endpoint.Port}, HostAddress: endpoint.Host, HostPorts: localconfig.PortRange{First: endpoint.Port, Last: endpoint.Port}}}}
	invite := Invite{ID: "demo-managed-control-entry", GenesisDigest: f.server.Config.GenesisID, IssuerControlID: f.server.Config.ControlID, DeviceID: f.server.Config.NodeID, Name: "Demo managed control", Responsibilities: []string{"control"}, PolicyIDs: []string{}, Medium: "sh", Endpoint: f.endpoint, ExpiresAt: f.clock.Load() + 60000, NodeSetup: &setup}
	bootstrap, _ := f.server.Runtime.Authority.Snapshot().CurrentTarget("endpoint", f.endpoint.ID)
	submitAuthority(t, f.server.Runtime, Operation{Schema: 3, RequestID: "demo-shared-coordinate-intent", Operation: "invite.issue", TargetKind: "invite", TargetID: invite.ID, Dependencies: bootstrap.MaterialIDs, Payload: invite})
	prepared := submitAuthority(t, f.server.Runtime, Operation{Schema: 3, RequestID: "demo-shared-coordinate-prepare", Operation: "endpoint.put", TargetKind: "endpoint", TargetID: endpoint.ID, Dependencies: []string{}, Payload: endpoint})
	f.runtime.reconcile()
	endpoint.State = "serving"
	if _, _, err = f.server.HandleOperation(context.Background(), Operation{Schema: 3, RequestID: "demo-shared-coordinate-serve", Operation: "endpoint.put", TargetKind: "endpoint", TargetID: endpoint.ID, Dependencies: []string{prepared.MaterialID}, Payload: endpoint}); err != nil {
		t.Fatal(err)
	}
	if got := channel.endpoints(f.server.Config.NodeID); !reflect.DeepEqual(got, []string{address}) {
		t.Fatal("new member needs an unrelated static peer edit", got)
	}
	endpoint.State = "draining"
	endpoint.DrainUntil = f.clock.Load() + 10000
	target, _ := f.server.Runtime.Authority.Snapshot().CurrentTarget("endpoint", endpoint.ID)
	if _, _, err := f.server.HandleOperation(context.Background(), Operation{Schema: 3, RequestID: "demo-coordinate-drain", Operation: "endpoint.put", TargetKind: "endpoint", TargetID: endpoint.ID, Dependencies: target.MaterialIDs, Payload: endpoint}); err != nil {
		t.Fatal(err)
	}
	if got := channel.endpoints(f.server.Config.NodeID); len(got) != 0 {
		t.Fatal("draining endpoint remained a new member connection candidate", got)
	}
}
