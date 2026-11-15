package control

import (
	"context"
	"net"
	"reflect"
	"strconv"
	"testing"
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
	if got := channel.endpoints(f.server.Config.NodeID); !reflect.DeepEqual(got, []string{address}) {
		t.Fatal("new member needs an unrelated static peer edit", got)
	}
	endpoint := f.endpoint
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
