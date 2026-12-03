package control

import (
	"reflect"
	"testing"
	"time"

	"loom/internal/localconfig"
)

func TestWGPeerRecoveryRechecksMainBeforeRotatingToTheNextBackup(t *testing.T) {
	now := time.Now()
	resource := TransportResource{ID: "demo-wg", Kind: "wireguard", OwnerNodeID: "demo-node", DialHost: "192.0.2.10", DialPort: 40000}
	resource = withPeerPort(resource, "demo-sender", 40001)
	ingress := []localconfig.IngressMapping{{Purpose: "wireguard", Protocol: "udp", PublicHost: resource.DialHost,
		PublicPorts: localconfig.PortRange{First: 40000, Last: 40002}, HostPorts: localconfig.PortRange{First: 50000, Last: 50002}}}
	if ports := peerPortCandidates(ingress, Projection{}, resource, "demo-sender", nil, now); !reflect.DeepEqual(ports, []int{40000, 40002}) {
		t.Fatal("the active backup did not try the main port first", ports)
	}
	history := []peerPortAttempt{
		{before: 40001, port: 40000, at: now.Add(-5 * time.Minute)},
		{before: 40000, port: 40001, at: now.Add(-4 * time.Minute), restore: true},
	}
	if ports := peerPortCandidates(ingress, Projection{}, resource, "demo-sender", history, now); !reflect.DeepEqual(ports, []int{40002}) {
		t.Fatal("a failed main-port test was repeated before the next backup", ports)
	}
	if ports := peerPortCandidates(ingress, Projection{}, resource, "demo-other", nil, now); !reflect.DeepEqual(ports, []int{40001, 40002}) {
		t.Fatal("one peer's attempt changed another peer's candidate list", ports)
	}
	if !peerPortAllowed(history, now) || peerPortAllowed(history, now.Add(-2*time.Minute)) {
		t.Fatal("the peer cooldown did not use the original accepted timestamps")
	}
	history = append(history, peerPortAttempt{at: now.Add(-10 * time.Minute)}, peerPortAttempt{at: now.Add(-15 * time.Minute)})
	if peerPortAllowed(history, now) {
		t.Fatal("three peer attempts exceeded the hourly budget")
	}
}

func TestWGPortRecoveryMappingsAreCyclicSuppliedAndUnoccupied(t *testing.T) {
	resource := TransportResource{ID: "demo-wg", Kind: "wireguard", OwnerNodeID: "demo-node", DialHost: "192.0.2.10", DialPort: 51822}
	mapping := localconfig.IngressMapping{Purpose: "wireguard", Protocol: "udp", PublicHost: resource.DialHost, PublicPorts: localconfig.PortRange{First: 51820, Last: 51824}, HostAddress: "192.0.2.10", HostPorts: localconfig.PortRange{First: 51820, Last: 51824}}
	ingress := []localconfig.IngressMapping{mapping}
	for _, tc := range []struct {
		name      string
		ingress   []localconfig.IngressMapping
		resources []TransportResource
		avoided   []int
		want      []int
	}{
		{"cyclic", ingress, nil, nil, []int{51823, 51824, 51820, 51821}},
		{"previously failed and authenticated resources", ingress, []TransportResource{
			{ID: "demo-other-wg", Kind: "wireguard", OwnerNodeID: resource.OwnerNodeID, DialHost: resource.DialHost, DialPort: 51823},
			{ID: "demo-other-hy2", Kind: "hysteria2", OwnerNodeID: "demo-other", DialHost: resource.DialHost, DialPort: 51824},
		}, []int{51820}, []int{51821}},
		{"unrelated resource does not occupy this host", ingress, []TransportResource{{ID: "demo-other", Kind: "wireguard", OwnerNodeID: "demo-other", DialHost: "192.0.2.11", DialPort: 51823}}, nil, []int{51823, 51824, 51820, 51821}},
		{"nonidentical translation", func() []localconfig.IngressMapping {
			other := mapping
			other.HostPorts = localconfig.PortRange{First: 60000, Last: 60004}
			return []localconfig.IngressMapping{other}
		}(), nil, nil, []int{51823, 51824, 51820, 51821}},
		{"other host and protocol", func() []localconfig.IngressMapping {
			tcp, other := mapping, mapping
			tcp.Protocol, other.PublicHost = "tcp", "192.0.2.11"
			return []localconfig.IngressMapping{tcp, other}
		}(), nil, nil, []int{}},
		{"all supplied same host ranges", func() []localconfig.IngressMapping {
			other := mapping
			other.PublicPorts = localconfig.PortRange{First: 51830, Last: 51831}
			other.HostPorts = other.PublicPorts
			return []localconfig.IngressMapping{mapping, other}
		}(), nil, nil, []int{51823, 51824, 51830, 51831, 51820, 51821}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Projection{NetworkIntent: NetworkIntent{Resources: append([]TransportResource{resource}, tc.resources...)}}
			got := wgPortRecoveryPorts(tc.ingress, p, resource, tc.avoided)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatal("candidate ports differ from supplied executable mappings", got, tc.want)
			}
		})
	}
}
