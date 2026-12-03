//go:build linux

package control

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"loom/internal/localconfig"
)

func TestHy2PeerRecoveryUsesSignedExactPortAndSkipsWGReservations(t *testing.T) {
	for _, mode := range []string{"verified", "unsupported sender", "receiver without reserve", "failed receiver"} {
		t.Run(mode, func(t *testing.T) {
			server, fixture := remoteWGRecoveryFixture(t, false)
			receiver, sender := fixture.link.ToNodeID, fixture.link.FromNodeID
			wg := wgPortRecoveryResource(fixture.p, fixture.link.ResourceID)
			hy2 := hy2ProjectionFixture(t).NetworkIntent.Resources[0]
			hy2.OwnerNodeID, hy2.DialHost, hy2.DialPort = receiver, wg.DialHost, wg.DialPort-1
			ctx := context.Background()

			put := func(resource TransportResource, request string) {
				t.Helper()
				p := server.Runtime.Authority.Snapshot()
				owner, _ := p.CurrentTarget("device", resource.OwnerNodeID)
				dependencies := append([]string{}, owner.MaterialIDs...)
				if prior, exists := p.CurrentTarget("resource", resource.ID); exists {
					dependencies = append(dependencies, prior.MaterialIDs...)
				}
				body, err := EncodeOperation(Operation{Schema: 3, RequestID: request, Operation: "resource.put", TargetKind: "resource",
					TargetID: resource.ID, Dependencies: sortedUniqueDependencies(dependencies), Payload: resource})
				if err == nil {
					_, err = server.Runtime.Submit(ctx, body)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			put(hy2, "demo-hy2-primary")
			put(withPeerPort(wg, sender, wg.DialPort+1), "demo-wg-reservation")
			fixture.p = server.Runtime.Authority.Snapshot()
			linkFor := func(p Projection) NetworkLink {
				t.Helper()
				links, err := DerivedNetworkLinks(p)
				if err != nil {
					t.Fatal(err)
				}
				for _, link := range links {
					if link.ResourceID == hy2.ID && link.FromNodeID == sender {
						return link
					}
				}
				t.Fatal("missing Hy2 relay link")
				return NetworkLink{}
			}
			store := func(report DeviceReport) error {
				node, _ := identityFor(fixture.p, report.DeviceID)
				return server.Runtime.Reports.Put(report, node.DevicePublicKey)
			}
			initialLink := linkFor(fixture.p)
			for i, age := range []time.Duration{41 * time.Second, 21 * time.Second, time.Second} {
				at := fixture.now.Add(-age)
				if err := store(fixture.report(t, sender, U64(i+4), at, []Observation{fixture.sample(t, initialLink, at, "unavailable")})); err != nil {
					t.Fatal(err)
				}
			}
			currentReceiver := fixture.report(t, receiver, 2, time.Now(), []Observation{})
			if err := store(currentReceiver); err != nil {
				t.Fatal(err)
			}
			mapped := wg.DialPort - 1000
			ingress := localconfig.IngressMapping{Purpose: "wireguard", Protocol: "udp", PublicHost: wg.DialHost,
				PublicPorts: localconfig.PortRange{First: wg.DialPort, Last: wg.DialPort + 5}, HostAddress: "192.0.2.10",
				HostPorts: localconfig.PortRange{First: mapped, Last: mapped + 5}}
			alternate := wg.DialPort + 3
			var deliveries []string
			server.SSH = recoveryManagementFixture{
				run: func(script string) ([]byte, error) {
					if !strings.Contains(script, "'hy2-recovery'") {
						return nil, errors.New("another transport entered recovery")
					}
					if !strings.Contains(script, "RECEIVER=True") {
						return CanonicalEncode(HY2RecoveryIngress{Supported: mode != "unsupported sender"})
					}
					mappings := []localconfig.IngressMapping{ingress}
					if mode == "receiver without reserve" {
						mappings = nil
					}
					return CanonicalEncode(HY2RecoveryIngress{Supported: true, Listener: peerPortListener(currentReceiver, hy2),
						Ingress: localconfig.UDPReserveMappings(mappings), Occupied: []int{hy2.DialPort, mapped, mapped + 2}})
				},
				deliver: func(envelope DeviceViewEnvelope) error {
					id := envelope.View.DeviceID
					deliveries = append(deliveries, id)
					if mode == "failed receiver" && len(deliveries) == 1 {
						return errors.New("fixture alias could not bind")
					}
					fixture.p = server.Runtime.Authority.Snapshot()
					at := time.Now()
					link := linkFor(fixture.p)
					sequence, samples := U64(3), []Observation{}
					if id == sender {
						sequence = 7
						if mode == "verified" && (link.ID != initialLink.ID || link.ProbeTarget.Port != alternate) {
							return errors.New("trial did not scope the exact public probe port")
						}
						samples = append(samples, fixture.sample(t, link, at, "available"))
					}
					report := fixture.report(t, id, sequence, at, samples)
					if mode == "verified" && id == receiver {
						for i := range *report.Runtime.Resources {
							value := &(*report.Runtime.Resources)[i]
							if value.ResourceID == hy2.ID {
								value.Hysteria2UDPPorts = []int{alternate}
							}
						}
						report = fixture.sign(t, report)
					}
					return store(report)
				},
			}
			err := server.reconcileWGPorts(ctx)
			after := server.Runtime.Authority.Snapshot()
			final := wgPortRecoveryResource(after, hy2.ID)
			head, headErr := server.wgPortRecoveryHead(after, hy2.ID)
			if headErr != nil || final.DialPort != hy2.DialPort {
				t.Fatal("Hy2 main port changed", headErr)
			}
			switch mode {
			case "verified":
				if err != nil || final.PeerDialPort(sender) != alternate || !reflect.DeepEqual(deliveries, []string{receiver, sender}) ||
					!strings.HasPrefix(head.RequestID, hy2PeerPortPrefix) || linkFor(after).ProbeTarget.Port != alternate {
					t.Fatal("scoped authenticated recovery did not complete", err, deliveries)
				}
				dial := net.JoinHostPort(hy2.DialHost, strconv.Itoa(alternate))
				if latest := fixture.sample(t, linkFor(after), time.Now(), "available"); latest.Target != dial {
					t.Fatal("new report still refers to the old port")
				}
			case "unsupported sender", "receiver without reserve":
				if err != nil || len(deliveries) != 0 || !reflect.DeepEqual(final, hy2) {
					t.Fatal("a pair without a usable recovery candidate changed its published configuration", err, deliveries)
				}
			case "failed receiver":
				if err == nil || !reflect.DeepEqual(final, hy2) || !strings.HasPrefix(head.RequestID, hy2PeerPortPrefix+"restore-") ||
					!reflect.DeepEqual(deliveries, []string{receiver, receiver, sender}) {
					t.Fatal("failed trial did not restore only the former Hy2 coordinate", err, deliveries)
				}
			}
		})
	}
}
