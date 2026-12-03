//go:build linux

package control

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/localconfig"

	"golang.org/x/sys/unix"
)

func TestWGPortRecoveryReconcilesAnotherMembersFactAndStopsConcurrentEdit(t *testing.T) {
	for _, mode := range []string{"verified", "concurrent_edit", "receiver_apply_failed"} {
		t.Run(mode, func(t *testing.T) {
			server, fixture := remoteWGRecoveryFixture(t, false)
			before := server.Runtime.Authority.Snapshot()
			resource := wgPortRecoveryResource(before, fixture.link.ResourceID)
			head, err := server.wgPortRecoveryHead(before, resource.ID)
			if err != nil || head.IssuerControlID == server.Config.ControlID {
				t.Fatal("fixture must use another active member's current resource fact", err)
			}
			var checks, deliveries atomic.Int32
			var once sync.Once
			var editErr error
			mapping := localconfig.IngressMapping{Purpose: "wireguard", Protocol: "udp", PublicHost: resource.DialHost, PublicPorts: localconfig.PortRange{First: resource.DialPort, Last: resource.DialPort + 1}, HostAddress: resource.DialHost, HostPorts: localconfig.PortRange{First: resource.DialPort, Last: resource.DialPort + 1}}
			server.SSH = recoveryManagementFixture{
				run: func(script string) ([]byte, error) {
					if strings.Contains(script, "wg-ingress") {
						return CanonicalEncode(WireGuardIngressReadback{ResourceID: resource.ID, DialHost: resource.DialHost, DialPort: resource.DialPort,
							Revision: ReleaseDigest([]byte("demo-wg-ingress")), ConfiguredPort: resource.DialPort, ListenPort: resource.DialPort, Ingress: []localconfig.IngressMapping{mapping}})
					}
					return CanonicalEncode([]int{resource.DialPort})
				},
				check: func(DeviceView) error {
					checks.Add(1)
					if mode == "concurrent_edit" {
						once.Do(func() {
							manual := resource
							manual.DialPort += 2
							target, _ := before.CurrentTarget("resource", resource.ID)
							owner, _ := before.CurrentTarget("device", resource.OwnerNodeID)
							body, err := EncodeOperation(Operation{Schema: 3, RequestID: "demo-concurrent-manual-port", Operation: "resource.put", TargetKind: "resource", TargetID: resource.ID, Dependencies: sortedUniqueDependencies(append(target.MaterialIDs, owner.MaterialIDs...)), Payload: manual})
							if err == nil {
								_, err = server.Runtime.Submit(context.Background(), body)
							}
							editErr = err
						})
					}
					return editErr
				},
				deliver: func(envelope DeviceViewEnvelope) error {
					if deliveries.Add(1) == 1 && mode == "receiver_apply_failed" {
						return fmt.Errorf("demo receiver did not apply the trial")
					}
					p := server.Runtime.Authority.Snapshot()
					now := time.Now()
					current := &wgRecoveryFixture{p: p, keys: fixture.keys, now: now}
					links, err := DerivedNetworkLinks(p)
					if err != nil {
						return err
					}
					observations := []Observation{}
					for _, link := range links {
						if link.FromNodeID == envelope.View.DeviceID {
							observations = append(observations, current.sample(t, link, now, "available"))
						}
					}
					sequence := U64(2)
					if envelope.View.DeviceID == fixture.link.FromNodeID {
						sequence = 4
					}
					report := current.report(t, envelope.View.DeviceID, sequence, now, observations)
					for i, listener := range *report.Runtime.Resources {
						if listener.ResourceID == resource.ID && mode == "verified" {
							(*report.Runtime.Resources)[i].WireGuardUDPPorts = []int{resource.DialPort + 1}
						}
					}
					report = current.sign(t, report)
					identity, _ := identityFor(p, report.DeviceID)
					return server.Runtime.Reports.Put(report, identity.DevicePublicKey)
				}}
			err = server.reconcileWGPorts(context.Background())
			after := server.Runtime.Authority.Snapshot()
			actual := wgPortRecoveryResource(after, resource.ID)
			if checks.Load() != 2 {
				t.Fatal("another member's fact never reached the existing management preflight", checks.Load(), err)
			}
			if mode == "concurrent_edit" {
				if err == nil || editErr != nil || actual.DialPort != resource.DialPort+2 || deliveries.Load() != 0 {
					t.Fatal("concurrent manual edit did not stop recovery before signing/delivery", err, editErr)
				}
				return
			}
			if mode == "receiver_apply_failed" {
				head, headErr := server.wgPortRecoveryHead(after, resource.ID)
				if err == nil || headErr != nil || !strings.HasPrefix(head.RequestID, wgPeerPortPrefix+"restore-") ||
					!reflect.DeepEqual(actual, resource) || !reflect.DeepEqual(before.Config, after.Config) || deliveries.Load() != 3 {
					t.Fatal("failed scoped delivery did not restore the exact former resource", err, headErr)
				}
				return
			}
			if err != nil || actual.DialPort != resource.DialPort || actual.PeerDialPort(fixture.link.FromNodeID) != resource.DialPort+1 || deliveries.Load() != 2 {
				t.Fatal("existing executor did not complete the scoped peer change", err)
			}
			next, err := server.wgPortRecoveryHead(after, resource.ID)
			actual.WireGuardPeerPorts = nil
			if err != nil || next.IssuerControlID != server.Config.ControlID || !reflect.DeepEqual(actual, resource) || !reflect.DeepEqual(before.Config, after.Config) || !reflect.DeepEqual(before.DeviceAuthorizations, after.DeviceAuthorizations) {
				t.Fatal("recovery changed identity, membership, or another resource field", err)
			}
		})
	}
}

func TestWGPortRecoveryLeavesAnotherMembersTrialToItsSigner(t *testing.T) {
	server, fixture := remoteWGRecoveryFixture(t, true)
	before := server.Runtime.Authority.Snapshot()
	var deliveries atomic.Int32
	server.SSH = recoveryManagementFixture{deliver: func(DeviceViewEnvelope) error {
		deliveries.Add(1)
		return fmt.Errorf("demo follower cannot deliver the trial")
	}}
	if err := server.reconcileWGPorts(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := server.Runtime.Authority.Snapshot()
	head, err := server.wgPortRecoveryHead(after, fixture.link.ResourceID)
	if err != nil || head.RequestID != "wg-peer-port-demo-remote-trial" || deliveries.Load() != 0 || !reflect.DeepEqual(before, after) {
		t.Fatal("a follower must leave the signer's trial intact", err, deliveries.Load())
	}
}

func remoteWGRecoveryFixture(t *testing.T, foreignTrial bool) (*Server, *wgRecoveryFixture) {
	t.Helper()
	f := newMaterialFixture(t)
	authorities, configs := materialAuthorities(t, f)
	runtime, err := OpenRuntime(authorities[0].root, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runtime.Close() })
	server := &Server{Runtime: runtime, Config: configs[0], Now: time.Now}
	fixture := &wgRecoveryFixture{keys: map[string]ed25519.PrivateKey{}, now: time.Now()}
	var history []Material
	appendFact := func(operation, kind, id string, payload MaterialPayload, dependencies ...string) string {
		t.Helper()
		var previous *Material
		if len(history) > 0 {
			previous = &history[len(history)-1]
		}
		request := fmt.Sprintf("demo-remote-%d", len(history)+1)
		if operation == "resource.put" && id == "demo-entry-wg" {
			// The other resource's old node-wide recovery predates retained
			// reports. It must not take priority over a new scoped failure.
			request = "wg-port-recovery-demo-retired-attempt"
		}
		if resource, ok := payload.(TransportResource); ok && resource.WireGuardPeerPorts != nil {
			request = "wg-peer-port-demo-remote-trial"
		}
		material := f.sign(t, 1, U64(len(history)+1), previous, request, operation, kind, id, payload, dependencies...)
		body, id, err := EncodeMaterial(material)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runtime.Authority.PutMaterial(body); err != nil {
			t.Fatal(err)
		}
		history = append(history, material)
		if operation == "resource.put" && !strings.HasPrefix(request, wgPeerPortPrefix) {
			path, _ := runtime.Authority.materialPath(id)
			if err := unix.Setxattr(path, receptionAttribute, binary.BigEndian.AppendUint64(nil, uint64(fixture.now.Add(-10*time.Minute).UnixNano())), 0); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	endpoint := EndpointGeneration{ID: "demo-endpoint", Generation: 1, OwnerControlID: f.members[1].ControlID, Host: "demo.example", Port: 443, ServerName: "demo.example", SPKISHA256: configs[0].GenesisID, CertificateDigest: configs[0].GenesisID, Modes: []string{"bootstrap", "device"}, State: "prepared"}
	prepared := appendFact("endpoint.put", "endpoint", endpoint.ID, endpoint)
	endpoint.State = "serving"
	serving := appendFact("endpoint.put", "endpoint", endpoint.ID, endpoint, prepared)
	resources := relayProjectionFixture(t).NetworkIntent.Resources
	for _, id := range []string{"demo-entry", "demo-exit"} {
		invite := Invite{ID: id + "-invite", GenesisDigest: configs[0].GenesisID, IssuerControlID: f.members[1].ControlID, DeviceID: id, Name: id, Responsibilities: []string{"forward"}, PolicyIDs: []string{}, Medium: "ssh", Endpoint: endpoint, ExpiresAt: fixture.now.Add(time.Hour).UnixMilli()}
		issued := appendFact("invite.issue", "invite", invite.ID, invite, serving)
		seed := sha256.Sum256([]byte(id))
		key := ed25519.NewKeyFromSeed(seed[:])
		fixture.keys[id] = key
		public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		binding := EnrollmentBind{TransactionID: invite.ID, InviteMaterialID: issued, ClaimRequestID: id + "-claim", DevicePublicKey: public, Platform: "linux"}
		bound := appendFact("invite.bind", "invite", invite.ID, binding, issued)
		device := DeviceAuthorization{ID: id, Name: id, Platform: "linux", DevicePublicKey: public, Responsibilities: []string{"forward"}, PolicyIDs: []string{}, DistributionURLs: []string{}, RuntimeKey: base64.RawURLEncoding.EncodeToString(seed[:]), TransactionID: invite.ID, InviteMaterialID: issued, BindingMaterialID: bound}
		for _, resource := range resources {
			if resource.Kind == "wireguard" && resource.OwnerNodeID == id {
				device.WireGuardPublicKey = *resource.Authentication.PublicKey
			}
		}
		joined := appendFact("device.join", "device", id, device, bound)
		for _, resource := range resources {
			if resource.Kind == "wireguard" && resource.OwnerNodeID == id {
				appendFact("resource.put", "resource", resource.ID, resource, joined)
			}
		}
	}
	if foreignTrial {
		p := runtime.Authority.Snapshot()
		link := testDerivedLink(t, p, "demo-entry", "demo-exit")
		resource := wgPortRecoveryResource(p, link.ResourceID)
		target, _ := p.CurrentTarget("resource", resource.ID)
		source, _ := p.CurrentTarget("device", link.FromNodeID)
		owner, _ := p.CurrentTarget("device", link.ToNodeID)
		appendFact("resource.put", "resource", resource.ID, withPeerPort(resource, link.FromNodeID, resource.DialPort+1),
			target.MaterialIDs[0], source.MaterialIDs[0], owner.MaterialIDs[0])
	}
	fixture.p = runtime.Authority.Snapshot()
	fixture.link = testDerivedLink(t, fixture.p, "demo-entry", "demo-exit")
	for index, before := range []time.Duration{41 * time.Second, 21 * time.Second, time.Second} {
		at := fixture.now.Add(-before)
		report := fixture.report(t, fixture.link.FromNodeID, U64(index+1), at, []Observation{fixture.sample(t, fixture.link, at, "unavailable")})
		if err := runtime.Reports.Put(report, base64.RawURLEncoding.EncodeToString(fixture.keys[report.DeviceID].Public().(ed25519.PublicKey))); err != nil {
			t.Fatal(err)
		}
	}
	report := fixture.report(t, fixture.link.ToNodeID, 1, fixture.now, []Observation{})
	if err := runtime.Reports.Put(report, base64.RawURLEncoding.EncodeToString(fixture.keys[report.DeviceID].Public().(ed25519.PublicKey))); err != nil {
		t.Fatal(err)
	}
	return server, fixture
}

func TestChromeWGIngressDeviceEditorReadsAndSavesCorrespondingRanges(t *testing.T) {
	server, fixture := remoteWGRecoveryFixture(t, false)
	resource := wgPortRecoveryResource(fixture.p, fixture.link.ResourceID)
	hy2 := hy2ProjectionFixture(t).NetworkIntent.Resources[0]
	hy2.OwnerNodeID, hy2.DialHost, hy2.DialPort = resource.OwnerNodeID, resource.DialHost, resource.DialPort+2
	owner, _ := fixture.p.CurrentTarget("device", resource.OwnerNodeID)
	body, err := EncodeOperation(Operation{Schema: 3, RequestID: "demo-wg-ingress-existing-hy2", Operation: "resource.put", TargetKind: "resource", TargetID: hy2.ID, Dependencies: owner.MaterialIDs, Payload: hy2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.Runtime.Submit(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	first := ReleaseDigest([]byte("demo-revision-first"))
	view := WireGuardIngressReadback{ResourceID: resource.ID, Revision: first, DialHost: resource.DialHost,
		DialPort: resource.DialPort, ConfiguredPort: 50000, ListenPort: 50000, Ingress: []localconfig.IngressMapping{}}
	var saved atomic.Bool
	server.SSH = recoveryManagementFixture{run: func(script string) ([]byte, error) {
		text := strings.ReplaceAll(script, `'"'"'`, "'")
		_, rest, found := strings.Cut(text, "CHANGE=bytes.fromhex('")
		raw, _, _ := strings.Cut(rest, "')")
		body, err := hex.DecodeString(raw)
		if !found || err != nil {
			return nil, fmt.Errorf("missing mapping edit")
		}
		if string(body) != "null" {
			var edit WireGuardIngressEdit
			if err := DecodeCanonical(body, &edit, ContractDecodeLimits{MaxBytes: 8192, MaxDepth: 8, MaxItems: 128}); err != nil {
				return nil, err
			}
			if edit.Revision != first || len(edit.Ingress) != 1 || edit.Ingress[0].HostPorts.First != 50000 ||
				edit.Ingress[0].HostPorts.Last != 50001 || edit.Ingress[0].PublicPorts.Last != resource.DialPort+1 {
				return nil, fmt.Errorf("wrong corresponding port ranges")
			}
			view.Ingress, view.Revision = edit.Ingress, ReleaseDigest([]byte("demo-revision-next"))
			saved.Store(true)
		}
		return CanonicalEncode(view)
	}}
	host := httptest.NewServer(server.AdminHandler())
	defer host.Close()
	debug := openCommandChrome(t, host.URL+"/devices/"+resource.OwnerNodeID)
	waitChromeEvaluation(t, debug, "!!document.querySelector('#device-wg-ingress')")
	chromeDo(t, debug, `(()=>{const panel=document.querySelector('#device-wg-ingress');panel.open=true;panel.querySelector('button').click();return true})()`)
	waitChromeEvaluation(t, debug, "!!document.querySelector('[data-wg-ingress-form]')")
	submitRange := func(last int, local string) {
		chromeDo(t, debug, fmt.Sprintf(`(()=>{const form=document.querySelector('[data-wg-ingress-form]');form.elements.setup_wg_ranges.value=%q;form.elements.setup_wg_local_ranges.value=%q;form.requestSubmit();return true})()`, fmt.Sprintf("%d-%d", resource.DialPort, last), local))
	}
	submitRange(resource.DialPort+1, "50000")
	waitChromeEvaluation(t, debug, `document.querySelector('[data-wg-ingress-form] [role="alert"]')?.textContent.includes('same number of ports')`)
	submitRange(hy2.DialPort, "50000-50002")
	waitChromeEvaluation(t, debug, `document.querySelector('[data-wg-ingress-form] [role="alert"]')?.textContent.includes('contains the assigned Hy2 public UDP port')`)
	if saved.Load() {
		t.Fatal("conflicting public mapping reached the node")
	}
	submitRange(resource.DialPort+1, "50000-50001")
	waitChromeEvaluation(t, debug, `document.querySelector('[data-wg-ingress-form] [role="alert"]')?.textContent.includes('Mapping saved')`)
	if !saved.Load() {
		t.Fatal("device edit did not reach the authenticated management transport")
	}
}
