package linuxclient

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"testing"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/internal/localconfig"
)

func TestWGForwardingReusesLocalAlias(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	resource := control.TransportResource{ID: "demo-wg", Kind: "wireguard", DialHost: "demo-node.example", DialPort: 40000,
		Authentication:     control.ResourceAuthentication{PublicKey: &key},
		WireGuardPeerPorts: &[]control.TransportPeerPort{{SourceNodeID: "demo-a", Port: 40001}, {SourceNodeID: "demo-b", Port: 40001}}}
	input := ResourceListenerInput{ResourceID: resource.ID, ListenPort: 50000}
	ingress := []localconfig.IngressMapping{{Purpose: "wireguard", Protocol: "udp", PublicHost: resource.DialHost,
		HostAddress: "192.0.2.10", PublicPorts: localconfig.PortRange{First: 40000, Last: 40002}, HostPorts: localconfig.PortRange{First: 50000, Last: 50002}}}
	path := filepath.Join(t.TempDir(), "resource-inputs.json")
	if err := atomicJSON(path, ResourceInputs{Schema: 3, Listeners: []ResourceListenerInput{input}, Ingress: ingress}); err != nil {
		t.Fatal(err)
	}
	forward, err := desiredUDPForwarding([]resourceExecution{{resource: resource, input: input}}, path)
	if err != nil {
		t.Fatal(err)
	}
	if forward.listeners[netip.MustParseAddrPort("192.0.2.10:50001")] != netip.MustParseAddrPort("127.0.0.1:50000") ||
		len(forward.listeners) != 1 || len(forward.readback(resource.ID, nil)) != 0 {
		t.Fatal("sharing the alias did not yield one owned forwarder, or readiness was fabricated")
	}
}

func TestWGPeerPortChangeRemeasuresBothDirectionsOfOnlyThatPair(t *testing.T) {
	for _, resourceIndex := range []int{0, 1} {
		before := control.DeviceView{DeviceID: "demo-local", Resources: []control.TransportResource{
			{ID: "demo-local-wg", Kind: "wireguard", OwnerNodeID: "demo-local", DialPort: 50000},
			{ID: "demo-other-wg", Kind: "wireguard", OwnerNodeID: "demo-other", DialPort: 51000},
			{ID: "demo-spare-wg", Kind: "wireguard", OwnerNodeID: "demo-spare", DialPort: 52000},
		}}
		after := before
		after.Resources = slices.Clone(before.Resources)
		resource := &after.Resources[resourceIndex]
		peer := "demo-local"
		if resource.OwnerNodeID == before.DeviceID {
			peer = "demo-other"
		}
		resource.WireGuardPeerPorts = &[]control.TransportPeerPort{{SourceNodeID: peer, Port: resource.DialPort + 1}}
		unrelated := control.Observation{Level: "link", ResourceID: "demo-spare-wg"}
		previous := []control.Observation{{Level: "link", ResourceID: "demo-other-wg"}, unrelated}
		if kept := remeasureWGPeerLinks(previous, before, after); len(kept) != 1 || kept[0].ResourceID != unrelated.ResourceID {
			t.Fatal("an old result survived the port change or an unrelated link lost its observation", resource.ID)
		}
	}
}

func TestNativeWGPeerAlternateKeepsAnotherPeerOnPrimary(t *testing.T) {
	executable := os.Getenv("LOOM_LINUX_MIXED_EXECUTABLE")
	if executable == "" {
		t.Skip("requires the reviewed native binary in a dedicated user and network namespace")
	}
	for i, name := range []string{"user", "net"} {
		current, err := os.Stat("/proc/self/ns/" + name)
		parent, parentErr := initialNamespaceInfo(name, i)
		if err != nil || parentErr != nil || os.SameFile(current, parent) {
			t.Fatal("WG forwarding tests require private namespaces")
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("expected only loopback")
	}
	routes, err := exec.Command("ip", "-j", "route", "show").Output()
	var table []json.RawMessage
	if err != nil || json.Unmarshal(routes, &table) != nil || len(table) != 0 {
		t.Fatal("fixture has an external route")
	}
	run := func(name string, args ...string) {
		t.Helper()
		if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("isolated fixture setup failed: %v %s", err, output)
		}
	}
	run("ip", "link", "set", "lo", "up")
	for _, host := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		run("ip", "address", "add", host+"/32", "dev", "lo")
		t.Cleanup(func() { run("ip", "address", "del", host+"/32", "dev", "lo") })
	}
	// All these rules belong to the private fixture namespace. The same WG
	// socket remains reachable via its primary port for the other sender.
	run("nft", "add", "table", "inet", "demo_wg")
	t.Cleanup(func() { run("nft", "delete", "table", "inet", "demo_wg") })
	alternate := 51832
	alternateText := strconv.Itoa(alternate)
	// A loopback OUTPUT drop returns EPERM to sendmsg. Drop on INPUT so
	// the sender must notice the missing response on an otherwise valid socket.
	run("nft", "add", "chain", "inet", "demo_wg", "drop_ports", "{ type filter hook input priority -150; policy accept; }")
	run("nft", "add", "rule", "inet", "demo_wg", "drop_ports", "udp", "sport", "51821", "udp", "dport", "51822", "drop")
	run("nft", "add", "rule", "inet", "demo_wg", "drop_ports", "udp", "sport", "51824", "udp", "dport", alternateText, "drop")

	p, keys, input, at := nativeProjectionFixture(t)
	spare := p.DeviceAuthorizations[1]
	spare.ID, spare.Name = "demo-spare", "Demo spare"
	seed := sha256.Sum256([]byte(spare.ID))
	private, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	spare.WireGuardPublicKey = base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
	spare.DevicePublicKey = base64.RawURLEncoding.EncodeToString(seed[:])
	p.DeviceAuthorizations = append(p.DeviceAuthorizations, spare)
	p.DeviceAuthorizations[2].Responsibilities = []string{"forward", "internet_egress"}
	keys[spare.ID] = filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(keys[spare.ID], []byte(base64.StdEncoding.EncodeToString(seed[:])), 0600); err != nil {
		t.Fatal(err)
	}
	resource := control.TransportResource{ID: "demo-spare-wg", Kind: "wireguard", OwnerNodeID: spare.ID, ListenerID: "demo-spare-wg",
		DialHost: "192.0.2.13", DialPort: 51824, Authentication: control.ResourceAuthentication{PublicKey: &spare.WireGuardPublicKey, LocalAddresses: new([]string{"192.0.2.53/32"})}}
	addFixtureWGListeners(t, input, []control.TransportResource{resource})
	p.NetworkIntent.Resources = append(p.NetworkIntent.Resources, resource)
	sort.Slice(p.NetworkIntent.Resources, func(i, j int) bool { return p.NetworkIntent.Resources[i].ID < p.NetworkIntent.Resources[j].ID })
	var receiver control.TransportResource
	for i := range p.NetworkIntent.Resources {
		if p.NetworkIntent.Resources[i].ID == "demo-exit-wg" {
			p.NetworkIntent.Resources[i].WireGuardPeerPorts = &[]control.TransportPeerPort{{SourceNodeID: "demo-entry", Port: alternate}}
			receiver = p.NetworkIntent.Resources[i]
		}
	}
	var local ResourceInputs
	if err := readStrict(input, 1<<20, &local); err != nil {
		t.Fatal(err)
	}
	local.Ingress = []localconfig.IngressMapping{{Purpose: "wireguard", Protocol: "udp", PublicHost: receiver.DialHost,
		PublicPorts: localconfig.PortRange{First: receiver.DialPort, Last: alternate}, HostAddress: receiver.DialHost,
		HostPorts: localconfig.PortRange{First: receiver.DialPort, Last: alternate}}}
	if err := atomicJSON(input, local); err != nil {
		t.Fatal(err)
	}
	ownerView, err := control.ProjectDeviceView(p, receiver.OwnerNodeID)
	if err != nil {
		t.Fatal(err)
	}
	executions, err := prepareResourceExecutions(ownerView, input, at)
	if err != nil {
		t.Fatal(err)
	}
	forwarding, err := desiredUDPForwarding(executions, input)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	options := Options{Config: filepath.Join(t.TempDir(), "runtime.json"), SingBox: executable}
	forwarders := udpForwarders{}
	alias := netip.AddrPortFrom(netip.MustParseAddr(receiver.DialHost), uint16(alternate))
	if err := forwarders.reconcile(ctx, options, forwarding.listeners); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := forwarders.reconcile(context.Background(), options, nil); err != nil {
			t.Error(err)
		}
	}()
	if !slices.Equal(forwarding.readback(receiver.ID, forwarders), []int{alternate}) || len(forwarders) != 1 {
		t.Fatal("runtime did not apply the expected forwarding and readiness")
	}
	views := map[string]control.DeviceView{}
	diagnostics := map[string]context.Context{}
	apis := map[string]string{"demo-entry": "127.0.0.2:61800", "demo-exit": "127.0.0.3:61800", "demo-spare": "127.0.0.4:61800"}
	for _, id := range []string{"demo-entry", "demo-exit", "demo-spare"} {
		view, config := startNativeTCPFixtureNode(t, ctx, p, id, input, executable, keys[id], at, true, apis[id])
		diagnostic, err := clientadapter.NativeDiagnosticContext(ctx, "demo-local-secret", func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, apis[id])
		})
		if err != nil {
			t.Fatal(id, err)
		}
		selector, err := clientadapter.NativeDiagnosticSelector(diagnostic)
		if err != nil {
			t.Fatal(id, err)
		}
		if err := selector.ApplyRuntimePermissions(diagnostic, config); err != nil {
			t.Fatal(id, err)
		}
		if ready, err := selector.ReconcileRuntimeResources(diagnostic, config); err != nil || !ready {
			t.Fatal(id, "native resource descriptions were not confirmed", err)
		}
		views[id], diagnostics[id] = view, diagnostic
	}
	probe := func(from, to string) {
		t.Helper()
		view, err := control.ProjectDeviceCandidates(views[from], nil)
		if err != nil {
			t.Fatal(err)
		}
		view.Links = slices.DeleteFunc(view.Links, func(link control.NetworkLink) bool {
			return link.FromNodeID != from || link.ToNodeID != to || link.ProbeTarget.Action != "wireguard_echo"
		})
		if len(view.Links) != 1 {
			t.Fatal("fixture did not produce one scoped WG link", from, to)
		}
		id := view.Links[0].ID
		timing := clientadapter.MeasurementTiming{ActivePeriod: time.Second, IdlePeriod: time.Second, SuccessValidity: time.Minute, FailureValidity: time.Second, RoundTimeout: 4 * time.Second}
		observed, err := clientadapter.ObserveNodeMeasurements(diagnostics[from], view, []string{id}, nil, "demo-net", time.Now, timing, nil)
		if err != nil || !slices.ContainsFunc(observed, func(sample control.Observation) bool { return sample.LinkID == id && sample.Result == "available" }) {
			t.Fatalf("%s to %s did not complete the native WG probe: %v", from, to, err)
		}
	}
	probe("demo-spare", "demo-exit")
	probe("demo-entry", "demo-exit")
	probe("demo-exit", "demo-entry")
	if err := forwarders.reconcile(ctx, options, nil); err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(alias))
	if err != nil {
		t.Fatal("obsolete UDP forwarder still owns its socket", err)
	}
	socket.Close()
	probe("demo-spare", "demo-exit")
}
