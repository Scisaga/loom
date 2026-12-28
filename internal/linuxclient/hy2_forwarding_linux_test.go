package linuxclient

import (
	"context"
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
	"strconv"
	"testing"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/internal/localconfig"
)

func TestNativeHy2PeerAlternateKeepsAnotherPeerOnPrimary(t *testing.T) {
	executable := os.Getenv("LOOM_LINUX_MIXED_EXECUTABLE")
	if executable == "" {
		t.Skip("requires the reviewed native binary in a dedicated user and network namespace")
	}
	for i, name := range []string{"user", "net"} {
		current, err := os.Stat("/proc/self/ns/" + name)
		parent, parentErr := initialNamespaceInfo(name, i)
		if err != nil || parentErr != nil || os.SameFile(current, parent) {
			t.Fatal("Hy2 forwarding tests require private namespaces")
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
	for _, host := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		run("ip", "address", "add", host+"/32", "dev", "lo")
		t.Cleanup(func() { run("ip", "address", "del", host+"/32", "dev", "lo") })
	}

	projection, _, inputPath, at := nativeProjectionFixture(t, 3*time.Minute)
	owner, failing, healthy := "demo-entry", "demo-exit", "demo-spare"
	var hy2 control.TransportResource
	for _, resource := range projection.NetworkIntent.Resources {
		if resource.Kind == "hysteria2" {
			hy2 = resource
		}
	}
	// The native Hy2 server and both senders are deliberately WG-free.
	projection.NetworkIntent = control.EmptyNetworkIntent()
	projection.NetworkIntent.Resources = []control.TransportResource{hy2}
	projection.DeviceAuthorizations = slices.DeleteFunc(projection.DeviceAuthorizations, func(node control.DeviceAuthorization) bool { return node.ID == "demo-access" })
	for i := range projection.DeviceAuthorizations {
		projection.DeviceAuthorizations[i].WireGuardPublicKey = ""
		projection.DeviceAuthorizations[i].Responsibilities = []string{"forward"}
	}
	spare := projection.DeviceAuthorizations[0]
	spare.ID, spare.Name = healthy, healthy
	seed := sha256.Sum256([]byte(healthy))
	spare.RuntimeKey, spare.DevicePublicKey = base64.RawURLEncoding.EncodeToString(seed[:]), base64.RawURLEncoding.EncodeToString(seed[:])
	projection.DeviceAuthorizations = append(projection.DeviceAuthorizations, spare)

	const alternate = 44944
	run("nft", "add", "table", "inet", "demo_hy2")
	t.Cleanup(func() { run("nft", "delete", "table", "inet", "demo_hy2") })
	// A loopback OUTPUT drop returns EPERM to sendmsg. Drop on INPUT so
	// the sender must notice the missing response on an otherwise valid socket.
	run("nft", "add", "chain", "inet", "demo_hy2", "blocked", "{ type filter hook input priority -150; policy accept; }")
	run("nft", "add", "rule", "inet", "demo_hy2", "blocked", "ip", "saddr", "192.0.2.11", "udp", "dport", strconv.Itoa(hy2.DialPort), "drop")
	run("nft", "add", "rule", "inet", "demo_hy2", "blocked", "ip", "saddr", "192.0.2.12", "udp", "dport", strconv.Itoa(alternate), "drop")

	var input ResourceInputs
	if err := readStrict(inputPath, 1<<20, &input); err != nil {
		t.Fatal(err)
	}
	input.Listeners = slices.DeleteFunc(input.Listeners, func(listener ResourceListenerInput) bool { return listener.ResourceID != hy2.ID })
	input.Ingress = []localconfig.IngressMapping{{Purpose: "wireguard", Protocol: "udp", PublicHost: hy2.DialHost, HostAddress: hy2.DialHost,
		PublicPorts: localconfig.PortRange{First: alternate, Last: alternate + 1}, HostPorts: localconfig.PortRange{First: alternate, Last: alternate + 1}}}
	if err := atomicJSON(inputPath, input); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	startNativeTCPFixtureNode(t, ctx, projection, owner, inputPath, executable, "", at, false)
	probe := func(p control.Projection, sender, source string, wantPort int, wantSuccess bool) {
		t.Helper()
		view, err := control.ProjectDeviceView(p, sender)
		if err != nil {
			t.Fatal(err)
		}
		execution, err := control.ProjectDeviceCandidates(view, nil)
		if err != nil || len(execution.Links) != 2 {
			t.Fatal("unexpected Hy2 relay graph", err)
		}
		var link control.NetworkLink
		for _, candidate := range execution.Links {
			if candidate.FromNodeID == sender {
				link = candidate
			}
		}
		if link.ProbeTarget.Port != wantPort || link.ProbeTarget.Action != "hysteria2_echo" {
			t.Fatal("Hy2 was projected onto a different port")
		}
		dialer := &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}}
		dial := control.WithEndpointDialer(ctx, dialer.DialContext)
		timing := clientadapter.MeasurementTiming{ActivePeriod: time.Second, IdlePeriod: time.Second, SuccessValidity: time.Minute, FailureValidity: time.Second, RoundTimeout: 2 * time.Second}
		values, err := clientadapter.ObserveNodeMeasurements(dial, execution, []string{link.ID}, nil, "demo-hy2-net", time.Now, timing, nil)
		success := slices.ContainsFunc(values, func(sample control.Observation) bool {
			return sample.LinkID == link.ID && sample.Result == "available" && sample.HY2Transfer != nil &&
				sample.Target == net.JoinHostPort(hy2.DialHost, strconv.Itoa(wantPort))
		})
		if err != nil || success != wantSuccess {
			t.Fatalf("Hy2 probe for %s on %d returned %v, want success %v: %v", sender, wantPort, success, wantSuccess, err)
		}
	}
	probe(projection, healthy, "192.0.2.12", hy2.DialPort, true)
	probe(projection, failing, "192.0.2.11", hy2.DialPort, false)

	hy2.Hysteria2PeerPorts = &[]control.TransportPeerPort{{SourceNodeID: failing, Port: alternate}}
	projection.NetworkIntent.Resources = []control.TransportResource{hy2}
	ownerView, err := control.ProjectDeviceView(projection, owner)
	if err != nil {
		t.Fatal(err)
	}
	executions, err := prepareResourceExecutions(ownerView, inputPath, at)
	if err != nil {
		t.Fatal(err)
	}
	forwarding, err := desiredUDPForwarding(executions, inputPath)
	if err != nil {
		t.Fatal(err)
	}
	options := Options{Config: filepath.Join(t.TempDir(), "runtime.json"), SingBox: executable}
	forwarders := udpForwarders{}
	defer func() {
		if err := forwarders.reconcile(context.Background(), options, nil); err != nil {
			t.Error(err)
		}
	}()
	if err := forwarders.reconcile(ctx, options, forwarding.listeners); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(forwarding.readback(hy2.ID, forwarders), []int{alternate}) {
		t.Fatal("Hy2 did not acquire the exact alternate socket")
	}
	probe(projection, failing, "192.0.2.11", alternate, true)
	probe(projection, healthy, "192.0.2.12", hy2.DialPort, true)
	if err := forwarders.reconcile(ctx, options, nil); err != nil {
		t.Fatal(err)
	}
	alias := netip.AddrPortFrom(netip.MustParseAddr(hy2.DialHost), alternate)
	socket, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(alias))
	if err != nil {
		t.Fatal("obsolete Hy2 alternate still owns the UDP socket", err)
	}
	socket.Close()
}
