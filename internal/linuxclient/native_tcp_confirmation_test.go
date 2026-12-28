package linuxclient

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

// Exercise the normal Mixed handshake over access -> forward -> egress. A
// closed final target must never receive a successful SOCKS5 reply from either
// native first-hop protocol. The caller supplies its name to avoid capture's
// optional IP sniff (which can itself acknowledge a SOCKS request on Read).
// HTTP CONNECT's optimistic 200 is not evidence of a downstream dial.
func TestNativeMixedTwoHopConnectWaitsForTarget(t *testing.T) {
	for _, finalTransport := range []string{"wireguard", "hysteria2"} {
		t.Run(finalTransport, func(t *testing.T) { testNativeMixedTwoHopConnectWaitsForTarget(t, finalTransport) })
	}
}

func testNativeMixedTwoHopConnectWaitsForTarget(t *testing.T, finalTransport string) {
	t.Helper()
	executable := os.Getenv("LOOM_LINUX_MIXED_EXECUTABLE")
	if executable == "" {
		t.Skip("requires the reviewed native executable in an isolated namespace")
	}
	business := isolatedPublicFixtureAddress(t)
	p, keys, input, at := nativeProjectionFixture(t)
	for i := range p.DeviceAuthorizations {
		p.DeviceAuthorizations[i].DNSServers = []string{"127.0.0.1"}
	}
	dns, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal("could not start the isolated authenticated resolver")
	}
	defer dns.Close()
	go func() {
		var buffer [2048]byte
		for {
			n, peer, err := dns.ReadFrom(buffer[:])
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			query.Response, query.RecursionAvailable = true, true
			if question.Name.String() == "demo-target.example." {
				if question.Type == dnsmessage.TypeA {
					query.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: business.As4()}}}
				}
			} else {
				query.RCode = dnsmessage.RCodeNameError
			}
			if body, err := query.Pack(); err == nil {
				_, _ = dns.WriteTo(body, peer)
			}
		}
	}()
	var inputs ResourceInputs
	if err := readStrict(input, 1<<20, &inputs); err != nil {
		t.Fatal(err)
	}
	if finalTransport == "hysteria2" {
		p.NetworkIntent.Resources = slices.DeleteFunc(p.NetworkIntent.Resources, func(resource control.TransportResource) bool {
			return resource.OwnerNodeID == "demo-exit"
		})
		for _, resource := range p.NetworkIntent.Resources {
			if resource.Kind == "hysteria2" {
				var listener ResourceListenerInput
				for _, current := range inputs.Listeners {
					if current.ResourceID == resource.ID {
						listener = current
						break
					}
				}
				if listener.CertificateFile == "" || listener.KeyFile == "" {
					t.Fatal("Hy2 fixture lost its original protected TLS references")
				}
				resource.ID, resource.OwnerNodeID, resource.ListenerID = "demo-exit-hy2", "demo-exit", "demo-exit-hy2"
				p.NetworkIntent.Resources = append(p.NetworkIntent.Resources, resource)
				listener.ResourceID = resource.ID
				inputs.Listeners = append(inputs.Listeners, listener)
				break
			}
		}
		sort.Slice(p.NetworkIntent.Resources, func(i, j int) bool { return p.NetworkIntent.Resources[i].ID < p.NetworkIntent.Resources[j].ID })
		sort.Slice(inputs.Listeners, func(i, j int) bool { return inputs.Listeners[i].ResourceID < inputs.Listeners[j].ResourceID })
	}
	for i := range p.NetworkIntent.Resources {
		resource := &p.NetworkIntent.Resources[i]
		probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal("could not allocate an isolated transport port")
		}
		resource.DialHost = "127.0.0.1"
		resource.DialPort = probe.LocalAddr().(*net.UDPAddr).Port
		if err := probe.Close(); err != nil {
			t.Fatal(err)
		}
		for j := range inputs.Listeners {
			if inputs.Listeners[j].ResourceID != resource.ID {
				continue
			}
			if resource.Kind == "wireguard" {
				inputs.Listeners[j].ListenPort = resource.DialPort
			} else {
				inputs.Listeners[j].Listen = net.JoinHostPort(resource.DialHost, fmt.Sprint(resource.DialPort))
			}
		}
	}
	if err := atomicJSON(input, inputs); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	var source control.DeviceView
	var sourceConfig, exitConfig string
	exitAPI := "127.0.0.2:61800"
	for _, id := range []string{"demo-exit", "demo-entry", "demo-access"} {
		if id == "demo-exit" && finalTransport == "hysteria2" {
			_, exitConfig = startNativeTCPFixtureNode(t, ctx, p, id, input, executable, keys[id], at, true, exitAPI)
			continue
		}
		view, config := startNativeTCPFixtureNode(t, ctx, p, id, input, executable, keys[id], at, id == "demo-access")
		if id == "demo-access" {
			source, sourceConfig = view, config
		}
	}
	selector, err := NewHTTPSelector(sourceConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := waitSelector(ctx, selector, []string{"access"}); err != nil {
		t.Fatal(err)
	}
	// Match the normal supervisor's permission/description preparation before
	// selecting a path. A successful CAS does not install missing descriptors.
	if err := selector.ApplyRuntimePermissions(ctx, sourceConfig); err != nil {
		t.Fatal("current native permissions were not confirmed", err)
	}
	if ready, err := selector.ReconcileRuntimeResources(ctx, sourceConfig); err != nil || !ready {
		t.Fatal("current native resource descriptions were not confirmed", err)
	}
	execution, err := control.ProjectDeviceCandidates(source, []string{"demo-policy"})
	if err != nil || len(execution.Routes) != 2 {
		t.Fatal("expected exactly two authorized first-hop transports", err)
	}
	routes, graphs, err := clientadapter.AccessRoutingInputs(source, []string{"demo-policy"})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := clientadapter.NativeExecutionSpec(source, routes, graphs, "demo-policy")
	if err != nil {
		t.Fatal("native observation execution binding failed", err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(business.String(), "0"))
	if err != nil {
		t.Fatal("could not start the isolated ordinary target")
	}
	defer listener.Close()
	namedTarget := func(address net.Addr) string {
		t.Helper()
		_, port, err := net.SplitHostPort(address.String())
		if err != nil {
			t.Fatal("isolated target address was not canonical")
		}
		return net.JoinHostPort("demo-target.example", port)
	}
	silent, err := net.Listen("tcp", net.JoinHostPort(business.String(), "0"))
	if err != nil {
		t.Fatal("could not start the silent ordinary target")
	}
	defer silent.Close()
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			// A target's TCP handshake is enough; it need not send or
			// receive any application byte to confirm the proxy connection.
			go func() { defer conn.Close(); _, _ = io.Copy(io.Discard, conn) }()
		}
	}()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := io.WriteString(conn, "demo-ready\n"); err == nil {
					_, _ = io.Copy(conn, conn)
				}
			}()
		}
	}()
	dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:1080", nil, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal("could not construct the ordinary Mixed SOCKS5 caller")
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		t.Fatal("ordinary SOCKS5 dial must respect the caller deadline")
	}
	connect := func(target string) (net.Conn, *bufio.Reader, bool) {
		t.Helper()
		// The native path has an eight-second setup budget. A client-side
		// timeout cannot count as a confirmed refusal at the final target.
		dialContext, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		conn, err := contextDialer.DialContext(dialContext, "tcp", target)
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			if dialContext.Err() != nil {
				t.Fatal("caller expired before native confirmation")
			}
			return nil, nil, false
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		return conn, bufio.NewReader(conn), true
	}
	for _, candidate := range execution.Routes {
		// Each selection must observe its own fresh target failure.
		closed, err := net.Listen("tcp", net.JoinHostPort(business.String(), "0"))
		if err != nil {
			t.Fatal("could not reserve the unavailable target")
		}
		closedTarget := namedTarget(closed.Addr())
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}

		choice := protocol.RouteChoice{EntryNodeID: candidate.EntryNodeID, FirstResourceID: candidate.FirstResourceID, FinalExit: candidate.FinalExit}
		if choice.EntryNodeID != "demo-entry" || choice.FinalExit != "demo-exit" {
			t.Fatal("fixture escaped its required forward and fixed final exit")
		}
		previous, err := selector.ReadSelection(ctx, "access")
		if err != nil {
			t.Fatal(err)
		}
		applied, err := selector.ApplySelection(ctx, previous, clientmodel.Selection{Scope: "access", PolicyID: candidate.PolicyID, CandidateID: candidate.ID, Targets: map[string]string{}, Choices: map[string]protocol.RouteChoice{candidate.ID: choice}})
		if err != nil {
			t.Fatal("normal complete selection was not accepted", err)
		}
		stream, reader, accepted := connect(namedTarget(listener.Addr()))
		if !accepted {
			t.Fatal("two-hop ordinary connection failed", candidate.FirstResourceID)
		}
		defer stream.Close()
		if banner, err := reader.ReadString('\n'); err != nil || banner != "demo-ready\n" {
			t.Fatal("confirmation waited for application input or consumed its first byte")
		}
		if exitConfig != "" {
			packet, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(business, 0)))
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			exerciseFixedExitDatagrams(t, packet, func(address string) (*net.TCPConn, error) {
				addr, err := net.ResolveTCPAddr("tcp4", address)
				if err != nil {
					return nil, err
				}
				return net.DialTCP("tcp4", nil, addr)
			}, func(address string) (*net.UDPConn, error) {
				addr, err := net.ResolveUDPAddr("udp4", address)
				if err != nil {
					return nil, err
				}
				return net.DialUDP("udp4", nil, addr)
			}, "demo-target.example", func() {
				changeIndependentExitListener(t, ctx, p, inputs, at, exitAPI, exitConfig)
			})
		}
		failed, _, accepted := connect(closedTarget)
		if failed != nil {
			failed.Close()
		}
		if accepted {
			t.Fatal("proxy reported success before the final target connected", candidate.FirstResourceID)
		}
		_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(stream, "demo-still-open\n"); err != nil {
			t.Fatal("failed new dial closed an established connection")
		}
		if reply, err := reader.ReadString('\n'); err != nil || reply != "demo-still-open\n" {
			t.Fatal("existing two-hop connection did not survive another dial failure")
		}
		next, nextReader, accepted := connect(namedTarget(listener.Addr()))
		if !accepted {
			t.Fatal("failed dial closed the shared transport")
		}
		if banner, err := nextReader.ReadString('\n'); err != nil || banner != "demo-ready\n" {
			t.Fatal("subsequent connection lost its confirmation or first byte")
		}
		next.Close()
		silentStream, _, accepted := connect(namedTarget(silent.Addr()))
		if !accepted {
			t.Fatal("connection confirmation required an application response")
		}
		silentStream.Close()
		body, err := selector.ReadNativeObservations(ctx)
		if err != nil {
			t.Fatal("actual native TCP outcomes were not readable", err)
		}
		memory, err := clientmodel.ConfirmSelection(clientmodel.SelectionMemory{PolicyID: candidate.PolicyID, NetworkGeneration: "demo-network"}, applied, 0)
		if err != nil {
			t.Fatal(err)
		}
		memory = clientadapter.BindNativeSelection(memory, applied, "demo-network", spec)
		state := clientadapter.State{Preference: clientmodel.Preference{Schema: 3, PolicyID: candidate.PolicyID}, NetworkGeneration: "demo-network", NativeExecutionSpec: spec, SelectionMemory: map[string]clientmodel.SelectionMemory{"access": memory}}
		observations, err := clientadapter.ConsumeNativeObservations(body, state, routes, time.Now())
		if err != nil {
			t.Fatal("actual TCP results could not enter the shared consumer", err)
		}
		// A fixed exit can complete an open on another authorized first
		// hop. The raw event must name that actual path. Only outcomes
		// belonging to the selection can reach its observation memory.
		events, err := clientadapter.DecodeNativeObservations(body)
		if err != nil {
			t.Fatal(err)
		}
		rawSuccess, rawFailure := false, false
		expectSuccess, expectFailure := false, false
		for _, event := range events {
			if event.Revision != applied.Revision {
				continue
			}
			permitted := false
			for _, route := range execution.Routes {
				if event.CandidateID == route.ID && event.PolicyID == candidate.PolicyID && route.FinalExit == candidate.FinalExit {
					permitted = true
				}
			}
			if !permitted {
				t.Fatal("native TCP event named a path outside the selected exit")
			}
			succeeded := event.Target == namedTarget(listener.Addr()) && event.Result == "available"
			failed := event.Target == closedTarget && event.Result == "unavailable"
			rawSuccess = rawSuccess || succeeded
			rawFailure = rawFailure || failed
			if event.CandidateID == candidate.ID {
				expectSuccess = expectSuccess || succeeded
				expectFailure = expectFailure || failed
			}
		}
		foundSuccess, foundFailure := false, false
		for _, value := range observations {
			if value.CandidateID != candidate.ID || value.Action != "tcp_connect" {
				t.Fatal("TCP outcome was relabeled")
			}
			foundSuccess = foundSuccess || value.Target == namedTarget(listener.Addr()) && value.Result == "available"
			foundFailure = foundFailure || value.Target == closedTarget && value.Result == "unavailable"
		}
		if !rawSuccess || !rawFailure || foundSuccess != expectSuccess || foundFailure != expectFailure {
			t.Fatal("target outcome was missing or attributed to the wrong carrier")
		}
	}
}

func startNativeTCPFixtureNode(t *testing.T, ctx context.Context, p control.Projection, id, input, executable, key string, at time.Time, exposeAPI bool, apiAddress ...string) (control.DeviceView, string) {
	t.Helper()
	view, err := control.ProjectDeviceView(p, id)
	if err != nil {
		t.Fatal(id, err)
	}
	executions, err := prepareResourceExecutions(view, input, at)
	if err != nil {
		t.Fatal(id, err)
	}
	config, err := nodeRuntimeConfig(view, "demo-local-secret", nil, "mixed", executions)
	if err != nil {
		t.Fatal(id, err)
	}
	config, err = appendNativeWireGuard(config, view, fixtureWGReceiver(t, view, executions), nil, key)
	if err != nil {
		t.Fatal(id, err)
	}
	if len(apiAddress) == 1 {
		config = strings.Replace(config, `"external_controller":"127.0.0.1:61800"`, `"external_controller":"`+apiAddress[0]+`"`, 1)
	}
	if !exposeAPI {
		// Only access owns this fixture's local diagnostic/API ports.
		var document map[string]json.RawMessage
		var experimental map[string]json.RawMessage
		var inbounds []struct {
			Tag string `json:"tag"`
		}
		var rawInbounds []json.RawMessage
		if json.Unmarshal([]byte(config), &document) != nil || json.Unmarshal(document["experimental"], &experimental) != nil || json.Unmarshal(document["inbounds"], &inbounds) != nil || json.Unmarshal(document["inbounds"], &rawInbounds) != nil {
			t.Fatal("invalid rendered fixture facilities")
		}
		delete(experimental, "clash_api")
		kept := []json.RawMessage{}
		for i, inbound := range inbounds {
			if inbound.Tag != control.LinkProbeInbound {
				kept = append(kept, rawInbounds[i])
			}
		}
		document["experimental"], _ = json.Marshal(experimental)
		document["inbounds"], _ = json.Marshal(kept)
		body, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		config = string(body)
	}
	if err := preflightRuntimeConfig(executable, config); err != nil {
		t.Fatal(id, err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "config.json")
	if exposeAPI {
		if err := writeNativeResourceConfig(path, config); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := writeConfig(path, config); err != nil {
			t.Fatal(err)
		}
	}
	log, err := os.OpenFile(filepath.Join(root, "runtime.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "run", "-c", path)
	command.Dir, command.Stdout, command.Stderr = root, log, log
	if err := command.Start(); err != nil {
		log.Close()
		t.Fatal(id, err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	t.Cleanup(func() {
		if err := stopProcess(command, done); err != nil {
			t.Error("isolated native process termination was not confirmed")
		}
		log.Close()
	})
	if err := waitTransportResources(ctx, view, executions, command.Process.Pid, time.Now, done); err != nil {
		body, _ := os.ReadFile(log.Name())
		t.Fatalf("%s did not start its actual transport listeners: %v; diagnostics: %s", id, err, body)
	}
	return view, config
}

// This runs after both streams reached their original exit. Only the exit
// sees the extra listener. Neither the access selector nor the forwarder
// receives a new path that could hide a broken existing connection.
func changeIndependentExitListener(t *testing.T, ctx context.Context, p control.Projection, inputs ResourceInputs, at time.Time, api, original string) {
	t.Helper()
	s, err := NewHTTPSelector(strings.Replace(original, api, "127.0.0.1:61800", 1))
	if err != nil {
		t.Fatal(err)
	}
	s.SetDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, api)
	})
	if err := s.ApplyRuntimePermissions(ctx, original); err != nil {
		t.Fatal(err)
	}
	if ready, err := s.ReconcileRuntimeResources(ctx, original); err != nil || !ready {
		t.Fatal("initial exit resources unavailable", err)
	}
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	listen := probe.LocalAddr().String()
	port := probe.LocalAddr().(*net.UDPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	const old = "demo-exit-hy2"
	const add = "demo-extra-hy2"
	for _, resource := range p.NetworkIntent.Resources {
		if resource.ID == old {
			resource.ID, resource.ListenerID, resource.DialPort = add, add, port
			p.NetworkIntent.Resources = append(slices.Clone(p.NetworkIntent.Resources), resource)
			break
		}
	}
	for _, l := range inputs.Listeners {
		if l.ResourceID == old {
			l.ResourceID, l.Listen = add, listen
			inputs.Listeners = append(slices.Clone(inputs.Listeners), l)
			break
		}
	}
	sort.Slice(p.NetworkIntent.Resources, func(i, j int) bool { return p.NetworkIntent.Resources[i].ID < p.NetworkIntent.Resources[j].ID })
	sort.Slice(inputs.Listeners, func(i, j int) bool { return inputs.Listeners[i].ResourceID < inputs.Listeners[j].ResourceID })
	path := filepath.Join(t.TempDir(), "listeners.json")
	if err := atomicJSON(path, inputs); err != nil {
		t.Fatal(err)
	}
	view, err := control.ProjectDeviceView(p, "demo-exit")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := prepareResourceExecutions(view, path, at)
	if err != nil || len(ex) != 2 {
		t.Fatal("missing second exit listener", err)
	}
	next, err := nodeRuntimeConfig(view, "demo-local-secret", nil, "mixed", ex)
	if err != nil {
		t.Fatal(err)
	}
	next = strings.Replace(next, `"external_controller":"127.0.0.1:61800"`, `"external_controller":"`+api+`"`, 1)
	apply := func(before, after string) {
		t.Helper()
		got, err := s.ApplyReceivingAuthorization(ctx, before, after)
		if err != nil || !got.Supported || !got.PermissionCurrent {
			t.Fatal("exit listener change failed", err)
		}
		if ready, err := s.ReconcileRuntimeResources(ctx, after); err != nil || !ready {
			t.Fatal("exit resources not confirmed", err)
		}
	}
	apply(original, next)
	addr, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := net.ListenUDP("udp4", addr); err == nil {
		duplicate.Close()
		t.Fatal("extra Hy2 socket was not acquired")
	}
	apply(next, original)
	reused, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal("extra Hy2 socket did not close", err)
	}
	blocked, err := s.ApplyReceivingAuthorization(ctx, original, next)
	if closeErr := reused.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil || blocked.PermissionCurrent || blocked.ResourcesReady {
		t.Fatal("bind failure was reported as current")
	}
	apply(original, next)
	apply(next, original)
}
