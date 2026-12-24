package control_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"
	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/protocol"
)

// Exercise independent native paths through three real runtimes. All sockets
// bind to loopback or belong to WireGuard's userspace stack.
func TestNativeNodeServiceMixedTCPAndUDP(t *testing.T) {
	executable := os.Getenv("LOOM_SING_BOX_EXECUTABLE")
	if executable == "" {
		t.Skip("requires the built native executable")
	}
	for _, kind := range []string{"wireguard", "hysteria2"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			dir := t.TempDir()
			tcp, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			port := uint16(tcp.Addr().(*net.TCPAddr).Port)
			udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			go echoNodeServiceTCP(tcp)
			go echoNodeServiceUDP(udp)
			service := control.NodeService{NodeID: "demo-target", Loopback: "127.0.0.1", TCPPorts: []uint16{port}, UDPPorts: []uint16{port}}
			portGuard, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			resource := control.TransportResource{ID: "demo-resource", Kind: kind, OwnerNodeID: "demo-gateway", ListenerID: "demo-resource",
				DialHost: "127.0.0.1", DialPort: portGuard.LocalAddr().(*net.UDPAddr).Port, AccessEnabled: kind == "wireguard"}
			portGuard.Close()
			var tls control.TLSFiles
			if kind == "hysteria2" {
				resource.Authentication, tls = control.NodeServiceTestTLS(t, dir)
			}
			p := control.NodeServiceProjectionFixture(t, resource, service)
			sourceView, err := control.ProjectDeviceView(p, "demo-access")
			if err != nil || len(sourceView.NodeServiceRoutes) != 1 {
				t.Fatalf("missing source node route: %v", err)
			}
			address, err := sourceView.NodeServiceRoutes[0].Address(sourceView.NetworkID)
			if err != nil {
				t.Fatal(err)
			}
			dnsGuard, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			dnsAddress, dnsPort := dnsGuard.LocalAddr().String(), dnsGuard.LocalAddr().(*net.UDPAddr).Port
			dnsGuard.Close()
			mixedAddress := nativeNodeTestAddress(t)
			_, listenPort, _ := net.SplitHostPort(mixedAddress)
			mixedPort, _ := strconv.Atoi(listenPort)
			render := func() []map[string]any {
				gateway := nativeNodeConfig(t, p, resource.OwnerNodeID)
				if kind == "wireguard" {
					gateway["endpoints"].([]any)[0].(map[string]any)["listen_port"] = resource.DialPort
				} else {
					view, err := control.ProjectDeviceView(p, resource.OwnerNodeID)
					if err != nil {
						t.Fatal(err)
					}
					permissions, err := control.ReceiverExecutionOptions(view, resource.ID)
					if err != nil {
						t.Fatal(err)
					}
					users := []any{}
					for _, credential := range view.TransportCredentials {
						user, err := control.TransportCredentialUser(view.NetworkID, credential)
						if err != nil {
							t.Fatal(err)
						}
						users = append(users, map[string]any{"name": user, "password": credential.Credential})
					}
					gateway["inbounds"] = []any{map[string]any{"type": kind, "tag": control.ResourceInboundTag(resource.ID), "listen": resource.DialHost,
						"listen_port": resource.DialPort, "execution": permissions, "users": users,
						"tls": map[string]any{"enabled": true, "certificate_path": tls.CertificateFile, "key_path": tls.KeyFile}}}
				}
				target := nativeNodeConfig(t, p, service.NodeID)
				source := nativeNodeConfig(t, p, "demo-access")
				source["inbounds"] = []any{map[string]any{"type": "mixed", "tag": "demo-mixed", "listen": "127.0.0.1", "listen_port": mixedPort},
					map[string]any{"type": "direct", "tag": "demo-dns", "listen": "127.0.0.1", "listen_port": dnsPort}}
				routing := source["route"].(map[string]any)
				routing["rules"] = append([]any{map[string]any{"inbound": []string{"demo-dns"}, "action": "hijack-dns"}}, routing["rules"].([]any)...)
				body, err := json.Marshal(source)
				if err != nil {
					t.Fatal(err)
				}
				withDNS, err := clientadapter.WithOverlayDNS(string(body), sourceView.NodeServiceDNS(sourceView.PolicyIDs), true)
				if err != nil || json.Unmarshal([]byte(withDNS), &source) != nil {
					t.Fatalf("could not apply node DNS runtime: %v", err)
				}
				return []map[string]any{target, gateway, source}
			}
			initial := render()
			ids := []string{service.NodeID, resource.OwnerNodeID, "demo-access"}
			var nodes []*nativeNodeProcess
			for i, cfg := range initial {
				nodes = append(nodes, startNativeNode(t, ctx, executable, dir, ids[i], cfg))
			}
			gatewayAPI, selector := nodes[1].api, nodes[2].api
			choice := protocol.RouteChoice{EntryNodeID: resource.OwnerNodeID, FirstResourceID: resource.ID, FinalExit: resource.OwnerNodeID}
			selectNativeNodeService(t, ctx, selector, choice, true)
			name := service.NodeID + ".loom"
			endpoint := net.JoinHostPort(name, strconv.Itoa(int(port)))
			if err := testNodeServiceDNS(dnsAddress, name, address); err != nil {
				t.Fatal(err)
			}
			nativeNodeRetry(t, ctx, func() error { return testNodeServiceTCP(mixedAddress, endpoint) })
			if err := testNodeServiceTCP(mixedAddress, net.JoinHostPort(address.String(), strconv.Itoa(int(port)))); err != nil {
				t.Fatalf("internal address did not select the same Service: %v", err)
			}
			var channels []protocol.NodeServiceChannel
			if err := nativeNodeAPI(ctx, http.MethodGet, gatewayAPI+"/loom/node-services", nil, &channels); err != nil || len(channels) != 1 || channels[0].NodeID != service.NodeID || channels[0].Transport != kind {
				t.Fatalf("gateway did not read back the real receive channel: %+v %v", channels, err)
			}
			if err := testNodeServiceUDP(mixedAddress, name, port); err != nil {
				t.Fatal(err)
			}
			if err := testNodeServiceTCP(mixedAddress, net.JoinHostPort(name, strconv.Itoa(1+int(port)%65535))); err == nil {
				t.Fatal("unlisted port reached a node service")
			}
			testNodePortUpdate(t, ctx, mixedAddress, name, port, nodes, func(ports []uint16) []map[string]any {
				p.NetworkIntent.Services[0].NodeService.TCPPorts = ports
				return render()
			})
			selectNativeNodeService(t, ctx, selector, choice, false)
			if err := testNodeServiceTCP(mixedAddress, endpoint); err == nil {
				t.Fatal("disabled Service still opened a peer connection")
			}
			if err := nativeNodeAPI(ctx, http.MethodGet, gatewayAPI+"/loom/node-services", nil, &channels); err != nil || len(channels) != 1 {
				t.Fatal("disabling one source closed the target's authenticated channel", err)
			}
			selectNativeNodeService(t, ctx, selector, choice, true)
			nodes[0].stop()
			nativeNodeRetry(t, ctx, func() error {
				if err := nativeNodeAPI(ctx, http.MethodGet, gatewayAPI+"/loom/node-services", nil, &channels); err != nil {
					return err
				}
				if len(channels) != 0 {
					return errors.New("stopped target still appears attached")
				}
				return nil
			})
			if err := testNodeServiceTCP(mixedAddress, endpoint); err == nil {
				t.Fatal("offline target still opened a new flow")
			}
			startNativeNode(t, ctx, executable, dir, "demo-reconnected-target", initial[0])
			nativeNodeRetry(t, ctx, func() error { return testNodeServiceTCP(mixedAddress, endpoint) })
		})
	}
}

func testNodePortUpdate(t *testing.T, ctx context.Context, mixed, name string, port uint16, nodes []*nativeNodeProcess, render func([]uint16) []map[string]any) {
	t.Helper()
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	go echoNodeServiceTCP(other)
	added := uint16(other.Addr().(*net.TCPAddr).Port)
	endpoint := func(port uint16) string { return net.JoinHostPort(name, strconv.Itoa(int(port))) }
	dialer, err := proxy.SOCKS5("tcp", mixed, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	open := func(port uint16) net.Conn {
		conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", endpoint(port))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	echo := func(conn net.Conn) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte{42}); err != nil {
			t.Fatal(err)
		}
		var answer [1]byte
		if _, err := io.ReadFull(conn, answer[:]); err != nil || answer[0] != 42 {
			t.Fatalf("lost an authorized stream: %v", err)
		}
	}
	apply := func(ports []uint16) {
		for i, cfg := range render(ports) {
			nodes[i].update(t, ctx, cfg)
		}
	}
	old := open(port)
	defer old.Close()
	echo(old)
	both := []uint16{port, added}
	slices.Sort(both)
	start := time.Now()
	apply(both)
	kept := open(added)
	defer kept.Close()
	echo(kept)
	t.Logf("add and first payload switch_ms=%d", time.Since(start).Milliseconds())
	echo(old)
	// An update can reach any one participant first. Its denial must
	// stand on its own even though the other two still allow the flow.
	for i, node := range nodes {
		if i > 0 {
			old = open(port)
			echo(old)
		}
		start = time.Now()
		node.update(t, ctx, render([]uint16{added})[i])
		echo(kept)
		old.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := old.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("participant %d did not terminate revoked stream: %v", i, err)
		}
		old.Close()
		t.Logf("participant=%d remove and close switch_ms=%d", i, time.Since(start).Milliseconds())
		if err := testNodeServiceTCP(mixed, endpoint(port)); err == nil {
			t.Fatalf("participant %d still admitted revoked TCP", i)
		}
		if err := testNodeServiceUDP(mixed, name, port); err != nil {
			t.Fatalf("participant %d disrupted same-number UDP: %v", i, err)
		}
		node.update(t, ctx, render(both)[i])
	}
	apply([]uint16{port})
	if err := testNodeServiceTCP(mixed, endpoint(port)); err != nil {
		t.Fatalf("restored TCP port: %v", err)
	}
}

func testNodeServiceDNS(endpoint, name string, want netip.Addr) error {
	conn, err := net.DialTimeout("udp4", endpoint, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	question := dnsmessage.Message{Header: dnsmessage.Header{ID: 17, RecursionDesired: true}, Questions: []dnsmessage.Question{
		{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
	}}
	body, err := question.Pack()
	if err != nil {
		return err
	}
	if _, err := conn.Write(body); err != nil {
		return err
	}
	var buffer [512]byte
	n, err := conn.Read(buffer[:])
	if err != nil {
		return err
	}
	var response dnsmessage.Message
	if response.Unpack(buffer[:n]) != nil || response.ID != question.ID || response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 1 {
		return errors.New("node DNS did not return one AAAA answer")
	}
	answer, ok := response.Answers[0].Body.(*dnsmessage.AAAAResource)
	if !ok || netip.AddrFrom16(answer.AAAA) != want {
		return errors.New("node DNS result differs from its authenticated internal address")
	}
	return nil
}

func echoNodeServiceTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			// A streaming echo also acknowledges data before the port change.
			io.Copy(conn, io.LimitReader(conn, 256))
		}()
	}
}

func echoNodeServiceUDP(conn *net.UDPConn) {
	buffer := make([]byte, 512)
	for {
		n, sender, err := conn.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		conn.WriteToUDP(buffer[:n], sender)
	}
}

func nativeNodeConfig(t *testing.T, p control.Projection, id string) map[string]any {
	t.Helper()
	view, err := control.ProjectDeviceView(p, id)
	if err != nil {
		t.Fatal(err)
	}
	execution, err := control.ProjectDeviceExecution(view, view.PolicyIDs)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if execution.RuntimeProfile == nil || json.Unmarshal([]byte(execution.RuntimeProfile.Config), &value) != nil {
		t.Fatal("missing execution config")
	}
	return value
}

func nativeNodeTestAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

type nativeNodeProcess struct {
	api, running string
	selector     *clientadapter.HTTPSelector
	stop         func()
}

func (n *nativeNodeProcess) update(t *testing.T, ctx context.Context, config map[string]any) {
	t.Helper()
	config["experimental"] = map[string]any{"clash_api": map[string]any{"external_controller": strings.TrimPrefix(n.api, "http://"), "secret": "demo-api"}}
	config["log"] = map[string]any{"level": "debug"}
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := n.selector.ApplyRuntimeAuthorization(ctx, n.running, string(body), n.running)
	if err != nil || !result.Supported || !result.PermissionCurrent {
		t.Fatalf("node port change required a restart or failed: %v", err)
	}
	if ready, err := n.selector.ReconcileRuntimeResources(ctx, result.Config); err != nil || !ready {
		t.Fatalf("resources after port update: %v", err)
	}
	if err := n.selector.ConfirmRuntimePermissions(ctx, string(body)); err != nil {
		t.Fatal(err)
	}
	n.running = result.Config
}

func startNativeNode(t *testing.T, ctx context.Context, executable, dir, id string, config map[string]any) *nativeNodeProcess {
	t.Helper()
	address := nativeNodeTestAddress(t)
	apiOptions := map[string]any{"external_controller": "127.0.0.1:61800", "secret": "demo-api"}
	config["experimental"] = map[string]any{"clash_api": apiOptions}
	config["log"] = map[string]any{"level": "debug"}
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := clientadapter.NewHTTPSelector(string(body))
	if err != nil {
		t.Fatal(err)
	}
	selector.SetDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	apiOptions["external_controller"] = address
	body, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	base, err := clientadapter.NativeResourceBase(string(body))
	if err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, id+".json")
	if err := os.WriteFile(configFile, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(dir, id+".log"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, executable, "run", "-c", configFile)
	command.Dir, command.Stdout, command.Stderr = dir, logFile, logFile
	if err := command.Start(); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- command.Wait() }()
	stopProcess := sync.OnceFunc(func() {
		command.Process.Kill()
		<-finished
		logFile.Close()
	})
	t.Cleanup(func() {
		stopProcess()
		if t.Failed() {
			body, _ := os.ReadFile(logFile.Name())
			t.Logf("%s runtime:\n%s", id, body[max(0, len(body)-6000):])
		}
	})
	ready, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	api := "http://" + address
	nativeNodeRetry(t, ready, func() error {
		select {
		case err := <-finished:
			finished <- err
			t.Fatalf("%s runtime exited before readiness: %v", id, err)
		default:
		}
		return nativeNodeAPI(ready, http.MethodGet, api+"/version", nil, nil)
	})
	if err := selector.ApplyRuntimePermissions(ready, string(body)); err != nil {
		t.Fatalf("runtime permissions were not ready: %v", err)
	}
	if ok, err := selector.ReconcileRuntimeResources(ready, string(body)); err != nil || !ok {
		t.Fatalf("runtime sender descriptions were not ready: %v", err)
	}
	return &nativeNodeProcess{api, string(body), selector, stopProcess}
}

func nativeNodeRetry(t *testing.T, ctx context.Context, check func() error) {
	t.Helper()
	for {
		err := check()
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func selectNativeNodeService(t *testing.T, ctx context.Context, address string, choice protocol.RouteChoice, enabled bool) {
	t.Helper()
	url := address + "/proxies/node:demo-service"
	var current struct {
		Now      string                          `json:"now"`
		PolicyID string                          `json:"policy_id"`
		Revision string                          `json:"revision"`
		Targets  map[string]string               `json:"targets"`
		Choices  map[string]protocol.RouteChoice `json:"choices"`
	}
	if err := nativeNodeAPI(ctx, http.MethodGet, url, nil, &current); err != nil {
		t.Fatal(err)
	}
	policyID, selected := "", "reject"
	choices := map[string]protocol.RouteChoice{}
	if enabled {
		policyID = "demo-policy"
		var err error
		selected, err = protocol.CandidateID("demo-service", policyID, choice)
		if err != nil {
			t.Fatal(err)
		}
		choices[selected] = choice
	}
	update := map[string]any{"name": selected, "policy_id": policyID, "choices": choices, "targets": map[string]string{},
		"expected_name": current.Now, "expected_policy_id": current.PolicyID, "expected_revision": current.Revision,
		"expected_targets": current.Targets, "expected_choices": current.Choices}
	if err := nativeNodeAPI(ctx, http.MethodPut, url, update, nil); err != nil {
		t.Fatal(err)
	}
}

func nativeNodeAPI(ctx context.Context, method, url string, value, result any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer demo-api")
	response, err := (&http.Client{Timeout: 3 * time.Second}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		body, _ = io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("native API %s: %s", response.Status, body)
	}
	if result != nil {
		return json.NewDecoder(response.Body).Decode(result)
	}
	return nil
}

type nodeTestTCPDialer struct {
	net.Dialer
	conn *net.TCPConn
}

func (dialer *nodeTestTCPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := dialer.Dialer.DialContext(ctx, network, address)
	if err == nil {
		dialer.conn = conn.(*net.TCPConn)
	}
	return conn, err
}

func testNodeServiceTCP(mixed, endpoint string) error {
	underlay := &nodeTestTCPDialer{Dialer: net.Dialer{Timeout: 2 * time.Second}}
	dialer, err := proxy.SOCKS5("tcp", mixed, nil, underlay)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	const payload = "demo-tcp-half-close"
	if _, err := io.WriteString(conn, payload); err != nil {
		return err
	}
	if err := underlay.conn.CloseWrite(); err != nil {
		return err
	}
	result, err := io.ReadAll(io.LimitReader(conn, 256))
	if err != nil {
		return err
	}
	if string(result) != payload {
		return fmt.Errorf("node TCP round trip got %q", result)
	}
	return nil
}

func testNodeServiceUDP(mixed, name string, port uint16) error {
	conn, err := net.DialTimeout("tcp", mixed, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		return fmt.Errorf("SOCKS UDP greeting %v: %v", greeting, err)
	}
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	var response [10]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil || response[0] != 5 || response[1] != 0 || response[3] != 1 {
		return fmt.Errorf("SOCKS UDP associate %v: %v", response, err)
	}
	udp, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(response[8:]))})
	if err != nil {
		return err
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(4 * time.Second))
	header := binary.BigEndian.AppendUint16(append([]byte{0, 0, 0, 3, byte(len(name))}, name...), port)
	for _, message := range []string{"demo-udp-a", "demo-udp-b-with-different-length"} {
		if _, err := udp.Write(append(bytes.Clone(header), message...)); err != nil {
			return err
		}
		var buffer [512]byte
		n, err := udp.Read(buffer[:])
		if err != nil {
			return err
		}
		if n < len(message)+10 || !strings.HasSuffix(string(buffer[:n]), message) {
			return errors.New("node UDP response did not preserve its datagram")
		}
	}
	return nil
}

// Exercise the accepted-view projection even on builders without the native binary.
func TestNodeServicePortProjectionAcrossRoles(t *testing.T) {
	resource := control.TransportResource{ID: "demo-resource", Kind: "wireguard", OwnerNodeID: "demo-gateway", ListenerID: "demo-resource", DialHost: "192.0.2.10", DialPort: 4567, AccessEnabled: true}
	svc := control.NodeService{NodeID: "demo-target", Loopback: "127.0.0.1", TCPPorts: []uint16{4321}}
	p := control.NodeServiceProjectionFixture(t, resource, svc)
	for _, id := range []string{resource.OwnerNodeID, svc.NodeID, "demo-access"} {
		render := func(port uint16) string {
			p.NetworkIntent.Services[0].NodeService.TCPPorts = []uint16{port}
			view, err := control.ProjectDeviceView(p, id)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := clientadapter.RuntimeSource(view, "demo-secret", id == "demo-access")
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			if id == resource.OwnerNodeID {
				// The receiver's local listener comes from deployment inputs.
				var prepared map[string]any
				if err := json.Unmarshal([]byte(cfg), &prepared); err != nil {
					t.Fatal(err)
				}
				prepared["endpoints"].([]any)[0].(map[string]any)["listen_port"] = 4568
				body, err := json.Marshal(prepared)
				if err != nil {
					t.Fatal(err)
				}
				cfg = string(body)
			}
			return cfg
		}
		before, after := render(4321), render(4322)
		changes, hot, err := clientadapter.RuntimePermissionChanges(before, after)
		if err != nil || !hot || len(changes) == 0 {
			t.Fatalf("%s cannot apply a TCP port change: %v", id, err)
		}
		updated, err := clientadapter.WithRuntimePermissions(before, changes)
		if err != nil {
			t.Fatal(err)
		}
		updated, err = clientadapter.WithRuntimeResourceDescriptions(updated, after)
		if err != nil {
			t.Fatal(err)
		}
		changes, hot, err = clientadapter.RuntimePermissionChanges(updated, after)
		if err != nil || !hot || len(changes) != 0 {
			t.Fatalf("%s permission update did not converge: %v", id, err)
		}
	}
}
