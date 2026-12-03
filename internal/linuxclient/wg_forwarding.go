package linuxclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"loom/internal/control"
	"loom/internal/localconfig"
)

type udpForward struct {
	command *exec.Cmd
	done    <-chan error
	path    string
	target  netip.AddrPort
}

func (forward udpForward) close() error {
	if err := stopProcess(forward.command, forward.done); err != nil {
		return err
	}
	if err := os.Remove(forward.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errRuntimeCleanup, err)
	}
	return nil
}

// The caller owns the same locked thread as the primary data plane. The map
// contains only children of this generation and can be rebuilt from its View.
type udpForwarders map[netip.AddrPort]udpForward

func (forwarders udpForwarders) reconcile(ctx context.Context, options Options, desired map[netip.AddrPort]netip.AddrPort) error {
	var failure error
	for listen, forward := range forwarders {
		if target, wanted := desired[listen]; wanted && forward.target == target && processOwnsUDP(forward.command.Process.Pid, listen.String()) {
			continue
		}
		if err := forward.close(); err != nil {
			failure = errors.Join(failure, err)
			continue
		}
		delete(forwarders, listen)
	}
	listens := make([]netip.AddrPort, 0, len(desired))
	for listen := range desired {
		listens = append(listens, listen)
	}
	slices.SortFunc(listens, netip.AddrPort.Compare)
	for _, listen := range listens {
		if _, running := forwarders[listen]; running {
			continue
		}
		forward, err := startUDPForward(ctx, options, listen, desired[listen])
		if forward.command != nil {
			forwarders[listen] = forward
		}
		failure = errors.Join(failure, err)
	}
	return failure
}

func startUDPForward(ctx context.Context, options Options, listen, target netip.AddrPort) (udpForward, error) {
	var result udpForward
	if err := ctx.Err(); err != nil {
		return result, err
	}
	document := map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []map[string]any{{"type": "direct", "tag": "udp-alternate", "network": "udp",
			"listen": listen.Addr().String(), "listen_port": listen.Port()}},
		"outbounds": []map[string]any{{"type": "direct", "tag": "udp-local"}},
		"route": map[string]any{"rules": []map[string]any{{"inbound": "udp-alternate", "action": "route", "outbound": "udp-local",
			"override_address": target.Addr().String(), "override_port": target.Port(), "udp_connect": true}}, "final": "udp-local"},
	}
	body, err := json.Marshal(document)
	if err != nil {
		return result, err
	}
	coordinate := control.ReleaseDigest([]byte(listen.String()))
	path := options.Config + ".udp-forward-" + coordinate[7:]
	if err := writeConfig(path, string(body)); err != nil {
		return result, err
	}
	command := exec.Command(options.SingBox, "run", "-c", path)
	command.Dir = filepath.Dir(path)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		return result, errors.Join(err, os.Remove(path))
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait(); close(done) }()
	result = udpForward{command: command, done: done, path: path, target: target}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		if processOwnsUDP(command.Process.Pid, listen.String()) {
			return result, nil
		}
		select {
		case <-ctx.Done():
		case <-deadline.C:
		case <-done:
		case <-poll.C:
			continue
		}
		if err := result.close(); err != nil {
			return result, err
		}
		return udpForward{}, errors.New("UDP forwarder did not acquire the mapped socket")
	}
}

type udpForwarding struct {
	listeners map[netip.AddrPort]netip.AddrPort
	public    map[string]map[int]netip.AddrPort
}

func desiredUDPForwarding(executions []resourceExecution, path string) (udpForwarding, error) {
	result := udpForwarding{listeners: map[netip.AddrPort]netip.AddrPort{}, public: map[string]map[int]netip.AddrPort{}}
	primaryPorts := map[uint16]bool{}
	for _, execution := range executions {
		port := uint16(execution.input.ListenPort)
		if port == 0 {
			listener, _ := netip.ParseAddrPort(execution.input.Listen)
			port = listener.Port()
		}
		primaryPorts[port] = true
	}
	var mappings []localconfig.IngressMapping
	var conflicts error
	claimed := map[netip.AddrPort]string{}
	ambiguous := map[netip.AddrPort]bool{}
	for _, execution := range executions {
		resource := execution.resource
		ports := resource.PeerPorts()
		if len(ports) == 0 {
			continue
		}
		if mappings == nil {
			var inputs ResourceInputs
			if err := readStrict(path, 1<<20, &inputs); err != nil {
				return result, err
			}
			if err := inputs.Validate(); err != nil {
				return result, err
			}
			mappings = localconfig.UDPReserveMappings(inputs.Ingress)
		}
		for _, choice := range ports {
			alias, err := localconfig.ResolveIngress(mappings, "udp", resource.DialHost, choice.Port)
			if err != nil || primaryPorts[alias.Port()] {
				conflicts = errors.Join(conflicts, errors.New("alternate UDP port conflicts with local ingress"))
				continue
			}
			target, err := alternateUDPTarget(execution, mappings, alias)
			if err != nil {
				conflicts = errors.Join(conflicts, err)
				continue
			}
			if previous := claimed[alias]; ambiguous[alias] || previous != "" && previous != resource.ID {
				ambiguous[alias] = true
				delete(result.listeners, alias)
				conflicts = errors.Join(conflicts, errors.New("alternate UDP ingress is assigned to two resources"))
				continue
			}
			claimed[alias] = resource.ID
			result.listeners[alias] = target
			if result.public[resource.ID] == nil {
				result.public[resource.ID] = map[int]netip.AddrPort{}
			}
			result.public[resource.ID][choice.Port] = alias
		}
	}
	return result, conflicts
}

func alternateUDPTarget(execution resourceExecution, mappings []localconfig.IngressMapping, alias netip.AddrPort) (netip.AddrPort, error) {
	resource := execution.resource
	if resource.Kind == "wireguard" {
		primary, err := localconfig.ResolveIngress(mappings, "udp", resource.DialHost, resource.DialPort)
		if err != nil || int(primary.Port()) != execution.input.ListenPort {
			return netip.AddrPort{}, errors.New("WG public main port does not match its listener")
		}
		loopback := netip.IPv6Loopback()
		if alias.Addr().Is4() {
			loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		return netip.AddrPortFrom(loopback, primary.Port()), nil
	}
	target, err := netip.ParseAddrPort(execution.input.Listen)
	if resource.Kind != "hysteria2" || err != nil {
		return netip.AddrPort{}, errors.New("Hy2 alternate requires its own local listener")
	}
	if target.Addr().IsUnspecified() {
		loopback := netip.IPv6Loopback()
		if target.Addr().Is4() {
			loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		target = netip.AddrPortFrom(loopback, target.Port())
	}
	return target, nil
}

func (forwarding udpForwarding) readback(resourceID string, forwarders udpForwarders) []int {
	var ports []int
	for port, listen := range forwarding.public[resourceID] {
		if forward, ok := forwarders[listen]; ok && forward.target == forwarding.listeners[listen] &&
			processOwnsUDP(forward.command.Process.Pid, listen.String()) {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	return ports
}

func remeasureWGPeerLinks(samples []control.Observation, before, after control.DeviceView) []control.Observation {
	type peerPorts struct{ outgoing, incoming int }
	coordinates := func(view control.DeviceView) map[string]peerPorts {
		var owned control.TransportResource
		for _, resource := range view.Resources {
			if resource.Kind == "wireguard" && resource.OwnerNodeID == view.DeviceID {
				owned = resource
				break
			}
		}
		ports := map[string]peerPorts{}
		for _, resource := range view.Resources {
			if resource.Kind == "wireguard" && resource.OwnerNodeID != view.DeviceID {
				ports[resource.ID] = peerPorts{resource.PeerDialPort(view.DeviceID), owned.PeerDialPort(resource.OwnerNodeID)}
			}
		}
		return ports
	}
	previous, next := coordinates(before), coordinates(after)
	return slices.DeleteFunc(samples, func(sample control.Observation) bool {
		return sample.Level == "link" && previous[sample.ResourceID] != next[sample.ResourceID]
	})
}
