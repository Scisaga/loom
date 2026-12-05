package control

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func (view DeviceView) NodeServiceRoute(nodeID string) (NodeServiceRoute, bool) {
	for _, route := range view.NodeServiceRoutes {
		if route.NodeID == nodeID {
			return route, true
		}
	}
	return NodeServiceRoute{}, false
}

func (view DeviceView) NodeServiceDNS(selected []string) []DNSRecord {
	records := append([]DNSRecord{}, view.DNSRecords...)
	emitted := map[string]bool{}
	for _, service := range view.Services {
		if service.NodeService == nil {
			continue
		}
		allowed := slices.ContainsFunc(view.Policies, func(policy NetworkPolicy) bool {
			return policy.ServiceID == service.ID && policy.Action == "allow" && slices.Contains(selected, policy.ID)
		})
		route, found := view.NodeServiceRoute(service.NodeService.NodeID)
		if !allowed || !found || emitted[route.Name] {
			continue
		}
		address, err := route.Address(view.NetworkID)
		if err != nil {
			continue
		}
		emitted[route.Name] = true
		records = append(records, DNSRecord{ID: route.NodeID, Name: route.Name, Addresses: []string{address.String()}})
	}
	return records
}

func validateNodeServiceRoutes(view DeviceView, nodes map[string]ViewNode) error {
	seenNames, seenAddresses := map[string]bool{}, map[netip.Addr]bool{}
	for _, record := range view.DNSRecords {
		seenNames[record.Name] = true
	}
	for i, route := range view.NodeServiceRoutes {
		address, err := route.Address(view.NetworkID)
		if err != nil || i > 0 && view.NodeServiceRoutes[i-1].NodeID >= route.NodeID || seenNames[route.Name] ||
			seenAddresses[address] || !containsString(nodes[route.NodeID].Responsibilities, "access") ||
			!containsString(nodes[route.GatewayNodeID].Responsibilities, "forward") {
			return errors.New("ambiguous or unqualified node Service route")
		}
		seenNames[route.Name], seenAddresses[address] = true, true
	}
	for _, service := range view.Services {
		if service.NodeService != nil {
			if _, found := view.NodeServiceRoute(service.NodeService.NodeID); !found {
				return errors.New("node Service requires its verified destination projection")
			}
		}
	}
	return nil
}

func nodeMayAttach(view DeviceView, senderID string, resource TransportResource) bool {
	route, found := view.NodeServiceRoute(senderID)
	return found && route.GatewayNodeID == resource.OwnerNodeID &&
		(resource.Kind == "wireguard" && resource.AccessEnabled ||
			resource.Kind == "hysteria2" && !resource.LinkOnly)
}

type NodeService struct {
	NodeID   string   `json:"node_id"`
	Loopback string   `json:"loopback"`
	TCPPorts []uint16 `json:"tcp_ports,omitempty"`
	UDPPorts []uint16 `json:"udp_ports,omitempty"`
}

func (service NodeService) Validate() error {
	if ValidateID(service.NodeID) != nil || service.NodeID == "direct" ||
		service.Loopback != "127.0.0.1" && service.Loopback != "::1" ||
		len(service.TCPPorts)+len(service.UDPPorts) == 0 {
		return errors.New("node Service requires an access node, loopback and explicit ports")
	}
	for _, ports := range [][]uint16{service.TCPPorts, service.UDPPorts} {
		if ports != nil && len(ports) == 0 {
			return errors.New("omit empty node Service port sets")
		}
		for index, port := range ports {
			if port == 0 || index > 0 && ports[index-1] >= port {
				return errors.New("node Service ports must be nonzero and uniquely sorted")
			}
		}
	}
	return nil
}

func (service NodeService) ownershipKeys() []string {
	keys := make([]string, 0, len(service.TCPPorts)+len(service.UDPPorts))
	for _, port := range service.TCPPorts {
		keys = append(keys, service.NodeID+"\x00tcp:"+strconv.Itoa(int(port)))
	}
	for _, port := range service.UDPPorts {
		keys = append(keys, service.NodeID+"\x00udp:"+strconv.Itoa(int(port)))
	}
	slices.Sort(keys)
	return keys
}

func nodeServicePorts(service NodeService) []uint16 {
	ports := append(slices.Clone(service.TCPPorts), service.UDPPorts...)
	slices.Sort(ports)
	return slices.Compact(ports)
}

func (r *segmentedRuntime) nodeDelivery(service Service) (map[string]any, error) {
	target := service.NodeService
	route, _ := r.view.NodeServiceRoute(target.NodeID)
	address, err := route.Address(r.view.NetworkID)
	if err != nil {
		return nil, err
	}
	origins := map[string][]string{}
	for _, grant := range r.view.AccessGrants {
		for _, policy := range r.view.Policies {
			if policy.ServiceID == service.ID && policy.ID == grant.PolicyID {
				origins[policy.ID] = append(origins[policy.ID], grant.DeviceID)
			}
		}
	}
	value := map[string]any{"service_id": service.ID, "node_id": route.NodeID, "gateway_id": route.GatewayNodeID,
		"name": route.Name, "address": address.String(), "loopback": target.Loopback, "origins": origins}
	if len(target.TCPPorts) != 0 {
		value["tcp_ports"] = target.TCPPorts
	}
	if len(target.UDPPorts) != 0 {
		value["udp_ports"] = target.UDPPorts
	}
	return value, nil
}

func (r *segmentedRuntime) addNodeReceiver() error {
	route, found := r.view.NodeServiceRoute(r.view.DeviceID)
	if !found || route.GatewayNodeID == r.view.DeviceID {
		return nil
	}
	deliveries := []any{}
	for _, service := range r.view.Services {
		if service.NodeService != nil && service.NodeService.NodeID == r.view.DeviceID {
			delivery, err := r.nodeDelivery(service)
			if err != nil {
				return err
			}
			deliveries = append(deliveries, delivery)
		}
	}
	if len(deliveries) == 0 {
		return nil
	}
	tags := []string{}
	for _, resource := range r.view.Resources {
		if !nodeMayAttach(r.view.DeviceView, r.view.DeviceID, resource) ||
			resource.Kind == "wireguard" && r.view.WireGuardPublicKey == "" {
			continue
		}
		tag, err := r.ensureTransport(resource.ID)
		if err != nil {
			return err
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return nil
	}
	slices.Sort(tags)
	return r.addOutbound(map[string]any{"type": "direct", "tag": "loom-node-receiver",
		"node_receiver": map[string]any{"transports": tags, "services": deliveries}})
}

func (r *segmentedRuntime) nodeCaptureRules(service Service) ([]any, error) {
	route, _ := r.view.NodeServiceRoute(service.NodeService.NodeID)
	address, err := route.Address(r.view.NetworkID)
	if err != nil {
		return nil, err
	}
	rules := []any{}
	for _, mapping := range []struct {
		network string
		ports   []uint16
	}{{"tcp", service.NodeService.TCPPorts}, {"udp", service.NodeService.UDPPorts}} {
		if len(mapping.ports) == 0 {
			continue
		}
		rules = append(rules, map[string]any{"type": "logical", "mode": "and",
			"rules": []any{map[string]any{"network": []string{mapping.network}, "port": mapping.ports},
				map[string]any{"type": "logical", "mode": "or", "rules": []any{
					map[string]any{"domain": []string{route.Name}},
					map[string]any{"ip_cidr": []string{netip.PrefixFrom(address, 128).String()}},
				}}},
			"outbound": service.Scope()})
	}
	return rules, nil
}

type NodeServiceRoute struct {
	NodeID        string `json:"node_id"`
	Name          string `json:"name"`
	GatewayNodeID string `json:"gateway_node_id"`
}

func (route NodeServiceRoute) Address(networkID string) (netip.Addr, error) {
	if ValidateID(networkID) != nil || ValidateID(route.NodeID) != nil ||
		ValidateID(route.GatewayNodeID) != nil || route.GatewayNodeID == "direct" {
		return netip.Addr{}, errors.New("invalid node Service identity")
	}
	return nodeServiceAddress(networkID, route.NodeID, route.Name)
}

func nodeServiceAddress(networkID, nodeID, name string) (netip.Addr, error) {
	normalized, err := NodeDNSName(strings.TrimSuffix(name, ".loom"))
	if err != nil || normalized != name {
		return netip.Addr{}, errors.New("invalid confirmed node name")
	}
	network, err := CanonicalEncode(networkID)
	if err != nil {
		return netip.Addr{}, err
	}
	node, err := CanonicalEncode([]string{networkID, nodeID, name})
	if err != nil {
		return netip.Addr{}, err
	}
	prefix := sha256.Sum256(append([]byte("loom-node-service-prefix-v3\x00"), network...))
	host := sha256.Sum256(append([]byte("loom-node-service-address-v3\x00"), node...))
	var address [16]byte
	address[0], address[7] = 0xfd, 1
	copy(address[1:6], prefix[:5])
	copy(address[8:], host[:8])
	if address == netip.PrefixFrom(netip.AddrFrom16(address), 64).Masked().Addr().As16() {
		return netip.Addr{}, errors.New("node service address collides with its subnet")
	}
	return netip.AddrFrom16(address), nil
}

func (p Projection) nodeServiceRoute(nodeID string) (NodeServiceRoute, bool) {
	target, active := authorizationFor(p, nodeID)
	name := p.NodeDNSName(nodeID)
	if !active || !containsString(target.Responsibilities, "access") || name == "" {
		return NodeServiceRoute{}, false
	}
	route := NodeServiceRoute{NodeID: nodeID, Name: name}
	var highest [32]byte
	for _, resource := range p.NetworkIntent.Resources {
		if !(resource.Kind == "wireguard" && resource.AccessEnabled && resource.AccessHY2ResourceID == "" ||
			resource.Kind == "hysteria2" && !resource.LinkOnly) {
			continue
		}
		gateway, active := authorizationFor(p, resource.OwnerNodeID)
		if !active || !containsString(gateway.Responsibilities, "forward") {
			continue
		}
		input, err := CanonicalEncode([]string{p.NetworkID, nodeID, gateway.ID})
		if err != nil {
			return NodeServiceRoute{}, false
		}
		score := sha256.Sum256(input)
		order := bytes.Compare(score[:], highest[:])
		if route.GatewayNodeID == "" || order > 0 || order == 0 && gateway.ID < route.GatewayNodeID {
			route.GatewayNodeID, highest = gateway.ID, score
		}
	}
	_, err := route.Address(p.NetworkID)
	return route, err == nil
}
