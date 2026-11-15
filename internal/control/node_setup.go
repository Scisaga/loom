package control

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"loom/internal/localconfig"
)

// NodeSetup is the original Invite's public installation intent. Current
// permissions and resources always come from the authenticated projection.
type NodeSetup struct {
	Ingress             []localconfig.IngressMapping `json:"ingress"`
	Hysteria2ServerName string                       `json:"hysteria2_server_name,omitempty"`
	ControlServerName   string                       `json:"control_server_name,omitempty"`
	Website             bool                         `json:"website"`
}

func SetupMappingOrder(v localconfig.IngressMapping) string {
	return fmt.Sprintf("%s\x00%s\x00%05d\x00%s", v.Protocol, v.PublicHost, v.PublicPorts.First, v.Purpose)
}

func (setup NodeSetup) Mappings(purpose string) []localconfig.IngressMapping {
	result := []localconfig.IngressMapping{}
	for _, v := range setup.Ingress {
		if v.Purpose == purpose {
			result = append(result, v)
		}
	}
	return result
}

func (setup NodeSetup) Validate() error {
	if setup.Ingress == nil || len(setup.Ingress) > 64 {
		return errors.New("node setup requires a bounded explicit ingress array")
	}
	counts := map[string]int{}
	for i, v := range setup.Ingress {
		if i > 0 && SetupMappingOrder(setup.Ingress[i-1]) >= SetupMappingOrder(v) || !canonicalHost(v.PublicHost) {
			return errors.New("node ingress must be canonical and uniquely sorted")
		}
		if address, err := netip.ParseAddr(v.PublicHost); err == nil && (address.IsUnspecified() || address.IsMulticast() || address.Is4In6()) {
			return errors.New("node reachable address must be a usable unicast IP")
		}
		address, err := netip.ParseAddr(v.HostAddress)
		if err != nil || address.Zone() != "" || address.Is4In6() || address.String() != v.HostAddress || address.IsMulticast() {
			return errors.New("node ingress requires a canonical local IP")
		}
		if v.PublicPorts.First < 1 || v.PublicPorts.Last < v.PublicPorts.First || v.PublicPorts.Last > 65535 ||
			v.HostPorts.First < 1 || v.HostPorts.Last > 65535 || v.HostPorts.Last-v.HostPorts.First != v.PublicPorts.Last-v.PublicPorts.First {
			return errors.New("node ingress requires equally sized valid port ranges")
		}
		switch v.Purpose {
		case "wireguard":
			if v.Protocol != "udp" {
				return errors.New("WireGuard requires UDP mappings")
			}
			for _, previous := range setup.Ingress[:i] {
				if previous.Purpose == "wireguard" && previous.PublicHost != v.PublicHost {
					return errors.New("shared WG ranges must have one declared reachable host")
				}
				if previous.Purpose == "wireguard" && v.HostPorts.First <= previous.HostPorts.Last && previous.HostPorts.First <= v.HostPorts.Last {
					return errors.New("shared WG local ranges must have an unambiguous reverse mapping")
				}
			}
		case "hysteria2", "control":
			want := "udp"
			if v.Purpose == "control" {
				want = "tcp"
			}
			if v.Protocol != want || v.PublicPorts.First != v.PublicPorts.Last || counts[v.Purpose] != 0 {
				return errors.New("Hy2 and control each require one matching single-port mapping")
			}
		default:
			return errors.New("unknown node ingress purpose")
		}
		counts[v.Purpose]++
		for _, previous := range setup.Ingress[:i] {
			if previous.Protocol == v.Protocol && previous.PublicHost == v.PublicHost && v.PublicPorts.First <= previous.PublicPorts.Last && previous.PublicPorts.First <= v.PublicPorts.Last {
				return errors.New("node public ingress mappings overlap")
			}
		}
	}
	if (counts["hysteria2"] != 0) != (setup.Hysteria2ServerName != "") || setup.Hysteria2ServerName != "" && !canonicalHost(setup.Hysteria2ServerName) ||
		(counts["control"] != 0) != (setup.ControlServerName != "") || setup.ControlServerName != "" && !canonicalHost(setup.ControlServerName) || setup.Website && counts["control"] == 0 {
		return errors.New("node TLS names or website do not match the selected ingress")
	}
	return nil
}

func (setup NodeSetup) ValidateRoles(roles []string) error {
	if err := setup.Validate(); err != nil {
		return err
	}
	if len(roles) == 1 && roles[0] == "access" {
		return errors.New("pure access does not accept node setup")
	}
	for _, v := range setup.Ingress {
		if v.Purpose == "control" {
			if !containsString(roles, "control") {
				return errors.New("control ingress requires control responsibility")
			}
		} else if !containsString(roles, "forward") && !containsString(roles, "internet_egress") {
			return errors.New("business ingress requires forward or internet_egress")
		}
	}
	return nil
}

// SetupObjectID remains stable across retries and does not allocate an entity.
func SetupObjectID(node, purpose string) string {
	sum := sha256.Sum256([]byte("loom-node-setup-v3\x00" + node + "\x00" + purpose))
	return "setup-" + purpose + "-" + hex.EncodeToString(sum[:16])
}

// SelectSetupWireGuardPort is pure. The caller supplies actual occupied local
// UDP ports and confirms the selected socket again at application time.
func SelectSetupWireGuardPort(setup NodeSetup, occupied []int) (localconfig.IngressMapping, int, error) {
	if err := setup.Validate(); err != nil {
		return localconfig.IngressMapping{}, 0, err
	}
	blocked := map[int]bool{}
	for _, port := range occupied {
		blocked[port] = true
	}
	for _, v := range setup.Mappings("hysteria2") {
		blocked[v.HostPorts.First] = true
	}
	mappings := setup.Mappings("wireguard")
	sort.Slice(mappings, func(i, j int) bool { return mappings[i].PublicPorts.First < mappings[j].PublicPorts.First })
	for _, v := range mappings {
		for port := v.PublicPorts.First; port <= v.PublicPorts.Last; port++ {
			if !blocked[v.HostPorts.First+port-v.PublicPorts.First] {
				return v, port, nil
			}
		}
	}
	return localconfig.IngressMapping{}, 0, errors.New("no available mapped WireGuard UDP port")
}

type NodeSetupCheck struct {
	WireGuardPort int      `json:"wireguard_port"`
	Conflicts     []string `json:"conflicts"`
}

type NodeSetupLocalInputs struct {
	Schema          int                          `json:"schema"`
	NetworkID       string                       `json:"network_id"`
	NodeID          string                       `json:"node_id"`
	DevicePublicKey string                       `json:"device_public_key"`
	Ingress         []localconfig.IngressMapping `json:"ingress"`
}

func (v NodeSetupLocalInputs) Validate() error {
	if v.Schema != 3 || ValidateID(v.NetworkID) != nil || ValidateID(v.NodeID) != nil || ValidatePublicKey(v.DevicePublicKey) != nil {
		return errors.New("invalid local node setup identity")
	}
	setup := NodeSetup{Ingress: v.Ingress}
	for _, mapping := range v.Ingress {
		if mapping.Purpose == "hysteria2" {
			setup.Hysteria2ServerName = mapping.PublicHost
		}
		if mapping.Purpose == "control" {
			setup.ControlServerName = mapping.PublicHost
		}
	}
	return setup.Validate()
}

func CheckNodeSetupPorts(setup NodeSetup, udp, tcp []int) NodeSetupCheck {
	result := NodeSetupCheck{Conflicts: []string{}}
	if setup.Validate() != nil {
		result.Conflicts = append(result.Conflicts, "invalid_node_setup")
		return result
	}
	occupied := func(ports []int, port int) bool {
		for _, value := range ports {
			if value == port {
				return true
			}
		}
		return false
	}
	for _, mapping := range setup.Ingress {
		if mapping.Purpose == "hysteria2" && occupied(udp, mapping.HostPorts.First) {
			result.Conflicts = append(result.Conflicts, "hysteria2_udp_port_occupied")
		}
		if mapping.Purpose == "control" && occupied(tcp, mapping.HostPorts.First) {
			result.Conflicts = append(result.Conflicts, "control_tcp_port_occupied")
		}
	}
	if len(setup.Mappings("wireguard")) != 0 {
		_, port, err := SelectSetupWireGuardPort(setup, udp)
		if err != nil {
			result.Conflicts = append(result.Conflicts, "wireguard_udp_range_exhausted")
		} else {
			result.WireGuardPort = port
		}
	}
	return result
}
