package localconfig

import (
	"errors"
	"net/netip"
)

// ValidPorts accepts corresponding port ranges, including single-port pairs.
func (mapping IngressMapping) ValidPorts() bool {
	return validPortRange(mapping.PublicPorts) && validPortRange(mapping.HostPorts) &&
		mapping.PublicPorts.Last-mapping.PublicPorts.First == mapping.HostPorts.Last-mapping.HostPorts.First
}

// OverlapsLocal reports two mappings that assign a shared receiving port.
func (mapping IngressMapping) OverlapsLocal(other IngressMapping) bool {
	return mapping.Protocol == other.Protocol &&
		(mapping.HostAddress == other.HostAddress || mapping.Purpose == "wireguard" && other.Purpose == "wireguard") &&
		mapping.HostPorts.First <= other.HostPorts.Last && other.HostPorts.First <= mapping.HostPorts.Last
}

func (mapping IngressMapping) LocalPort(publicPort int) (int, bool) {
	if !mapping.ValidPorts() || publicPort < mapping.PublicPorts.First || publicPort > mapping.PublicPorts.Last {
		return 0, false
	}
	return mapping.HostPorts.First + publicPort - mapping.PublicPorts.First, true
}

// IngressAddress resolves only an explicitly supplied infrastructure mapping.
// It cannot create a listener, a node responsibility or network permission.
func IngressAddress(nodes []NodeNetwork, owner, protocol, publicHost string, publicPort int) (netip.AddrPort, error) {
	var ingress []IngressMapping
	for _, node := range nodes {
		if node.ID == owner {
			ingress = append(ingress, node.Ingress...)
		}
	}
	return ResolveIngress(ingress, protocol, publicHost, publicPort)
}

func ResolveIngress(ingress []IngressMapping, protocol, publicHost string, publicPort int) (netip.AddrPort, error) {
	if publicPort < 1 || publicPort > 65535 || protocol != "udp" && protocol != "tcp" {
		return netip.AddrPort{}, errors.New("invalid infrastructure mapping query")
	}
	var result netip.AddrPort
	for _, mapping := range ingress {
		if mapping.Protocol != protocol || mapping.PublicHost != publicHost || publicPort < mapping.PublicPorts.First || publicPort > mapping.PublicPorts.Last {
			continue
		}
		address, err := netip.ParseAddr(mapping.HostAddress)
		port, valid := mapping.LocalPort(publicPort)
		if err != nil || address.String() != mapping.HostAddress || address.Zone() != "" || address.Is4In6() || !valid || result.IsValid() {
			return netip.AddrPort{}, errors.New("infrastructure mapping is invalid or ambiguous")
		}
		result = netip.AddrPortFrom(address, uint16(port))
	}
	if !result.IsValid() {
		return result, errors.New("explicit infrastructure mapping is missing")
	}
	return result, nil
}

// UDPReserveMappings selects the operator's existing spare port ranges. The
// separate Hy2 primary mapping and any other protocols are never candidates.
func UDPReserveMappings(ingress []IngressMapping) []IngressMapping {
	var result []IngressMapping
	for _, mapping := range ingress {
		if mapping.Purpose == "wireguard" && mapping.Protocol == "udp" {
			result = append(result, mapping)
		}
	}
	return result
}
