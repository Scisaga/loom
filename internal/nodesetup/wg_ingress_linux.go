package nodesetup

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/internal/linuxclient"
	"loom/internal/localconfig"
)

// WireGuardIngress reads or applies the node's only current mapping for the
// reviewed resource. The protected listener input and its mapping change together.
func WireGuardIngress(state, path, statusPath, resourceID, host string, publicPort int, edit *control.WireGuardIngressEdit) (control.WireGuardIngressReadback, error) {
	var result control.WireGuardIngressReadback
	if edit != nil {
		if err := edit.Validate(); err != nil {
			return result, err
		}
		if err := protectedDirectory(Root(state)); err != nil {
			return result, err
		}
		lock, err := os.OpenFile(filepath.Join(Root(state), ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return result, err
		}
		defer lock.Close()
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return result, err
		}
	}
	store, err := deviceclient.Load(state)
	if err != nil {
		return result, err
	}
	lkg := store.LKG()
	if lkg == nil {
		return result, errors.New("current authenticated WG node is required")
	}
	var resource control.TransportResource
	for _, value := range lkg.View.Resources {
		if value.ID == resourceID && value.Kind == "wireguard" && value.OwnerNodeID == lkg.View.DeviceID {
			resource = value
			break
		}
	}
	if resource.ID == "" || resource.DialHost != host || resource.DialPort != publicPort {
		return result, errors.New("the current WG resource differs from the reviewed resource")
	}
	path = InputPath(state, path)
	body, err := readPrivate(path)
	if err != nil {
		return result, err
	}
	var inputs linuxclient.ResourceInputs
	if err := control.DecodeCanonical(body, &inputs, control.ContractDecodeLimits{MaxBytes: 1 << 20, MaxDepth: 16, MaxItems: 8192}); err != nil {
		return result, err
	}
	if err := inputs.Validate(); err != nil {
		return result, err
	}
	index := slices.IndexFunc(inputs.Listeners, func(input linuxclient.ResourceListenerInput) bool {
		return input.ResourceID == resource.ID
	})
	if index < 0 || inputs.Listeners[index].ListenPort == 0 {
		return result, errors.New("current WG local input is missing")
	}
	revision, err := wgIngressRevision(resource, body)
	if err != nil {
		return result, err
	}
	if edit != nil {
		if revision != edit.Revision {
			return result, errors.New("WG mapping changed since it was read")
		}
		if err := edit.ValidatePublicPorts(lkg.View.Resources); err != nil {
			return result, err
		}
		if err := applyWGIngress(&inputs, resource, index, edit.Ingress); err != nil {
			return result, err
		}
		if err := writeResourceInputs(path, inputs); err != nil {
			return result, err
		}
		body, err = readPrivate(path)
		if err != nil {
			return result, err
		}
		revision, err = wgIngressRevision(resource, body)
		if err != nil {
			return result, err
		}
	}
	result = control.WireGuardIngressReadback{ResourceID: resource.ID, Revision: revision,
		DialHost: host, DialPort: publicPort, ConfiguredPort: inputs.Listeners[index].ListenPort, Ingress: []localconfig.IngressMapping{}}
	for _, mapping := range inputs.Ingress {
		if mapping.Purpose == "wireguard" {
			result.Ingress = append(result.Ingress, mapping)
		}
		if mapping.Purpose == "hysteria2" {
			result.ReservedUDP = append(result.ReservedUDP, mapping.HostPorts.First)
		}
	}
	if status, err := linuxclient.ReadStatus(statusPath); err == nil && status.Runtime == "running" &&
		status.DeviceID == lkg.View.DeviceID && status.ViewDigest == lkg.ViewDigest {
		for _, value := range status.Resources {
			if value.ResourceID == resource.ID {
				_, port, err := net.SplitHostPort(value.Listen)
				if err == nil {
					result.ListenPort, _ = strconv.Atoi(port)
					result.ReadyPorts = value.WireGuardUDPPorts
				}
			}
		}
	}
	return result, nil
}

func wgIngressRevision(resource control.TransportResource, body []byte) (string, error) {
	value, err := control.CanonicalEncode(resource)
	if err != nil {
		return "", err
	}
	return control.ReleaseDigest(append(value, body...)), nil
}

func applyWGIngress(inputs *linuxclient.ResourceInputs, resource control.TransportResource, listener int, mappings []localconfig.IngressMapping) error {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, mapping := range mappings {
		if mapping.PublicHost != resource.DialHost {
			return errors.New("WG ingress must use the current public host")
		}
		local := netip.MustParseAddr(mapping.HostAddress)
		if !local.IsUnspecified() && !slices.ContainsFunc(addresses, func(value net.Addr) bool {
			address, err := netip.ParsePrefix(value.String())
			return err == nil && address.Addr().Unmap() == local
		}) {
			return errors.New("WG mapping target is not an address on this node")
		}
	}
	local, err := localconfig.ResolveIngress(mappings, "udp", resource.DialHost, resource.DialPort)
	if err != nil {
		return errors.New("the WG range must include the current public main port")
	}
	port := int(local.Port())
	for i, other := range inputs.Listeners {
		_, value, _ := net.SplitHostPort(other.Listen)
		if i != listener && (other.ListenPort == port || value == strconv.Itoa(port)) {
			return errors.New("the mapped WG listener overlaps another local listener")
		}
	}
	if port != inputs.Listeners[listener].ListenPort {
		occupied, err := udpOccupancy()
		if err != nil {
			return err
		}
		if slices.Contains(occupied, port) {
			return errors.New("the mapped WG local UDP port is occupied")
		}
	}
	inputs.Ingress = slices.DeleteFunc(inputs.Ingress, func(value localconfig.IngressMapping) bool {
		return value.Purpose == "wireguard"
	})
	inputs.Ingress = append(inputs.Ingress, mappings...)
	sort.Slice(inputs.Ingress, func(i, j int) bool {
		return control.SetupMappingOrder(inputs.Ingress[i]) < control.SetupMappingOrder(inputs.Ingress[j])
	})
	inputs.Listeners[listener].ListenPort = port
	return inputs.Validate()
}
