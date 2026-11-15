package deployhost

import (
	"bytes"
	"context"
	"errors"
	"net/netip"

	"loom/internal/control"
	"loom/internal/localconfig"
)

// WGPortMappings consumes the same selected, strictly decoded deployment inputs
// as SSH delivery. Infrastructure coordinates never create transport authority.
func (executor *Executor) WGPortMappings() ([]localconfig.NodeNetwork, string, error) {
	config, err := localconfig.Load(executor.envPath)
	if err != nil {
		return nil, "", errors.New("WG recovery deployment inputs cannot be loaded")
	}
	return config.Nodes, config.LocalNode, nil
}

// These checks run under the existing SSH adapter and privilege boundary. Only
// public identity coordinates and UDP port numbers can reach the control.

// WGPortCheck verifies the current signed device identity and the independent
// SSH return path before any resource write. Local execution uses no WG route.
func (executor *Executor) WGPortCheck(ctx context.Context, alias string, view control.DeviceView) error {
	if alias != view.DeviceID {
		return errors.New("WG recovery target differs from the device")
	}
	target, err := executor.Resolve(ctx, alias)
	if err != nil {
		return err
	}
	script, err := wgCheckScript(view, target.Local)
	if err != nil {
		return err
	}
	body, err := executor.Run(ctx, alias, pythonCommand(script))
	if err != nil {
		return err
	}
	if !bytes.Equal(body, []byte("ok\n")) {
		return errors.New("WG recovery management readback is invalid")
	}
	return nil
}

// WGPortOccupied only observes a live, current, key-matched shared native owner.
// Connected UDP sockets count as occupied too; an uncertain readback rejects.
func (executor *Executor) WGPortOccupied(ctx context.Context, alias string, resource control.TransportResource) ([]int, error) {
	if alias != resource.OwnerNodeID {
		return nil, errors.New("WG recovery target differs from the resource owner")
	}
	config, err := localconfig.Load(executor.envPath)
	if err != nil {
		return nil, errors.New("WG recovery deployment inputs cannot be loaded")
	}
	mapped, err := localconfig.IngressAddress(config.Nodes, resource.OwnerNodeID, "udp", resource.DialHost, resource.DialPort)
	if err != nil {
		return nil, err
	}
	script, err := wgOccupiedScript(resource, mapped)
	if err != nil {
		return nil, err
	}
	body, err := executor.Run(ctx, alias, pythonCommand(script))
	if err != nil {
		return nil, err
	}
	var ports []int
	if control.DecodeCanonical(bytes.TrimSuffix(body, []byte{'\n'}), &ports, control.ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 2, MaxItems: 65536}) != nil || len(ports) == 0 {
		return nil, errors.New("WG recovery occupied port readback is invalid")
	}
	for i, port := range ports {
		if port < 1 || port > 65535 || i > 0 && port <= ports[i-1] {
			return nil, errors.New("WG recovery occupied port readback is invalid")
		}
	}
	return ports, nil
}

// WGPortDeliver imports the unchanged signed View through the installed client.
// The ordinary verifier owns LKG acceptance. Only the receiver's existing local
// listener input may then change, followed by an ordinary HUP/check; no client,
// WG Device/TUN or Hy2 process is restarted. Identity and authentication progress
// remain in the sole protected store.
func (executor *Executor) WGPortDeliver(ctx context.Context, alias string, envelope control.DeviceViewEnvelope, resourceID string) error {
	if alias != envelope.View.DeviceID || envelope.View.Platform != "linux" || envelope.Validate() != nil {
		return errors.New("WG recovery delivery is not a valid signed Linux device view")
	}
	body, err := control.CanonicalEncode(envelope)
	if err != nil || len(body) == 0 || len(body) > 5<<20 {
		return errors.New("WG recovery delivery exceeds the device view boundary")
	}
	var local map[string]any
	if resourceID != "" {
		if control.ValidateID(resourceID) != nil {
			return errors.New("invalid WG recovery resource")
		}
		found := false
		for _, resource := range envelope.View.Resources {
			if resource.ID != resourceID || resource.Kind != "wireguard" {
				continue
			}
			found = true
			if resource.OwnerNodeID == alias {
				config, err := localconfig.Load(executor.envPath)
				if err != nil {
					return errors.New("WG recovery deployment inputs cannot be loaded")
				}
				mapped, err := localconfig.IngressAddress(config.Nodes, alias, "udp", resource.DialHost, resource.DialPort)
				if err != nil {
					return err
				}
				local = map[string]any{"resource_id": resourceID, "port": mapped.Port()}
			}
		}
		if !found {
			return errors.New("WG recovery resource is absent from the accepted view")
		}
	}
	result, err := executor.Stream(ctx, alias, pythonCommand(wgDeliverScript(envelope, body, local)), bytes.NewReader(body))
	if err != nil {
		return err
	}
	if !bytes.Equal(result, []byte("ok\n")) {
		return errors.New("WG recovery delivery readback is invalid")
	}
	return nil
}

func pythonCommand(script string) string { return control.WGRecoveryPythonCommand(script) }
func wgCheckScript(view control.DeviceView, local bool) (string, error) {
	return control.WGRecoveryCheckScript(view, local)
}
func wgOccupiedScript(resource control.TransportResource, mapped netip.AddrPort) (string, error) {
	return control.WGRecoveryOccupiedScript(resource, mapped)
}
func wgDeliverScript(envelope control.DeviceViewEnvelope, body []byte, local map[string]any) string {
	return control.WGRecoveryDeliveryScript(envelope, body, local)
}
