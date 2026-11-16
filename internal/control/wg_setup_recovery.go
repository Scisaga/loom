package control

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"loom/internal/localconfig"
)

// This adapter adds only the direct SSH capability established by the original
// Invite. The existing recovery algorithm, signed resources and limits remain.
type setupWGRecovery struct {
	server *Server
	legacy WGPortRecoveryExecutor
	mu     sync.Mutex
	nodes  []localconfig.NodeNetwork
}

func (server *Server) wgRecoveryExecutor() WGPortRecoveryExecutor {
	legacy, _ := server.SSH.(WGPortRecoveryExecutor)
	if server.EnrollmentSSH == nil {
		return legacy
	}
	return &setupWGRecovery{server: server, legacy: legacy}
}
func (e *setupWGRecovery) connection(node string) (SSHConnection, bool) {
	if e.server.EnrollmentSSH == nil {
		return SSHConnection{}, false
	}
	invite, _, _, err := e.server.setupOwner(node)
	if err != nil || invite.SSHConnection == nil {
		return SSHConnection{}, false
	}
	key, err := e.server.EnrollmentSSH.Identity()
	if err != nil || key.PublicKey != invite.SSHConnection.ClientKey {
		return SSHConnection{}, false
	}
	return *invite.SSHConnection, true
}
func (e *setupWGRecovery) Targets() ([]string, error) {
	nodes, _, err := e.WGPortMappings()
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, node := range nodes {
		ids = append(ids, node.ID)
	}
	return ids, nil
}
func (e *setupWGRecovery) Resolve(ctx context.Context, node string) (SSHTargetReadback, error) {
	if connection, ok := e.connection(node); ok {
		return SSHTargetReadback{ConfiguredHost: connection.Host, ConfiguredPort: connection.Port, ResolvedHost: connection.Host, ResolvedPort: connection.Port}, nil
	}
	if e.legacy != nil {
		return e.legacy.Resolve(ctx, node)
	}
	return SSHTargetReadback{}, errors.New("no independent management capability for node")
}
func (e *setupWGRecovery) Run(ctx context.Context, node, script string) ([]byte, error) {
	if connection, ok := e.connection(node); ok {
		return e.server.EnrollmentSSH.Run(ctx, connection, script)
	}
	if e.legacy != nil {
		return e.legacy.Run(ctx, node, script)
	}
	return nil, errors.New("node has no pinned management capability")
}

func (e *setupWGRecovery) WGPortMappings() ([]localconfig.NodeNetwork, string, error) {
	nodes := []localconfig.NodeNetwork{}
	if e.legacy != nil {
		old, local, err := e.legacy.WGPortMappings()
		if err != nil {
			return nil, "", err
		}
		if local == e.server.Config.NodeID {
			nodes = append(nodes, old...)
		}
	}
	type target struct {
		node       string
		connection SSHConnection
		publicKey  string
	}
	targets := []target{}
	for _, invite := range e.server.Runtime.Authority.Snapshot().Invites {
		if invite.NodeSetup == nil || len(invite.NodeSetup.Mappings("wireguard")) == 0 {
			continue
		}
		connection, ok := e.connection(invite.DeviceID)
		if !ok {
			continue
		}
		_, identity, _, err := e.server.setupOwner(invite.DeviceID)
		if err != nil {
			continue
		}
		targets = append(targets, target{invite.DeviceID, connection, identity.DevicePublicKey})
	}
	var mu sync.Mutex
	var failures error
	var group sync.WaitGroup
	limit := make(chan struct{}, 3)
	for _, selected := range targets {
		group.Add(1)
		go func() {
			defer group.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			body, err := e.server.EnrollmentSSH.Run(ctx, selected.connection, "set -eu\nexec /usr/local/lib/loom-client/current/loom client node-setup inspect\n")
			var value NodeSetupLocalInputs
			if err == nil {
				err = DecodeCanonical(bytes.TrimSuffix(body, []byte{'\n'}), &value, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 8, MaxItems: 1024})
			}
			if err == nil && (value.NodeID != selected.node || value.NetworkID != e.server.Config.NetworkID || value.DevicePublicKey != selected.publicKey) {
				err = errors.New("node mapping readback differs from its current authenticated identity")
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures = errors.Join(failures, errors.New("direct node mapping could not be verified"))
				return
			}
			addresses := []string{}
			for _, mapping := range value.Ingress {
				found := false
				for _, address := range addresses {
					found = found || address == mapping.HostAddress
				}
				if !found {
					addresses = append(addresses, mapping.HostAddress)
				}
			}
			sort.Strings(addresses)
			nodes = append(nodes, localconfig.NodeNetwork{ID: selected.node, ManagementHost: selected.connection.Host, ManagementPort: selected.connection.Port, HostAddresses: addresses, Ingress: setupWGRecoveryIngress(value.Ingress)})
		}()
	}
	group.Wait()
	// An unavailable new node cannot erase a separately verified legacy node's
	// recovery capability. Its missing mapping simply supplies no candidates.
	if len(nodes) == 0 && failures != nil {
		return nil, "", failures
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	for i := 1; i < len(nodes); i++ {
		if nodes[i-1].ID == nodes[i].ID {
			return nil, "", errors.New("two infrastructure inputs claim one WG recovery node")
		}
	}
	e.mu.Lock()
	e.nodes = nodes
	e.mu.Unlock()
	return nodes, e.server.Config.NodeID, nil
}

// Only the declared WG ranges supply recovery candidates. A Hy2 local port
// remains reserved while its certificate is pending and no socket exists yet.
func setupWGRecoveryIngress(ingress []localconfig.IngressMapping) []localconfig.IngressMapping {
	result := []localconfig.IngressMapping{}
	for _, mapping := range ingress {
		if mapping.Purpose != "wireguard" {
			continue
		}
		reserved := 0
		for _, other := range ingress {
			if other.Purpose == "hysteria2" && other.HostPorts.First >= mapping.HostPorts.First && other.HostPorts.First <= mapping.HostPorts.Last {
				reserved = other.HostPorts.First
			}
		}
		if reserved == 0 {
			result = append(result, mapping)
			continue
		}
		if reserved > mapping.HostPorts.First {
			before := mapping
			before.HostPorts.Last = reserved - 1
			before.PublicPorts.Last = mapping.PublicPorts.First + reserved - mapping.HostPorts.First - 1
			result = append(result, before)
		}
		if reserved < mapping.HostPorts.Last {
			after := mapping
			after.HostPorts.First = reserved + 1
			after.PublicPorts.First = mapping.PublicPorts.First + reserved - mapping.HostPorts.First + 1
			result = append(result, after)
		}
	}
	return result
}
func (e *setupWGRecovery) mapping(node string, resource TransportResource) (netip.AddrPort, error) {
	e.mu.Lock()
	nodes := e.nodes
	e.mu.Unlock()
	return localconfig.IngressAddress(nodes, node, "udp", resource.DialHost, resource.DialPort)
}

func (e *setupWGRecovery) WGPortCheck(ctx context.Context, node string, view DeviceView) error {
	connection, ok := e.connection(node)
	if !ok {
		if e.legacy != nil {
			return e.legacy.WGPortCheck(ctx, node, view)
		}
		return errors.New("no WG management capability")
	}
	if view.DeviceID != node {
		return errors.New("WG management target differs")
	}
	script, err := WGRecoveryCheckScript(view, false)
	if err != nil {
		return err
	}
	body, err := e.server.EnrollmentSSH.Run(ctx, connection, WGRecoveryPythonCommand(script)+"\n")
	if err != nil {
		return err
	}
	if !bytes.Equal(body, []byte("ok\n")) {
		return errors.New("independent management return path could not be verified")
	}
	return nil
}
func (e *setupWGRecovery) WGPortOccupied(ctx context.Context, node string, resource TransportResource) ([]int, error) {
	connection, ok := e.connection(node)
	if !ok {
		if e.legacy != nil {
			return e.legacy.WGPortOccupied(ctx, node, resource)
		}
		return nil, errors.New("no WG management capability")
	}
	mapped, err := e.mapping(node, resource)
	if err != nil {
		return nil, err
	}
	script, err := WGRecoveryOccupiedScript(resource, mapped)
	if err != nil {
		return nil, err
	}
	body, err := e.server.EnrollmentSSH.Run(ctx, connection, WGRecoveryPythonCommand(script)+"\n")
	if err != nil {
		return nil, err
	}
	var ports []int
	if DecodeCanonical(bytes.TrimSuffix(body, []byte{'\n'}), &ports, ContractDecodeLimits{MaxBytes: 256 << 10, MaxDepth: 2, MaxItems: 65536}) != nil || len(ports) == 0 {
		return nil, errors.New("invalid occupied UDP readback")
	}
	for i, port := range ports {
		if port < 1 || port > 65535 || i > 0 && ports[i-1] >= port {
			return nil, errors.New("ambiguous occupied UDP readback")
		}
	}
	return ports, nil
}
func (e *setupWGRecovery) WGPortDeliver(ctx context.Context, node string, envelope DeviceViewEnvelope, resourceID string) error {
	connection, ok := e.connection(node)
	if !ok {
		if e.legacy != nil {
			return e.legacy.WGPortDeliver(ctx, node, envelope, resourceID)
		}
		return errors.New("no WG management delivery capability")
	}
	if envelope.View.DeviceID != node || envelope.View.Platform != "linux" || envelope.Validate() != nil {
		return errors.New("invalid signed node configuration delivery")
	}
	body, err := CanonicalEncode(envelope)
	if err != nil || len(body) > 5<<20 {
		return errors.New("node view exceeds delivery bounds")
	}
	var local map[string]any
	for _, resource := range envelope.View.Resources {
		if resource.ID == resourceID && resource.OwnerNodeID == node {
			mapped, err := e.mapping(node, resource)
			if err != nil {
				return err
			}
			local = map[string]any{"resource_id": resourceID, "port": mapped.Port()}
		}
	}
	script := WGRecoveryPythonCommand(WGRecoveryDeliveryScript(envelope, body, local))
	marker := "LOOM_WG_VIEW_" + strings.TrimPrefix(ReleaseDigest(body), "sha256:")
	result, err := e.server.EnrollmentSSH.Run(ctx, connection, script+" <<'"+marker+"'\n"+string(body)+"\n"+marker+"\n")
	if err != nil {
		return err
	}
	if !bytes.Equal(result, []byte("ok\n")) {
		return errors.New("WG view and listener delivery could not be confirmed")
	}
	return nil
}
