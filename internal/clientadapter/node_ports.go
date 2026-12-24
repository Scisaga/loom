package clientadapter

import (
	"bytes"
	"encoding/json"
	"errors"

	"loom/internal/control"
)

const nodePortsKey = "loom_node_ports"
const nodePortsTag = "loom-node-ports"

// Only transitory per-protocol port assignments may change in place.
// Validate the complete set before removing it from the static comparison.
func nodePorts(value any) (map[string]control.NodeService, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var table map[string]control.NodeService
	if decoder.Decode(&table) != nil || len(table) == 0 {
		return nil, errors.New("invalid node port projection")
	}
	raw, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("invalid node port table")
	}
	type address struct {
		node string
		udp  bool
		port uint16
	}
	used := map[address]bool{}
	for id, svc := range table {
		// The JSON decoder accepts case variants and null slices. Require
		// the same keys and omission rules as the accepted projection.
		fields, ok := raw[id].(map[string]any)
		_, tcp := fields["tcp_ports"]
		_, udp := fields["udp_ports"]
		count := 2
		if tcp {
			count++
		}
		if udp {
			count++
		}
		if !ok || fields["node_id"] != svc.NodeID || fields["loopback"] != svc.Loopback ||
			tcp != (svc.TCPPorts != nil) || udp != (svc.UDPPorts != nil) ||
			len(fields) != count ||
			control.ValidateID(id) != nil || svc.Validate() != nil {
			return nil, errors.New("invalid node service ports")
		}
		for i, ports := range [][]uint16{svc.TCPPorts, svc.UDPPorts} {
			for _, port := range ports {
				key := address{svc.NodeID, i == 1, port}
				if used[key] {
					return nil, errors.New("ambiguous node service ports")
				}
				used[key] = true
			}
		}
	}
	return table, nil
}

func sameNodeFacilities(before, after any) bool {
	if before == nil || after == nil {
		return before == nil && after == nil
	}
	a, err := nodePorts(before)
	if err != nil {
		return false
	}
	b, err := nodePorts(after)
	if err != nil || len(a) != len(b) {
		return false
	}
	for id, x := range a {
		if y := b[id]; x.NodeID != y.NodeID || x.Loopback != y.Loopback {
			return false
		}
	}
	return true
}
