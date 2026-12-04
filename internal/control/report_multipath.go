package control

import "loom/protocol"

// MultipathPathsForView keeps diagnostics attached to the View in which the
// current policy, exit, and entry resource still have those identities.
func MultipathPathsForView(view DeviceView, paths []protocol.MultipathPath) []protocol.MultipathPath {
	current := make([]protocol.MultipathPath, 0, len(paths))
	if len(paths) == 0 || !containsString(view.Responsibilities, "access") {
		return current
	}
	policies := make(map[string]NetworkPolicy)
	for _, policy := range view.Policies {
		if policy.Action == "allow" && containsString(view.PolicyIDs, policy.ID) && !policy.permitsDirect() &&
			policy.ExitScope != nil && policy.ExitScope.Mode == "only" && len(policy.ExitScope.NodeIDs) == 1 {
			policies[policy.ID] = policy
		}
	}
	services := make(map[string]Service, len(view.Services))
	for _, service := range view.Services {
		services[service.ID] = service
	}
	resources := make(map[string]TransportResource, len(view.Resources))
	for _, resource := range view.Resources {
		resources[resource.ID] = resource
	}
	for _, path := range paths {
		policy, ok := policies[path.PolicyID]
		if !ok || len(path.Nodes) == 0 || policy.ServiceID != path.ServiceID || services[path.ServiceID].Kind != "internet" ||
			path.FinalExit != policy.ExitScope.NodeIDs[0] || path.FinalExit == view.DeviceID || !policy.EntryScope.Allows(path.Nodes[0]) ||
			policy.MaxHops > 0 && len(path.Nodes) > policy.MaxHops {
			continue
		}
		allowedRelays := true
		for i := 1; i+1 < len(path.Nodes); i++ {
			if !policy.RelayScope.Allows(path.Nodes[i]) {
				allowedRelays = false
				break
			}
		}
		if !allowedRelays {
			continue
		}
		if path.Nodes[0] == view.DeviceID {
			if !containsString(view.Responsibilities, "forward") || path.FirstResource != "" && path.FirstResource != view.DeviceID {
				continue
			}
		} else {
			resource, known := resources[path.FirstResource]
			if !known || resource.OwnerNodeID != path.Nodes[0] || resource.AccessHY2ResourceID != "" || resource.Kind != "wireguard" && resource.Kind != "hysteria2" ||
				resource.Kind == "wireguard" && !resource.AccessEnabled || resource.Kind == "hysteria2" && resource.LinkOnly {
				continue
			}
		}
		current = append(current, path)
	}
	return current
}
