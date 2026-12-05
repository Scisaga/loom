package control

import (
	"errors"
	"reflect"
	"slices"
	"strings"
)

// InternetRangeMigrationOperations derives the next independent ordinary
// operations from a fresh private projection. The exact accepted range and
// ordinary facts are the progress records, including after a lost response.
func InternetRangeMigrationOperations(snapshot WebSnapshot, review InternetRangeMigrationPreview) ([]Operation, error) {
	if !snapshot.Capabilities.Admin || snapshot.NetworkID != review.NetworkID || snapshot.ControlConfigID != review.ControlConfigID || len(review.Services) != 3 {
		return nil, errors.New("current network or member table differs from the reviewed migration")
	}
	point, err := review.Proposal.Digest()
	position := review.Proposal.Position
	if err != nil || position.Validate() != nil || position.NetworkID != review.NetworkID || position.ControlConfigID != review.ControlConfigID {
		return nil, errors.New("invalid reviewed range migration position")
	}
	current := EmptyInternetRangeFrontier()
	if snapshot.InternetRangeFrontier != nil {
		current = *snapshot.InternetRangeFrontier
	}
	active := current == (InternetRangeFrontier{Sequence: position.Sequence, Digest: point})
	if !active && current != (InternetRangeFrontier{Sequence: position.Sequence - 1, Digest: position.PreviousDigest}) {
		return nil, errors.New("another range submission has already advanced the migration")
	}
	targets := make(map[string]TargetState, len(snapshot.Targets))
	for _, target := range snapshot.Targets {
		targets[target.TargetKind+"\x00"+target.TargetID] = target
	}
	for _, item := range review.Services {
		target := targets["service\x00"+item.ID]
		if target.Deleted || target.Conflicted {
			return nil, errors.New("a reviewed Service is deleted or conflicted")
		}
		if !active && !slices.Equal(target.MaterialIDs, item.ReviewedMaterialIDs) {
			return nil, errors.New("a Service changed after migration review")
		}
		if active && !slices.ContainsFunc(snapshot.InternetRangeSummaries, func(summary InternetRangeSummary) bool {
			return summary.ServiceID == item.ID && summary.Digest == item.Digest
		}) {
			return nil, errors.New("a confirmed Service range differs from review")
		}
	}
	policies := make(map[string]NetworkPolicy, len(snapshot.Policies))
	for _, policy := range snapshot.Policies {
		policies[policy.ID] = policy
	}
	replaced := map[string]bool{}
	old := map[string]bool{}
	for _, change := range review.Policies {
		id := change.Before.ID
		old[id] = true
		target := targets["policy\x00"+id]
		if target.Conflicted || (!active || !change.RequiresChoice || !target.Deleted) && !reflect.DeepEqual(policies[id], change.Before) {
			return nil, errors.New("an original Policy changed after migration review")
		}
		if change.RequiresChoice {
			replaced[id] = true
		}
	}
	for _, invite := range snapshot.PolicyInvites {
		if slices.ContainsFunc(invite.PolicyIDs, func(id string) bool { return old[id] }) {
			return nil, errors.New("an active invitation still uses a reviewed Internet Policy")
		}
	}
	grants := map[string]InternetRangeMigrationGrant{}
	for _, grant := range review.Devices {
		grants[grant.ID] = grant
	}
	for _, device := range snapshot.Devices {
		if grant, reviewed := grants[device.ID]; reviewed {
			if !device.Authorized || device.Conflicted || device.Deleted || !slices.Contains(device.Roles, "access") ||
				!slices.Equal(device.PolicyIDs, grant.Before) && (!active || !slices.Equal(device.PolicyIDs, grant.PolicyIDs)) {
				return nil, errors.New("a device grant changed after migration review")
			}
			delete(grants, device.ID)
		} else if device.Authorized && slices.ContainsFunc(device.PolicyIDs, func(id string) bool { return old[id] }) {
			return nil, errors.New("an additional device uses a reviewed Internet Policy")
		}
	}
	if len(grants) != 0 {
		return nil, errors.New("a reviewed device grant is missing")
	}
	var creates, assignments, retirements []Operation
	for _, policy := range review.AddedPolicies {
		if err := policy.Validate(); err != nil {
			return nil, err
		}
		if target, found := targets["policy\x00"+policy.ID]; found {
			if !active || target.Conflicted || target.Deleted || !reflect.DeepEqual(policies[policy.ID], policy) {
				return nil, errors.New("a generated fixed Policy identity is no longer available")
			}
			continue
		}
		if active {
			deps := slices.Clone(targets["service\x00"+policy.ServiceID].MaterialIDs)
			nodes := append(slices.Clone(policy.EntryScope.NodeIDs), policy.RelayScope.NodeIDs...)
			if policy.ExitScope != nil {
				nodes = append(nodes, policy.ExitScope.NodeIDs...)
			}
			if policy.LocalEgressDevices != nil {
				nodes = append(nodes, (*policy.LocalEgressDevices)...)
			}
			for _, id := range nodes {
				deps = append(deps, targets["device\x00"+id].MaterialIDs...)
			}
			creates = append(creates, migrationOperation(point, "policy.put", "policy", policy.ID, deps, policy))
		}
	}
	if !active || len(creates) != 0 {
		return creates, nil
	}
	for _, grant := range review.Devices {
		for _, device := range snapshot.Devices {
			if device.ID != grant.ID || slices.Equal(device.PolicyIDs, grant.PolicyIDs) {
				continue
			}
			deps := slices.Clone(targets["device\x00"+device.ID].MaterialIDs)
			for _, id := range grant.PolicyIDs {
				policy, found := policies[id]
				if !found {
					return nil, errors.New("a reviewed fixed Policy is unavailable")
				}
				deps = append(deps, targets["policy\x00"+id].MaterialIDs...)
				deps = append(deps, targets["service\x00"+policy.ServiceID].MaterialIDs...)
			}
			roles := slices.DeleteFunc(slices.Clone(device.Roles), func(role string) bool { return role == "control" })
			value := DevicePut{
				ID: device.ID, Name: device.Name, Responsibilities: roles, PolicyIDs: grant.PolicyIDs,
				DistributionURLs: append([]string{}, device.DistributionURLs...),
				DNSServers:       append([]string(nil), device.DNSServers...),
			}
			if err := value.Validate(); err != nil {
				return nil, err
			}
			assignments = append(assignments, migrationOperation(point, "device.put", "device", value.ID, deps, value))
		}
	}
	if len(assignments) != 0 {
		return assignments, nil
	}
	for _, device := range snapshot.Devices {
		if device.Authorized && slices.ContainsFunc(device.PolicyIDs, func(id string) bool { return replaced[id] }) {
			return nil, errors.New("an original Auto Policy still has an authorized reference")
		}
	}
	for _, change := range review.Policies {
		id := change.Before.ID
		target := targets["policy\x00"+id]
		if change.RequiresChoice && !target.Deleted {
			retirements = append(retirements, migrationOperation(point, "policy.delete", "policy", id, target.MaterialIDs, DeleteTarget{ID: id}))
		}
	}
	return retirements, nil
}

func migrationOperation(point, operation, kind, target string, dependencies []string, value MaterialPayload) Operation {
	request := endpointByteDigest([]byte(point + "\x00" + operation + "\x00" + target))
	return Operation{Schema: 3, RequestID: "internet-migration-" + strings.TrimPrefix(request, "sha256:"), Operation: operation,
		TargetKind: kind, TargetID: target, Dependencies: sortedUniqueDependencies(dependencies), Payload: value}
}
