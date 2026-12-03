package deviceclient

import (
	"slices"

	"loom/internal/control"
)

// AcceptSupersedingRangeAuthority uses the usual signed identity and progress
// checks. Missing content cannot implicitly authorize a legacy mode change.
// Once the current scoped execution boundary changes, its original envelope
// remains the only authority even if its runtime still needs to repair content.
func AcceptSupersedingRangeAuthority(state State, envelope control.DeviceViewEnvelope) (State, bool, error) {
	if state.LKG == nil || state.LKG.View.InternetRanges == nil || envelope.View.InternetRanges == nil {
		return state, false, nil
	}
	if err := validateLKGAdvance(state, envelope); err != nil {
		return State{}, false, err
	}
	previous, next := state.LKG.View, envelope.View
	before, err := control.RuntimeExecutionDigest(previous)
	if err != nil {
		return State{}, false, err
	}
	after, err := control.RuntimeExecutionDigest(retainOldServicePermissions(previous, next))
	if err != nil {
		return State{}, false, err
	}
	if before == after {
		return state, false, nil
	}
	accepted, err := AcceptLKG(state, envelope)
	return accepted, err == nil, err
}

// A newly offered scoped Service starts disabled. Its independent grant does
// not revoke permission from a complete generation. Compare all old service
// and shared execution inputs to establish that they remain authorized.
func retainOldServicePermissions(previous, next control.DeviceView) control.DeviceView {
	added := map[string]bool{}
	refs := []control.InternetRangeReference{}
	for _, ref := range *next.InternetRanges {
		if _, exists := previous.InternetRangeFor(ref.ServiceID); exists {
			refs = append(refs, ref)
		} else {
			added[ref.ServiceID] = true
		}
	}
	next.InternetRanges = &refs
	next.Services = slices.DeleteFunc(slices.Clone(next.Services), func(service control.Service) bool { return added[service.ID] })
	addedPolicies := map[string]bool{}
	next.Policies = slices.DeleteFunc(slices.Clone(next.Policies), func(policy control.NetworkPolicy) bool {
		if !added[policy.ServiceID] {
			return false
		}
		addedPolicies[policy.ID] = true
		return true
	})
	next.PolicyIDs = slices.DeleteFunc(slices.Clone(next.PolicyIDs), func(id string) bool { return addedPolicies[id] })
	return next
}
