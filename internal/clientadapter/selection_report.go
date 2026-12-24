package clientadapter

import (
	"errors"
	"slices"
	"sort"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

// ReportSelections projects actual complete selector readback. Target choices
// must share the saved Policy and Service; they cannot add a grant.
func ReportSelections(view control.DeviceView, preference clientmodel.Preference, statuses []SelectionStatus) ([]control.ReportSelection, error) {
	execution, err := control.ProjectDeviceCandidates(view, clientmodel.MeasurementPolicies(preference, view))
	if err != nil {
		return nil, err
	}
	return ReportSelectionsFromExecution(execution, preference, statuses)
}

// ReportSelectionsFromExecution shares the report writer's current candidate
// projection. A readback still needs a matching granted policy, scope and target.
func ReportSelectionsFromExecution(execution control.DeviceExecution, preference clientmodel.Preference, statuses []SelectionStatus) ([]control.ReportSelection, error) {
	view := execution.DeviceView
	if err := SetReportedChoices(&control.DeviceReport{}, view, preference); err != nil {
		return nil, err
	}
	if !slices.Equal(execution.SelectedPolicyIDs, clientmodel.MeasurementPolicies(preference, view)) {
		return nil, errors.New("report execution does not match the saved choices")
	}
	seenScopes := map[string]bool{}
	routes := map[string]control.RouteCandidate{}
	for _, route := range execution.Routes {
		routes[route.ID] = route
	}
	result := []control.ReportSelection{}
	for _, status := range statuses {
		base, exists := routes[status.CandidateID]
		policy := preference.PolicyForScope(status.Scope)
		if !exists || !clientmodel.ValidSelectorScope(status.Scope) || seenScopes[status.Scope] || base.PolicyID != policy || clientmodel.CandidateSelectorScope(clientmodel.RouteCandidate{Scope: base.Scope}) != status.Scope {
			return nil, errors.New("actual selection is outside the current Policy")
		}
		seenScopes[status.Scope] = true
		result = append(result, control.ReportSelection{ServiceID: base.ServiceID, PolicyID: policy, CandidateID: base.ID})
		for target, id := range status.Targets {
			route, exists := routes[id]
			_, _, _, targetErr := protocol.ParseConnectionTargetKey(target)
			if !exists || targetErr != nil || route.PolicyID != policy || route.ServiceID != base.ServiceID {
				return nil, errors.New("actual target selection is outside the current Policy")
			}
			result = append(result, control.ReportSelection{ServiceID: base.ServiceID, PolicyID: policy, CandidateID: id, Target: target})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].ServiceID+"\x00"+result[i].Target < result[j].ServiceID+"\x00"+result[j].Target
	})
	return result, nil
}
