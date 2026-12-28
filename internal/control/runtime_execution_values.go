package control

import (
	"errors"
	"sort"

	"loom/protocol"
)

// DeviceExecution is a one-way calculation result, never a signed value, LKG,
// durable authorization, input decoder or independently managed lifecycle.
type DeviceExecution struct {
	DeviceView
	SelectedPolicyIDs    []string
	Links                []NetworkLink
	Routes               []RouteCandidate
	RuntimeProfile       *RuntimeProfile
	BusinessProbeTargets []ServiceProbeTargets
	WireGuardPeers       []WireGuardAccessPeer
	AccessGrants         []AccessGrant
	PolicyExits          []PolicyExits
}
type AccessGrant struct {
	DeviceID string
	PolicyID string
}
type PolicyExits struct {
	PolicyID string
	NodeIDs  []string
}

func (DeviceExecution) MarshalJSON() ([]byte, error) {
	return nil, errors.New("execution projections cannot be signed or persisted as authorization")
}

// ProjectDeviceExecution derives only explicitly selected access Policies. A
// nil/empty selection means pending, never "all granted" or an implicit default.
func ProjectDeviceExecution(view DeviceView, selected []string, verifiedContent ...map[string]protocol.InternetRangeManifest) (DeviceExecution, error) {
	var ranges map[string]protocol.InternetRangeManifest
	if view.InternetRanges != nil {
		var content map[string]protocol.InternetRangeManifest
		if len(verifiedContent) != 0 {
			content = verifiedContent[0]
		}
		var err error
		ranges, err = AuthenticatedInternetRanges(view, content)
		if err != nil {
			return DeviceExecution{}, err
		}
	}
	return projectDeviceExecution(view, selected, ranges)
}

// ProjectDeviceHost renders the same authorization for local capture editing.
// The separate native table is canonical JSON and never a local editing input.
// An identical previous table may be shared. Both input and output are read-only.
func ProjectDeviceHost(view DeviceView, verified map[string]VerifiedInternetRange, previous []byte) (*RuntimeProfile, []byte, error) {
	if err := CheckInternetRangePolicies(view, verified); err != nil {
		return nil, nil, err
	}
	execution, err := projectDeviceExecution(view, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	table, err := verifiedRangeTable(view, verified, previous)
	if err != nil {
		return nil, nil, err
	}
	return execution.RuntimeProfile, table, nil
}

func projectDeviceExecution(view DeviceView, selected []string, ranges map[string]protocol.InternetRangeManifest) (DeviceExecution, error) {
	execution, err := ProjectDeviceCandidates(view, selected)
	if err != nil {
		return DeviceExecution{}, err
	}
	credentials, err := executionCredentials(view)
	if err != nil {
		return DeviceExecution{}, err
	}
	_, execution.RuntimeProfile, err = renderSegmentedRuntime(execution, credentials, ranges)
	return execution, err
}

// ProjectDeviceCandidates omits native rendering for selection, reports and UI.
func ProjectDeviceCandidates(view DeviceView, selected []string) (DeviceExecution, error) {
	if err := view.Validate(); err != nil {
		return DeviceExecution{}, err
	}
	execution, err := executionFacts(view)
	if err != nil {
		return DeviceExecution{}, err
	}
	if selected == nil {
		selected = []string{}
	}
	if err = validateIDSet(selected); err != nil {
		return DeviceExecution{}, err
	}
	services, policies, err := servicePermissionValues(view)
	if err != nil {
		return DeviceExecution{}, err
	}
	internetDefault := false
	chosen := map[string]bool{}
	for _, id := range selected {
		policy, ok := policies[id]
		service := services[policy.ServiceID]
		if !ok || policy.Action != "allow" {
			return DeviceExecution{}, errors.New("execution requested an unassigned Policy")
		}
		if chosen[service.ID] {
			return DeviceExecution{}, errors.New("a Service has multiple selected Policies")
		}
		chosen[service.ID] = true
		if service.Kind == "internet" {
			ref, scoped := view.InternetRangeFor(service.ID)
			if !scoped || ref.IsDefault() {
				if internetDefault {
					return DeviceExecution{}, errors.New("only one default Internet Policy can execute")
				}
				internetDefault = true
			}
		}
		candidates, err := candidateEntries(execution, service, policy)
		if err != nil {
			return DeviceExecution{}, err
		}
		execution.Routes = append(execution.Routes, candidates...)
	}
	execution.SelectedPolicyIDs = append([]string{}, selected...)
	sort.Slice(execution.Routes, func(i, j int) bool { return execution.Routes[i].ID < execution.Routes[j].ID })
	return execution, nil
}
