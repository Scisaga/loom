package clientmodel

import (
	"errors"
	"slices"
	"sort"

	"loom/internal/control"
)

func EmptyPreference() Preference { return Preference{Schema: 3} }

// InitialPreference is used once, when the identity accepts its first LKG.
// Later changes reconcile an existing value and never initialize it again.
func InitialPreference(view control.DeviceView) Preference {
	if view.InternetRanges != nil {
		return initialScopedPreference(view)
	}
	services, options := PolicyOptions(view)
	kinds := map[string]string{}
	for _, service := range services {
		kinds[service.ID] = service.Kind
	}
	internet := []string{}
	lan := map[string][]string{}
	for _, policy := range options {
		switch kinds[policy.ServiceID] {
		case "local_network", "node":
			lan[policy.ServiceID] = append(lan[policy.ServiceID], policy.ID)
		case "internet":
			internet = append(internet, policy.ID)
		}
	}
	result := EmptyPreference()
	if len(internet) == 1 {
		result.PolicyID = internet[0]
	}
	for service, choices := range lan {
		if len(choices) == 1 {
			if result.LANPolicyIDs == nil {
				result.LANPolicyIDs = map[string]string{}
			}
			result.LANPolicyIDs[service] = choices[0]
		}
	}
	return result
}

// PolicyOptions projects only this device's own usable grants. Receiver-side
// policies and references to a deleted Service never become client choices.
func PolicyOptions(view control.DeviceView) ([]control.Service, []control.NetworkPolicy) {
	services := []control.Service{}
	policies := []control.NetworkPolicy{}
	for _, service := range view.Services {
		found := false
		for _, policy := range view.Policies {
			if policy.ServiceID == service.ID && policy.Action == "allow" && containsPolicy(view.PolicyIDs, policy.ID) {
				policies = append(policies, policy)
				found = true
			}
		}
		if found {
			services = append(services, service)
		}
	}
	sort.Slice(services, func(i, j int) bool { return services[i].ID < services[j].ID })
	sort.Slice(policies, func(i, j int) bool { return policies[i].ID < policies[j].ID })
	return services, policies
}

// Missing grants clear the current choice. A newly authorized node Service
// selects its sole usable Policy when an authenticated View first offers it.
func ReconcilePreference(preference Preference, view control.DeviceView, previous ...control.DeviceView) (Preference, error) {
	if err := preference.Validate(); err != nil {
		return Preference{}, err
	}
	if view.InternetRanges != nil || preference.HasScopedChoices() {
		return reconcileScopedPreference(preference, view, previous)
	}
	result := preference.Clone()
	result.PolicyID = ""
	result.LANPolicyIDs = nil
	services, options := PolicyOptions(view)
	kinds := map[string]string{}
	for _, service := range services {
		kinds[service.ID] = service.Kind
	}
	for _, policy := range options {
		if kinds[policy.ServiceID] == "internet" && policy.ID == preference.PolicyID {
			result.PolicyID = policy.ID
		}
		if kinds[policy.ServiceID] != "internet" && preference.LANPolicyIDs[policy.ServiceID] == policy.ID {
			if result.LANPolicyIDs == nil {
				result.LANPolicyIDs = map[string]string{}
			}
			result.LANPolicyIDs[policy.ServiceID] = policy.ID
		}
	}
	result.enableNewNodeServices(services, options, previous)
	return result, nil
}

func (preference *Preference) enableNewNodeServices(services []control.Service, options []control.NetworkPolicy, previous []control.DeviceView) {
	if len(previous) == 0 {
		return
	}
	old, _ := PolicyOptions(previous[0])
	prior := map[string]bool{}
	for _, service := range old {
		prior[service.ID] = true
	}
	added := map[string]bool{}
	for _, service := range services {
		if service.NodeService != nil && !prior[service.ID] && preference.SavedPolicyID(service.ID) == "" {
			added[service.ID] = true
		}
	}
	choices := map[string]string{}
	for _, policy := range options {
		if !added[policy.ServiceID] {
			continue
		}
		if _, ambiguous := choices[policy.ServiceID]; ambiguous {
			choices[policy.ServiceID] = ""
		} else {
			choices[policy.ServiceID] = policy.ID
		}
	}
	for serviceID, policyID := range choices {
		if policyID == "" {
			continue
		}
		if preference.HasScopedChoices() {
			(*preference.ServicePolicyIDs)[serviceID] = policyID
		} else {
			if preference.LANPolicyIDs == nil {
				preference.LANPolicyIDs = map[string]string{}
			}
			preference.LANPolicyIDs[serviceID] = policyID
		}
	}
}
func ChoosePolicy(preference Preference, view control.DeviceView, policyID string) (Preference, error) {
	if err := preference.Validate(); err != nil {
		return Preference{}, err
	}
	if view.InternetRanges != nil || preference.HasScopedChoices() {
		return chooseScopedPolicy(preference, view, policyID)
	}
	services, options := PolicyOptions(view)
	kinds := map[string]string{}
	for _, service := range services {
		kinds[service.ID] = service.Kind
	}
	for _, policy := range options {
		if policy.ID == policyID {
			next := preference.Clone()
			if kinds[policy.ServiceID] != "internet" {
				if next.LANPolicyIDs == nil {
					next.LANPolicyIDs = map[string]string{}
				}
				next.LANPolicyIDs[policy.ServiceID] = policy.ID
			} else {
				next.PolicyID = policy.ID
			}
			return next, nil
		}
	}
	return Preference{}, errors.New("requested Policy is not granted for this Service")
}

func DisableService(preference Preference, view control.DeviceView, serviceID string) (Preference, error) {
	for _, service := range view.Services {
		if service.ID != serviceID || service.NodeService == nil {
			continue
		}
		next, err := ReconcilePreference(preference, view)
		if err != nil {
			return Preference{}, err
		}
		if next.PolicyForScope(service.Scope()) == "" {
			return Preference{}, errors.New("node Service is not enabled")
		}
		if next.HasScopedChoices() {
			delete(*next.ServicePolicyIDs, serviceID)
		} else {
			delete(next.LANPolicyIDs, serviceID)
			if len(next.LANPolicyIDs) == 0 {
				next.LANPolicyIDs = nil
			}
		}
		return next, nil
	}
	return DisableInternetService(preference, view, serviceID)
}

// Exactly one granted user choice may change under the identity file lock.
func ValidatePreferenceChange(before, after Preference, view control.DeviceView) error {
	if after.Validate() != nil {
		return errors.New("invalid saved Policy choices")
	}
	services, options := PolicyOptions(view)
	for _, policy := range options {
		next, err := ChoosePolicy(before, view, policy.ID)
		if err == nil && next.Equal(after) {
			return nil
		}
	}
	for _, service := range services {
		if service.NodeService != nil {
			if next, err := DisableService(before, view, service.ID); err == nil && next.Equal(after) {
				return nil
			}
		}
	}
	if before.HasScopedChoices() && after.HasScopedChoices() {
		for _, serviceID := range *before.EnabledInternetServiceIDs {
			next, err := DisableInternetService(before, view, serviceID)
			if err == nil && next.Equal(after) {
				return nil
			}
		}
	}
	return errors.New("choose one granted Policy against the current protected profile")
}

func containsPolicy(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

// SelectedServiceID is a display/sampling projection of the one saved Policy.
func SelectedServiceID(view control.DeviceView, preference Preference) string {
	_, options := PolicyOptions(view)
	for _, policy := range options {
		if policy.ID == preference.PolicyID {
			return policy.ServiceID
		}
	}
	return ""
}

// SelectorScopes identifies the one local access selection, independently of
// the number of granted Services or currently executable candidates.
func SelectorScopes(view control.DeviceView) []string {
	if !containsPolicy(view.Responsibilities, "access") {
		return []string{}
	}
	scopes := []string{}
	if view.InternetRanges == nil {
		scopes = append(scopes, control.AccessSelectorScope)
	}
	services, _ := PolicyOptions(view)
	for _, service := range services {
		if service.Kind == "local_network" || service.NodeService != nil || view.InternetRanges != nil {
			scopes = append(scopes, service.Scope())
		}
	}
	sort.Strings(scopes)
	return scopes
}

// MeasurementPolicies limits access exploration to the current Internet choice
// and independent selected LAN mappings; egress coverage remains role-owned.
func MeasurementPolicies(preference Preference, views ...control.DeviceView) []string {
	if preference.HasScopedChoices() {
		values := make([]string, 0, len(*preference.ServicePolicyIDs))
		if len(views) != 0 {
			for _, service := range views[0].Services {
				if policy := preference.PolicyForScope(service.Scope()); policy != "" {
					values = append(values, policy)
				}
			}
		} else {
			for _, service := range *preference.EnabledInternetServiceIDs {
				values = append(values, preference.SavedPolicyID(service))
			}
		}
		slices.Sort(values)
		return slices.Compact(values)
	}
	values := []string{}
	if preference.PolicyID != "" {
		values = append(values, preference.PolicyID)
	}
	for _, policy := range preference.LANPolicyIDs {
		if !containsPolicy(values, policy) {
			values = append(values, policy)
		}
	}
	sort.Strings(values)
	return values
}

func PolicyForSelector(preference Preference, scope string) Preference {
	if preference.HasScopedChoices() || privateServiceScope(scope) {
		return Preference{Schema: 3, PolicyID: preference.PolicyForScope(scope)}
	}
	return Preference{Schema: 3, PolicyID: preference.PolicyID}
}

// ChangedSelectorScopes confines an explicit user operation to its Internet or
// LAN choice. Performance-only updates never use this connection-close path.
func ChangedSelectorScopes(before, after Preference, views ...control.DeviceView) []string {
	if len(views) != 0 && (before.HasScopedChoices() || after.HasScopedChoices()) {
		return changedInternetSelectorScopes(before, after, views[0])
	}
	scopes := []string{}
	if before.PolicyID != after.PolicyID {
		scopes = append(scopes, control.AccessSelectorScope)
	}
	services := map[string]bool{}
	for service := range before.LANPolicyIDs {
		services[service] = true
	}
	for service := range after.LANPolicyIDs {
		services[service] = true
	}
	for id := range services {
		if before.LANPolicyIDs[id] != after.LANPolicyIDs[id] {
			scope := "local_network:" + id
			if len(views) != 0 {
				for _, service := range views[0].Services {
					if service.ID == id {
						scope = service.Scope()
						break
					}
				}
			}
			scopes = append(scopes, scope)
		}
	}
	sort.Strings(scopes)
	return scopes
}
