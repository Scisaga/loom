package clientmodel

import (
	"errors"
	"slices"

	"loom/internal/control"
)

func EmptyScopedPreference() Preference {
	return Preference{Schema: 3, ServicePolicyIDs: new(map[string]string{}), EnabledInternetServiceIDs: new([]string{})}
}

func (preference Preference) HasScopedChoices() bool {
	return preference.ServicePolicyIDs != nil && preference.EnabledInternetServiceIDs != nil
}

func (preference Preference) validateScopedChoices() error {
	if !preference.HasScopedChoices() || *preference.ServicePolicyIDs == nil || *preference.EnabledInternetServiceIDs == nil ||
		preference.PolicyID != "" || preference.LANPolicyIDs != nil {
		return errors.New("per-Service preference requires explicit choices and enabled Services")
	}
	for service, policy := range *preference.ServicePolicyIDs {
		if control.ValidateID(service) != nil || control.ValidateID(policy) != nil {
			return errors.New("invalid Policy choice")
		}
	}
	for i, service := range *preference.EnabledInternetServiceIDs {
		if (*preference.ServicePolicyIDs)[service] == "" || i > 0 && (*preference.EnabledInternetServiceIDs)[i-1] >= service {
			return errors.New("enabled Internet Services require matching saved choices and unique order")
		}
	}
	return nil
}

func (preference Preference) InternetServiceEnabled(serviceID string) bool {
	if !preference.HasScopedChoices() {
		return false
	}
	_, enabled := slices.BinarySearch(*preference.EnabledInternetServiceIDs, serviceID)
	return enabled
}

func (preference Preference) SavedPolicyID(serviceID string) string {
	if preference.HasScopedChoices() {
		return (*preference.ServicePolicyIDs)[serviceID]
	}
	return preference.LANPolicyIDs[serviceID]
}

func initialScopedPreference(view control.DeviceView) Preference {
	result := EmptyScopedPreference()
	services, options := PolicyOptions(view)
	byService := make(map[string][]string)
	for _, policy := range options {
		byService[policy.ServiceID] = append(byService[policy.ServiceID], policy.ID)
	}
	for _, service := range services {
		choices := byService[service.ID]
		if (service.Kind == "local_network" || service.NodeService != nil) && len(choices) == 1 {
			(*result.ServicePolicyIDs)[service.ID] = choices[0]
		}
	}
	return result
}

func reconcileScopedPreference(preference Preference, view control.DeviceView, previous []control.DeviceView) (Preference, error) {
	if !preference.HasScopedChoices() || view.InternetRanges == nil {
		return Preference{}, errors.New("per-Service choices require explicit policy selection migration")
	}
	result := EmptyScopedPreference()
	services, options := PolicyOptions(view)
	for _, policy := range options {
		if preference.SavedPolicyID(policy.ServiceID) == policy.ID {
			(*result.ServicePolicyIDs)[policy.ServiceID] = policy.ID
		}
	}
	result.enableNewNodeServices(services, options, previous)
	fallback := ""
	for _, serviceID := range *preference.EnabledInternetServiceIDs {
		ref, exists := view.InternetRangeFor(serviceID)
		if !exists || result.SavedPolicyID(serviceID) == "" {
			continue
		}
		if ref.IsDefault() {
			if len(previous) != 0 {
				old, had := previous[0].InternetRangeFor(serviceID)
				if !had || !old.IsDefault() {
					continue
				}
			}
			if fallback != "" {
				return Preference{}, errors.New("at most one default Internet Service may be enabled")
			}
			fallback = serviceID
		}
		*result.EnabledInternetServiceIDs = append(*result.EnabledInternetServiceIDs, serviceID)
	}
	return result, nil
}

func chooseScopedPolicy(preference Preference, view control.DeviceView, policyID string) (Preference, error) {
	next, err := reconcileScopedPreference(preference, view, nil)
	if err != nil {
		return Preference{}, err
	}
	_, options := PolicyOptions(view)
	for _, policy := range options {
		if policy.ID != policyID {
			continue
		}
		(*next.ServicePolicyIDs)[policy.ServiceID] = policy.ID
		ref, internet := view.InternetRangeFor(policy.ServiceID)
		if !internet || next.InternetServiceEnabled(policy.ServiceID) {
			return next, nil
		}
		if ref.IsDefault() {
			for _, id := range *next.EnabledInternetServiceIDs {
				if other, ok := view.InternetRangeFor(id); ok && other.IsDefault() {
					return Preference{}, errors.New("disable the currently enabled default Internet Service first")
				}
			}
		}
		*next.EnabledInternetServiceIDs = append(*next.EnabledInternetServiceIDs, policy.ServiceID)
		slices.Sort(*next.EnabledInternetServiceIDs)
		return next, nil
	}
	return Preference{}, errors.New("requested Policy is not granted for this Service")
}

func DisableInternetService(preference Preference, view control.DeviceView, serviceID string) (Preference, error) {
	if err := preference.Validate(); err != nil {
		return Preference{}, err
	}
	next, err := reconcileScopedPreference(preference, view, nil)
	if err != nil {
		return Preference{}, err
	}
	if index, enabled := slices.BinarySearch(*next.EnabledInternetServiceIDs, serviceID); enabled {
		*next.EnabledInternetServiceIDs = slices.Delete(*next.EnabledInternetServiceIDs, index, index+1)
		return next, nil
	}
	return Preference{}, errors.New("Internet Service is not enabled")
}

func EnableInternetService(preference Preference, view control.DeviceView, serviceID string) (Preference, error) {
	ref, exists := view.InternetRangeFor(serviceID)
	if !exists || ref.ServiceID != serviceID || preference.SavedPolicyID(serviceID) == "" {
		return Preference{}, errors.New("choose a granted Policy before enabling this Internet Service")
	}
	return ChoosePolicy(preference, view, preference.SavedPolicyID(serviceID))
}

func changedInternetSelectorScopes(before, after Preference, view control.DeviceView) []string {
	services, _ := PolicyOptions(view)
	scopes := []string{}
	for _, service := range services {
		scope := service.Scope()
		if before.PolicyForScope(scope) != after.PolicyForScope(scope) {
			scopes = append(scopes, scope)
		}
	}
	slices.Sort(scopes)
	return scopes
}
