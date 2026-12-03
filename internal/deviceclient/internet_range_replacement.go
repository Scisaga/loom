package deviceclient

import (
	"errors"
	"reflect"
	"slices"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

// The caller retains the protected original. Only this explicit transition
// uses the previous global choice as input for per-Service migration.
func replaceInternetRangeChoices(original []byte, replacement control.DeviceViewEnvelope) (State, clientmodel.Preference, error) {
	previous, err := DecodeIdentityState(original)
	if err != nil || previous.LKG == nil || previous.LKG.View.InternetRanges != nil || previous.Preference.HasScopedChoices() {
		return State{}, clientmodel.Preference{}, errors.New("scope migration requires an original global Policy state")
	}
	if err := validateLKGAdvance(previous, replacement); err != nil {
		return State{}, clientmodel.Preference{}, err
	}
	preference := migratedInternetChoices(*previous.Preference, previous.LKG.View, replacement.View)
	previous.Preference = &preference
	previous.LKG = &replacement
	next, err := AcceptLKG(previous, replacement)
	return next, preference, err
}

func migratedInternetChoices(previous clientmodel.Preference, before, after control.DeviceView) clientmodel.Preference {
	next := clientmodel.EmptyScopedPreference()
	services, choices := clientmodel.PolicyOptions(after)
	for _, service := range services {
		if service.Kind == "local_network" {
			for _, policy := range choices {
				if policy.ServiceID == service.ID && previous.LANPolicyIDs[service.ID] == policy.ID {
					(*next.ServicePolicyIDs)[service.ID] = policy.ID
				}
			}
		}
	}
	if previous.PolicyID == "" || !slices.Contains(before.PolicyIDs, previous.PolicyID) {
		return next
	}
	var original control.NetworkPolicy
	for _, policy := range before.Policies {
		if policy.ID == previous.PolicyID {
			original = policy
			break
		}
	}
	empty := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
	if original.ValidateForInternetRange(empty) != nil {
		return next
	}
	var oldService control.Service
	for _, service := range before.Services {
		if service.ID == original.ServiceID {
			oldService = service
			break
		}
	}
	if oldService.RestrictToProbeTargets == nil || *oldService.RestrictToProbeTargets {
		return next
	}
	var retained, fallback control.NetworkPolicy
	for _, policy := range choices {
		ref, ok := after.InternetRangeFor(policy.ServiceID)
		if !ok || !equivalentInternetPolicy(original, policy) {
			continue
		}
		if policy.ID == original.ID && policy.ServiceID == original.ServiceID && !ref.IsDefault() {
			retained = policy
		}
		if ref.IsDefault() {
			if fallback.ID != "" {
				return next
			}
			fallback = policy
		}
	}
	// Both selections must be provably equivalent before restoring the old
	// ordinary Internet behavior. A missing or ambiguous mapping stays pending.
	if retained.ID != "" && fallback.ID != "" {
		(*next.ServicePolicyIDs)[retained.ServiceID] = retained.ID
		*next.EnabledInternetServiceIDs = append(*next.EnabledInternetServiceIDs, retained.ServiceID)
		(*next.ServicePolicyIDs)[fallback.ServiceID] = fallback.ID
		*next.EnabledInternetServiceIDs = append(*next.EnabledInternetServiceIDs, fallback.ServiceID)
		slices.Sort(*next.EnabledInternetServiceIDs)
	}
	return next
}

func equivalentInternetPolicy(previous, next control.NetworkPolicy) bool {
	previous.ID, previous.Name, previous.ServiceID = next.ID, next.Name, next.ServiceID
	return reflect.DeepEqual(previous, next)
}
