package control

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"loom/protocol"
)

func PrepareInitialInternetRangeOperation(preview InternetRangeMigrationPreview, inputs fs.FS) (InternetRangeOperation, error) {
	submission := InternetRangeSubmission{Value: InternetRangeValue{Proposal: preview.Proposal, Edits: InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{}}}, Sources: map[string]string{}}
	for _, value := range preview.Services {
		manifest, err := CompileInternetRange(value.Definition, inputs)
		if err != nil {
			return InternetRangeOperation{}, err
		}
		delta, err := DiffInternetRanges(emptyInternetRangeManifest(), manifest)
		if err != nil || delta.ResultDigest != value.Digest {
			return InternetRangeOperation{}, errors.New("preset no longer matches the reviewed migration")
		}
		metadata := InternetServiceMetadata{Name: value.Name}
		if value.Before != nil && len(manifest.Rules) != 0 {
			metadata.ProbeURLs = value.Before.ProbeURLs
		}
		submission.Value.Edits.Services = append(submission.Value.Edits.Services, InternetRangeEdit{ServiceID: value.ID, Definition: &value.Definition, Delta: delta, Metadata: &metadata})
		if value.Definition.Preset != nil {
			for _, source := range value.Definition.Preset.Sources {
				if _, included := submission.Sources[source.Digest]; included {
					continue
				}
				body, err := readInternetRangeSource(inputs, source.Path)
				if err != nil || endpointByteDigest(body) != source.Digest {
					return InternetRangeOperation{}, errors.New("original preset bytes differ from the reviewed migration")
				}
				submission.Sources[source.Digest] = base64.StdEncoding.EncodeToString(body)
			}
		}
	}
	if len(submission.Sources) == 0 {
		submission.Sources = nil
	}
	slices.SortFunc(submission.Value.Edits.Services, func(a, b InternetRangeEdit) int { return strings.Compare(a.ServiceID, b.ServiceID) })
	operation := InternetRangeOperation{Schema: 3, Operation: "internet_range.put", Payload: submission}
	return operation, operation.Validate()
}

type InternetRangeMigrationPreview struct {
	NetworkID       string                          `json:"network_id"`
	ControlConfigID string                          `json:"control_config_id"`
	FactFrontier    []FactFrontier                  `json:"fact_frontier"`
	Proposal        InternetRangeProposal           `json:"proposal"`
	Services        []InternetRangeMigrationService `json:"services"`
	Policies        []InternetRangeMigrationPolicy  `json:"policies"`
	AddedPolicies   []NetworkPolicy                 `json:"added_policies"`
	Devices         []InternetRangeMigrationGrant   `json:"devices"`
	Invites         []InternetRangeMigrationGrant   `json:"invites"`
}

type InternetRangeMigrationService struct {
	ID                  string                  `json:"id"`
	Name                string                  `json:"name"`
	Before              *Service                `json:"before,omitempty"`
	ReviewedMaterialIDs []string                `json:"reviewed_material_ids"`
	Definition          InternetRangeDefinition `json:"definition"`
	Digest              string                  `json:"digest"`
	Domains             int                     `json:"domains"`
	IPv4                int                     `json:"ipv4"`
	IPv6                int                     `json:"ipv6"`
}

type InternetRangeMigrationPolicy struct {
	Before         NetworkPolicy                `json:"before"`
	Alternatives   []InternetRangeMigrationExit `json:"alternatives"`
	RequiresChoice bool                         `json:"requires_choice"`
}

type InternetRangeMigrationExit struct {
	FinalExit        string `json:"final_exit"`
	ScopePolicyID    string `json:"scope_policy_id"`
	FallbackPolicyID string `json:"fallback_policy_id"`
}

type InternetRangeMigrationGrant struct {
	ID        string   `json:"id"`
	PolicyIDs []string `json:"policy_ids"`
	Before    []string `json:"before"`
}

// PreviewInitialInternetRangeMigration is read-only. The snapshot is the
// current authenticated control's admin projection. Each existing Service is
// identified explicitly so name changes cannot change the migration target.
func PreviewInitialInternetRangeMigration(snapshot WebSnapshot, inputs fs.FS, domesticID, internationalID, fallbackID string) (InternetRangeMigrationPreview, error) {
	if !snapshot.Capabilities.Admin || snapshot.ScopedInternet || ValidateID(domesticID) != nil || ValidateID(internationalID) != nil ||
		ValidateID(fallbackID) != nil || domesticID == internationalID || domesticID == fallbackID || internationalID == fallbackID {
		return InternetRangeMigrationPreview{}, errors.New("migration preview requires an admin snapshot and three distinct Service IDs")
	}
	preview := InternetRangeMigrationPreview{
		NetworkID: snapshot.NetworkID, ControlConfigID: snapshot.ControlConfigID, FactFrontier: snapshot.FactFrontier,
		Services: []InternetRangeMigrationService{}, Policies: []InternetRangeMigrationPolicy{}, AddedPolicies: []NetworkPolicy{},
		Devices: []InternetRangeMigrationGrant{}, Invites: []InternetRangeMigrationGrant{},
	}
	usedPolicies := make(map[string]bool)
	serviceVersions := make(map[string][]string)
	for _, target := range snapshot.Targets {
		switch {
		case target.TargetKind == "service" && target.TargetID == fallbackID:
			return InternetRangeMigrationPreview{}, errors.New("fallback Service ID is already in use or retired")
		case target.TargetKind == "service" && !target.Conflicted && !target.Deleted:
			serviceVersions[target.TargetID] = target.MaterialIDs
		case target.TargetKind == "policy":
			usedPolicies[target.TargetID] = true
		}
	}
	current := make(map[string]Service)
	for _, service := range snapshot.Services {
		switch service.ID {
		case domesticID, internationalID:
			if !service.IsPublicInternet() || service.RestrictToProbeTargets == nil || *service.RestrictToProbeTargets || service.ValidateCurrent() != nil {
				return InternetRangeMigrationPreview{}, errors.New("the source Services must currently allow ordinary internet")
			}
			current[service.ID] = service
		case fallbackID:
			return InternetRangeMigrationPreview{}, errors.New("fallback Service ID already exists")
		}
	}
	if len(current) != 2 {
		return InternetRangeMigrationPreview{}, errors.New("both source Services must be active and unambiguous")
	}

	domestic, international, fallback := initialInternetRangeDefinitions()
	empty := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{}}
	preview.Proposal = InternetRangeProposal{
		Schema: 3, RequestID: "internet-range-migration",
		Position: InternetRangePosition{
			NetworkID: snapshot.NetworkID, ControlConfigID: snapshot.ControlConfigID,
			Sequence: 1, PreviousDigest: emptyInternetRangeDigest,
		},
		Services: []InternetRangeServiceChange{},
	}
	if frontier := snapshot.InternetRangeFrontier; frontier != nil {
		preview.Proposal.Position.Sequence = frontier.Sequence + 1
		preview.Proposal.Position.PreviousDigest = frontier.Digest
	}
	for _, scope := range []InternetRangeMigrationService{
		{ID: domesticID, Name: current[domesticID].Name, Definition: domestic},
		{ID: internationalID, Name: "国际站点", Definition: international},
		{ID: fallbackID, Name: "全网", Definition: fallback},
	} {
		scope.ReviewedMaterialIDs = []string{}
		if before, ok := current[scope.ID]; ok {
			refs := serviceVersions[scope.ID]
			if len(refs) != 1 || validateDigests(refs) != nil {
				return InternetRangeMigrationPreview{}, errors.New("source Service version is unavailable for review")
			}
			scope.ReviewedMaterialIDs = slices.Clone(refs)
			scope.Before = &before
		}
		manifest, err := CompileInternetRange(scope.Definition, inputs)
		if err != nil {
			return InternetRangeMigrationPreview{}, err
		}
		delta, err := DiffInternetRanges(empty, manifest)
		if err != nil {
			return InternetRangeMigrationPreview{}, err
		}
		scope.Digest = delta.ResultDigest
		for _, rule := range manifest.Rules {
			switch text := string(rule); {
			case !strings.Contains(text, "/"):
				scope.Domains++
			case strings.Contains(text, ":"):
				scope.IPv6++
			default:
				scope.IPv4++
			}
		}
		preview.Services = append(preview.Services, scope)
		metadata := &InternetServiceMetadata{Name: scope.Name}
		if scope.Before != nil && len(manifest.Rules) != 0 {
			metadata.ProbeURLs = scope.Before.ProbeURLs
		}
		edits.Services = append(edits.Services, InternetRangeEdit{
			ServiceID: scope.ID, Definition: &scope.Definition, Delta: delta, Metadata: metadata,
		})
		preview.Proposal.Services = append(preview.Proposal.Services, InternetRangeServiceChange{
			ServiceID: scope.ID, ReviewedMaterialIDs: scope.ReviewedMaterialIDs, AfterDigest: scope.Digest,
		})
	}
	slices.SortFunc(edits.Services, func(a, b InternetRangeEdit) int { return strings.Compare(a.ServiceID, b.ServiceID) })
	slices.SortFunc(preview.Proposal.Services, func(a, b InternetRangeServiceChange) int { return strings.Compare(a.ServiceID, b.ServiceID) })
	digest, err := edits.Digest()
	if err != nil {
		return InternetRangeMigrationPreview{}, err
	}
	preview.Proposal.ChangesDigest = digest
	ordinary := Projection{NetworkID: snapshot.NetworkID, ControlConfigID: snapshot.ControlConfigID,
		NetworkIntent: NetworkIntent{Services: snapshot.Services}, Targets: snapshot.Targets}
	manifests, _, err := applyInternetRangeEdits(preview.Proposal, edits, ordinary, nil, inputs)
	if err != nil {
		return InternetRangeMigrationPreview{}, err
	}
	if err := preview.mapPolicies(snapshot.Policies, current, manifests, fallbackID, usedPolicies); err != nil {
		return InternetRangeMigrationPreview{}, err
	}
	for _, device := range snapshot.Devices {
		if device.Authorized && !device.Deleted && !device.Conflicted && slices.Contains(device.Roles, "access") {
			if grant, changed := preview.mapGrant(device.ID, device.PolicyIDs); changed {
				preview.Devices = append(preview.Devices, grant)
			}
		}
	}
	for _, invite := range snapshot.PolicyInvites {
		if grant, changed := preview.mapGrant(invite.ID, invite.PolicyIDs); changed {
			preview.Invites = append(preview.Invites, grant)
		}
	}
	return preview, nil
}

func (preview *InternetRangeMigrationPreview) mapPolicies(policies []NetworkPolicy, current map[string]Service,
	manifests map[string]protocol.InternetRangeManifest, fallbackID string, used map[string]bool,
) error {
	policies = slices.Clone(policies)
	slices.SortFunc(policies, func(a, b NetworkPolicy) int { return strings.Compare(a.ID, b.ID) })
	equivalent := make(map[string]string)
	for _, policy := range policies {
		used[policy.ID] = true
		if _, found := current[policy.ServiceID]; !found {
			continue
		}
		if policy.ValidateForInternetRange(manifests[policy.ServiceID]) == nil {
			key, err := migrationPolicyKey(policy)
			if err != nil {
				return err
			}
			if equivalent[key] == "" {
				equivalent[key] = policy.ID
			}
		}
	}
	for _, policy := range policies {
		service, found := current[policy.ServiceID]
		if !found {
			continue
		}
		if policy.ValidateForService(service) != nil || policy.Action != "allow" || policy.ExitScope.Mode == "any" {
			return fmt.Errorf("Policy %q needs a reviewed mapping to explicit allowed exits", policy.ID)
		}
		mapping := InternetRangeMigrationPolicy{
			Before: policy, RequiresChoice: policy.ValidateForInternetRange(manifests[service.ID]) != nil,
			Alternatives: []InternetRangeMigrationExit{},
		}
		exits := slices.Clone(policy.ExitScope.NodeIDs)
		if *policy.AllowDirect {
			exits = append(exits, "direct")
		}
		if len(exits) == 0 {
			return fmt.Errorf("Policy %q has no allowed exit to migrate", policy.ID)
		}
		for _, exit := range exits {
			alternative := InternetRangeMigrationExit{FinalExit: exit, ScopePolicyID: policy.ID}
			fixed := policy
			if mapping.RequiresChoice {
				fixed = fixedMigrationPolicy(policy, exit)
				id, err := preview.reuseMigrationPolicy(fixed, exit, manifests, equivalent, used)
				if err != nil {
					return err
				}
				alternative.ScopePolicyID = id
			}
			fixed.ServiceID = fallbackID
			id, err := preview.reuseMigrationPolicy(fixed, exit, manifests, equivalent, used)
			if err != nil {
				return err
			}
			alternative.FallbackPolicyID = id
			mapping.Alternatives = append(mapping.Alternatives, alternative)
		}
		preview.Policies = append(preview.Policies, mapping)
	}
	return nil
}

func fixedMigrationPolicy(policy NetworkPolicy, exit string) NetworkPolicy {
	policy.AllowDirect = new(exit == "direct")
	localEgress := []string{}
	scope := PolicyScope{Mode: "none", NodeIDs: []string{}}
	if exit != "direct" {
		scope = PolicyScope{Mode: "only", NodeIDs: []string{exit}}
		if policy.permitsLocalEgress(exit) {
			localEgress = append(localEgress, exit)
		}
	}
	policy.ExitScope = &scope
	policy.LocalEgressDevices = &localEgress
	return policy
}

func migrationPolicyKey(policy NetworkPolicy) (string, error) {
	policy.ID, policy.Name = "fixed", "Fixed"
	return digestContractValue("loom-policy-id-v3\x00", policy)
}

func (preview *InternetRangeMigrationPreview) reuseMigrationPolicy(policy NetworkPolicy, exit string, manifests map[string]protocol.InternetRangeManifest,
	equivalent map[string]string, used map[string]bool,
) (string, error) {
	if err := policy.ValidateForInternetRange(manifests[policy.ServiceID]); err != nil {
		return "", err
	}
	key, err := migrationPolicyKey(policy)
	if err != nil {
		return "", err
	}
	if id := equivalent[key]; id != "" {
		return id, nil
	}
	id := "internet-fixed-" + strings.TrimPrefix(key, "sha256:")
	if used[id] {
		return "", errors.New("generated fixed Policy ID is already in use or retired")
	}
	used[id] = true
	equivalent[key] = id
	policy.ID = id
	policy.Name = "Direct"
	if exit != "direct" {
		policy.Name = "Fixed exit · " + exit
	}
	preview.AddedPolicies = append(preview.AddedPolicies, policy)
	return id, nil
}

func (preview InternetRangeMigrationPreview) mapGrant(id string, before []string) (InternetRangeMigrationGrant, bool) {
	policies := make(map[string]bool)
	changed := false
	for _, id := range before {
		mapped := false
		for _, policy := range preview.Policies {
			if policy.Before.ID != id {
				continue
			}
			for _, alternative := range policy.Alternatives {
				policies[alternative.ScopePolicyID] = true
				policies[alternative.FallbackPolicyID] = true
			}
			mapped, changed = true, true
			break
		}
		if !mapped {
			policies[id] = true
		}
	}
	after := make([]string, 0, len(policies))
	for id := range policies {
		after = append(after, id)
	}
	slices.Sort(after)
	return InternetRangeMigrationGrant{ID: id, PolicyIDs: after, Before: before}, changed
}
