package control

import (
	"errors"
	"io/fs"
	"maps"
	"net/url"
	"slices"

	"loom/protocol"
)

type InternetRangeEdits struct {
	Schema    int                  `json:"schema"`
	Services  []InternetRangeEdit  `json:"services"`
	Ownership []ScopeOwnershipEdit `json:"ownership,omitempty"`
}

type InternetRangeEdit struct {
	ServiceID  string                   `json:"service_id"`
	Definition *InternetRangeDefinition `json:"definition,omitempty"`
	Delta      InternetRangeDelta       `json:"delta"`
	Metadata   *InternetServiceMetadata `json:"metadata,omitempty"`
}

type InternetServiceMetadata struct {
	Name      string   `json:"name"`
	ProbeURLs []string `json:"probe_urls,omitempty"`
}

func (metadata InternetServiceMetadata) Validate() error {
	if ValidateText(metadata.Name) != nil || metadata.ProbeURLs != nil && len(metadata.ProbeURLs) == 0 {
		return errors.New("invalid Internet Service metadata")
	}
	for i, value := range metadata.ProbeURLs {
		if ValidateHTTPSURL(value) != nil || i > 0 && metadata.ProbeURLs[i-1] >= value {
			return errors.New("Service probe URLs must be canonical and uniquely sorted")
		}
		parsed, _ := url.Parse(value)
		if !(ServiceMatcher{Kind: "public_internet"}).Matches(parsed.Hostname()) {
			return errors.New("Internet probe URL is outside the public Internet")
		}
	}
	return nil
}

func (edit InternetRangeEdit) Validate() error {
	if ValidateID(edit.ServiceID) != nil || edit.Delta.Validate() != nil {
		return errors.New("invalid Internet range edit")
	}
	if edit.Definition == nil {
		if edit.Metadata != nil || edit.Delta.ResultDigest != emptyInternetRangeManifestDigest {
			return errors.New("range deletion cannot include a replacement value")
		}
		return nil
	}
	if edit.Metadata != nil {
		if err := edit.Metadata.Validate(); err != nil {
			return err
		}
	}
	return edit.Definition.Validate()
}

func (edits InternetRangeEdits) Validate() error {
	if edits.Schema != 3 || edits.Services == nil || (len(edits.Services) == 0) == (len(edits.Ownership) == 0) ||
		edits.Ownership != nil && len(edits.Ownership) == 0 {
		return errors.New("range edits require a schema-3 batch of exactly one kind")
	}
	for index, edit := range edits.Ownership {
		if err := edit.Validate(); err != nil {
			return err
		}
		if index > 0 && compareScopeOwners(edits.Ownership[index-1].owner(), edit.owner()) >= 0 {
			return errors.New("scope ownership edits must be uniquely sorted by owner")
		}
	}
	for i, edit := range edits.Services {
		if edit.Validate() != nil || i > 0 && edits.Services[i-1].ServiceID >= edit.ServiceID {
			return errors.New("Internet range edits must be valid and uniquely sorted")
		}
	}
	return nil
}

func (edits InternetRangeEdits) Digest() (string, error) {
	return digestContractValue("loom-internet-range-edits-v3\x00", edits)
}

// Apply the current write rule before signing a new value. Certified and
// previously accepted values keep their original validation and recovery.
func (edits InternetRangeEdits) validateNewProbeConfiguration() error {
	for _, edit := range edits.Services {
		if edit.Definition == nil || edit.Delta.ResultDigest != emptyInternetRangeManifestDigest {
			continue
		}
		if edit.Metadata != nil && len(edit.Metadata.ProbeURLs) != 0 {
			return errors.New("Default Internet does not accept probe URLs")
		}
		if edit.Delta.BaseDigest != emptyInternetRangeManifestDigest && edit.Metadata == nil {
			// The range decision also replaces the reviewed metadata so a
			// concurrent ordinary edit cannot silently carry URLs into the default.
			return errors.New("changing to Default Internet requires reviewed metadata without probe URLs")
		}
	}
	return nil
}

// applyInternetRangeEdits evaluates the complete reviewed batch against an
// authenticated snapshot. Persisting its result still requires a certificate.
// The input manifests and ordinary projection are never modified.
func applyInternetRangeEdits(proposal InternetRangeProposal, edits InternetRangeEdits, ordinary Projection,
	confirmed map[string]protocol.InternetRangeManifest, inputs fs.FS,
) (map[string]protocol.InternetRangeManifest, *protocol.InternetRangeIndex, error) {
	return verifyInternetRangeEdits(proposal, edits, ordinary, confirmed, func(definition InternetRangeDefinition) (protocol.InternetRangeManifest, error) {
		return CompileInternetRange(definition, inputs)
	})
}

func verifyInternetRangeEdits(proposal InternetRangeProposal, edits InternetRangeEdits, ordinary Projection,
	confirmed map[string]protocol.InternetRangeManifest, compile func(InternetRangeDefinition) (protocol.InternetRangeManifest, error),
) (map[string]protocol.InternetRangeManifest, *protocol.InternetRangeIndex, error) {
	digest, err := edits.Digest()
	if err != nil || proposal.Validate() != nil || digest != proposal.ChangesDigest ||
		len(proposal.Services) != len(edits.Services) || proposal.Position.ControlConfigID != ordinary.ControlConfigID ||
		proposal.Position.NetworkID != ordinary.NetworkID {
		return nil, nil, errors.New("complete edits do not match the range proposal and authenticated snapshot")
	}
	next := make(map[string]protocol.InternetRangeManifest, len(confirmed))
	maps.Copy(next, confirmed)
	for i, edit := range edits.Services {
		ref := proposal.Services[i]
		target, exists := ordinary.CurrentTarget("service", edit.ServiceID)
		if ref.ServiceID != edit.ServiceID || target.Deleted || target.Conflicted || !slices.Equal(target.MaterialIDs, ref.ReviewedMaterialIDs) {
			return nil, nil, errors.New("reviewed Service version changed")
		}
		base, hasRange := confirmed[edit.ServiceID]
		for _, service := range ordinary.NetworkIntent.Services {
			if service.ID != edit.ServiceID {
				continue
			}
			if service.Kind != "internet" {
				return nil, nil, errors.New("Shared LAN Service cannot receive an Internet range")
			}
			if !hasRange && service.HasInternetScope() && ref.BeforeDigest == emptyInternetRangeManifestDigest {
				base, hasRange = emptyInternetRangeManifest(), true
			}
		}
		if hasRange != (ref.BeforeDigest != "") || hasRange && ref.BeforeDigest != edit.Delta.BaseDigest {
			return nil, nil, errors.New("reviewed Internet range digest changed")
		}
		if !hasRange {
			base = emptyInternetRangeManifest()
		}
		if edit.Definition == nil {
			if !hasRange || ref.AfterDigest != "" {
				return nil, nil, errors.New("range deletion has unexpected before or after state")
			}
			if _, err := ApplyInternetRangeDelta(base, edit.Delta, emptyInternetRangeManifestDigest); err != nil {
				return nil, nil, err
			}
			delete(next, edit.ServiceID)
			continue
		}
		if !exists && edit.Metadata == nil {
			return nil, nil, errors.New("new Internet Service requires metadata")
		}
		updated, err := ApplyInternetRangeDelta(base, edit.Delta, ref.AfterDigest)
		if err != nil {
			return nil, nil, err
		}
		compiled, err := compile(*edit.Definition)
		if err != nil {
			return nil, nil, err
		}
		if !slices.Equal(updated.Rules, compiled.Rules) {
			return nil, nil, errors.New("range edits do not reconstruct the reviewed definition")
		}
		next[edit.ServiceID] = updated
	}
	index, err := protocol.NewInternetRangeIndex(next)
	if err != nil {
		var conflict *protocol.InternetRangeConflict
		if errors.As(err, &conflict) {
			if _, owned := slices.BinarySearch(confirmed[conflict.RequestedServiceID].Rules, conflict.Rule); owned {
				conflict.OwnerServiceID, conflict.RequestedServiceID = conflict.RequestedServiceID, conflict.OwnerServiceID
			}
		}
		return nil, nil, err
	}
	return next, index, nil
}
