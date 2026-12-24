package control

import (
	"errors"
	"fmt"
	"slices"

	"loom/protocol"
)

type InternetRangeReference struct {
	ServiceID string `json:"service_id"`
	Digest    string `json:"digest"`
}

func (ref InternetRangeReference) Validate() error {
	if ValidateID(ref.ServiceID) != nil || ValidateDigest(ref.Digest) != nil {
		return errors.New("invalid Internet range reference")
	}
	return nil
}

func (ref InternetRangeReference) IsDefault() bool {
	return ref.Digest == emptyInternetRangeManifestDigest
}

func (view DeviceView) InternetRangeFor(serviceID string) (InternetRangeReference, bool) {
	if view.InternetRanges != nil {
		for _, ref := range *view.InternetRanges {
			if ref.ServiceID == serviceID {
				return ref, true
			}
		}
	}
	return InternetRangeReference{}, false
}

func validateDeviceRangeReferences(view DeviceView) error {
	internet := make([]string, 0, len(view.Services))
	for _, service := range view.Services {
		if service.Kind != "internet" {
			continue
		}
		if service.HasInternetScope() != (view.InternetRanges != nil) {
			return errors.New("Internet Service shape does not match the View range contract")
		}
		internet = append(internet, service.ID)
	}
	if view.InternetRanges == nil {
		return nil
	}
	refs := *view.InternetRanges
	if refs == nil || len(refs) != len(internet) {
		return errors.New("Internet Service range references are incomplete")
	}
	for i, ref := range refs {
		if err := ref.Validate(); err != nil || ref.ServiceID != internet[i] ||
			i > 0 && refs[i-1].ServiceID >= ref.ServiceID {
			return errors.New("Internet range references must match the View's sorted Services exactly")
		}
	}
	return nil
}

func verifyDeviceRangeProof(envelope DeviceViewEnvelope) error {
	if envelope.RangeFrontier == nil {
		if envelope.RangeProof != nil || envelope.View.InternetRanges != nil || len(envelope.View.NodeServiceRoutes) != 0 {
			return errors.New("device scopes require the authenticated range frontier")
		}
		for _, successor := range envelope.ControlProof.Successors {
			if successor.Config.RangeSeal != nil {
				return errors.New("device configuration omits the certified range history")
			}
		}
		return nil
	}
	if envelope.RangeProof == nil || *envelope.RangeProof == nil ||
		envelope.RangeFrontier.Validate() != nil {
		return errors.New("device range proof must be explicit")
	}
	point, digests, err := verifyInternetRangeHistory(envelope.ControlProof, *envelope.RangeProof)
	if err != nil {
		return err
	}
	if point != *envelope.RangeFrontier {
		return errors.New("range proof does not reach the signed device frontier")
	}
	var ownership scopeOwnership
	for _, original := range *envelope.RangeProof {
		if len(original.Proposal.Ownership) == 0 {
			continue
		}
		ownership, err = applyScopeOwnership(ownership, original.Proposal.Ownership)
		if err != nil {
			return err
		}
	}
	for _, route := range envelope.View.NodeServiceRoutes {
		if !slices.Equal(ownership[scopeOwner{"node", route.NodeID}].keys, []string{route.Name}) {
			return errors.New("node Service has no majority-confirmed name")
		}
	}
	for _, service := range envelope.View.Services {
		if service.NodeService != nil && !slices.Equal(ownership[scopeOwner{"node_service", service.ID}].keys, service.NodeService.ownershipKeys()) {
			return errors.New("node Service has no majority-confirmed port ownership")
		}
	}
	for _, record := range envelope.View.DNSRecords {
		if ownership != nil && !slices.Equal(ownership[scopeOwner{"dns_record", record.ID}].keys, []string{record.Name}) {
			return errors.New("DNS record has no majority-confirmed name")
		}
	}
	if envelope.View.InternetRanges == nil {
		if len(digests) != 0 || len(ownership) == 0 {
			return errors.New("device View omits the Internet range references")
		}
		return nil
	}
	for _, ref := range *envelope.View.InternetRanges {
		digest, present := digests[ref.ServiceID]
		if !present {
			digest = emptyInternetRangeManifestDigest
		}
		if ref.Digest != digest {
			return fmt.Errorf("Service %q range is not the confirmed digest", ref.ServiceID)
		}
	}
	return nil
}

// Its caller first validates the signed control membership chain. The range
// proof must exhaust each old table at the frontier signed by its successor.
func verifyInternetRangeHistory(members ControlProof, certificates []InternetRangeCertificate) (InternetRangeFrontier, map[string]string, error) {
	genesis, ok := members.Genesis.Payload.(Genesis)
	if !ok {
		return InternetRangeFrontier{}, nil, errors.New("range history lacks an authenticated genesis table")
	}
	tables := make([]ControlConfig, 0, len(members.Successors)+1)
	tables = append(tables, genesis.ControlConfig)
	for _, value := range members.Successors {
		tables = append(tables, value.Config)
	}
	point := EmptyInternetRangeFrontier()
	digests := make(map[string]string)
	for i, table := range tables {
		tableID, err := ConfigID(table)
		if err != nil {
			return InternetRangeFrontier{}, nil, err
		}
		for len(certificates) > 0 && certificates[0].Proposal.Position.ControlConfigID == tableID {
			certificate := certificates[0]
			point, err = VerifyInternetRangeCertificate(table, point, certificate)
			if err != nil {
				return InternetRangeFrontier{}, nil, err
			}
			for _, edit := range certificate.Proposal.Services {
				before, present := digests[edit.ServiceID]
				if present && before == "" {
					return InternetRangeFrontier{}, nil, errors.New("range certificate reuses a deleted Service ID")
				}
				if present && before != edit.BeforeDigest ||
					!present && edit.BeforeDigest != "" && edit.BeforeDigest != emptyInternetRangeManifestDigest {
					return InternetRangeFrontier{}, nil, errors.New("range certificate changes an unexpected Service digest")
				}
				digests[edit.ServiceID] = edit.AfterDigest
			}
			certificates = certificates[1:]
		}
		if i+1 < len(tables) {
			seal := tables[i+1].RangeSeal
			if seal == nil && point != EmptyInternetRangeFrontier() || seal != nil && *seal != point {
				return InternetRangeFrontier{}, nil, errors.New("range history differs from the certified membership handoff")
			}
		}
	}
	if len(certificates) > 0 {
		return InternetRangeFrontier{}, nil, errors.New("range history names an inactive or out-of-order member table")
	}
	return point, digests, nil
}

func checkDeviceRangeAdvance(next, previous DeviceViewEnvelope) (bool, error) {
	if previous.RangeFrontier == nil {
		return next.RangeFrontier != nil && next.RangeFrontier.Sequence > 0, nil
	}
	if next.RangeFrontier == nil || next.RangeFrontier.Sequence < previous.RangeFrontier.Sequence {
		return false, errors.New("device View rolled back the range frontier")
	}
	if next.RangeFrontier.Sequence == previous.RangeFrontier.Sequence {
		if *next.RangeFrontier != *previous.RangeFrontier {
			return false, errors.New("device View forked the authenticated range frontier")
		}
		return false, nil
	}
	if previous.RangeFrontier.Sequence > 0 {
		at := previous.RangeFrontier.Sequence - 1
		if next.RangeProof == nil || at >= U64(len(*next.RangeProof)) {
			return false, errors.New("device View is missing the prior range frontier")
		}
		digest, err := (*next.RangeProof)[at].Proposal.Digest()
		if err != nil || digest != previous.RangeFrontier.Digest {
			return false, errors.New("device View replaced the authenticated range history")
		}
	}
	return true, nil
}

// AuthenticatedInternetRanges verifies the independent manifest bytes and
// returns the ranges needed by this View's execution and target matching.
// The content store keys files by digest and may share an empty manifest.
func AuthenticatedInternetRanges(view DeviceView, manifests map[string]protocol.InternetRangeManifest) (map[string]protocol.InternetRangeManifest, error) {
	validated := make(map[string]bool)
	return bindInternetRanges(view, func(ref InternetRangeReference) (protocol.InternetRangeManifest, error) {
		manifest, exists := manifests[ref.Digest]
		if !exists {
			return manifest, fmt.Errorf("authenticated Internet range for Service %q is missing", ref.ServiceID)
		}
		if !validated[ref.Digest] {
			digest, err := InternetRangeDigest(manifest)
			if err != nil || digest != ref.Digest {
				return manifest, fmt.Errorf("Internet range for Service %q failed digest verification", ref.ServiceID)
			}
			validated[ref.Digest] = true
		}
		return manifest, nil
	})
}

// CheckInternetRangePolicies binds already verified content to the actual
// View. The content's own digest must match the Service reference.
func CheckInternetRangePolicies(view DeviceView, contents map[string]VerifiedInternetRange) error {
	_, err := bindInternetRanges(view, func(ref InternetRangeReference) (protocol.InternetRangeManifest, error) {
		content := contents[ref.Digest]
		if content.digest != ref.Digest {
			return protocol.InternetRangeManifest{}, fmt.Errorf("verified Internet range for Service %q is missing", ref.ServiceID)
		}
		return content.manifest, nil
	})
	return err
}

func bindInternetRanges(view DeviceView, load func(InternetRangeReference) (protocol.InternetRangeManifest, error)) (map[string]protocol.InternetRangeManifest, error) {
	if err := validateDeviceRangeReferences(view); err != nil {
		return nil, err
	}
	if view.InternetRanges == nil {
		return nil, nil
	}
	ranges := make(map[string]protocol.InternetRangeManifest, len(*view.InternetRanges))
	for _, ref := range *view.InternetRanges {
		manifest, err := load(ref)
		if err != nil {
			return nil, err
		}
		ranges[ref.ServiceID] = manifest
	}
	for _, policy := range view.Policies {
		if manifest, ok := ranges[policy.ServiceID]; ok && policy.Action == "allow" {
			if err := policy.ValidateForInternetRange(manifest); err != nil {
				return nil, fmt.Errorf("Policy %q: %w", policy.ID, err)
			}
		}
	}
	return ranges, nil
}

// SortedInternetRangeDigests is the bounded set of private objects this View
// may receive. It is also the key for content reuse across Views.
func (view DeviceView) SortedInternetRangeDigests() []string {
	if view.InternetRanges == nil {
		return nil
	}
	digests := make([]string, 0, len(*view.InternetRanges))
	for _, ref := range *view.InternetRanges {
		digests = append(digests, ref.Digest)
	}
	slices.Sort(digests)
	return slices.Compact(digests)
}
