package control

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"loom/protocol"
)

// The edit value is published by digest before any acceptor votes. A quorum
// certificate is its only commitment. Source originals are reused by digest.
type InternetRangeValue struct {
	Proposal InternetRangeProposal `json:"proposal"`
	Edits    InternetRangeEdits    `json:"edits"`
}

func (value InternetRangeValue) Validate() error {
	digest, err := value.Edits.Digest()
	// Digest derives the canonical bytes from the current edits and runs
	// their complete validator. Never reuse it across mutable inputs.
	if err != nil || value.Proposal.Validate() != nil ||
		value.Proposal.ChangesDigest != digest || len(value.Edits.Services) != len(value.Proposal.Services) ||
		!reflect.DeepEqual(value.Proposal.Ownership, value.Edits.Ownership) {
		return errors.New("range proposal lacks its exact canonical edits")
	}
	return nil
}

type InternetRangeSubmission struct {
	Value   InternetRangeValue `json:"value"`
	Sources map[string]string  `json:"sources,omitempty"`
}

func (submission InternetRangeSubmission) Validate() error {
	if submission.Sources != nil && len(submission.Sources) == 0 {
		return errors.New("omit empty preset sources")
	}
	return submission.Value.Validate()
}

type rangeServiceMetadata struct {
	fact           Material
	proposalDigest string
}

// Derived from confirmed original certificates, their edits, and existing
// ordinary dependencies. This contains no independently writable progress.
type confirmedInternetRanges struct {
	ownership   scopeOwnership
	index       *protocol.InternetRangeIndex
	frontier    InternetRangeFrontier
	proof       []InternetRangeCertificate
	byService   map[string]protocol.InternetRangeManifest
	digestByID  map[string]string
	definitions map[string]InternetRangeDefinition
	metadata    map[string]rangeServiceMetadata
	summaries   map[string]InternetRangeSummary
	// Exact protected inputs of this verified prefix. Values and preset
	// sources may be shared by multiple positions.
	originals map[string]string
}

func emptyInternetRangeManifest() protocol.InternetRangeManifest {
	return protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
}

func rangeOriginalPath(root, kind, digest string) (string, error) {
	if ValidateDigest(digest) != nil {
		return "", errors.New("invalid Internet range original digest")
	}
	return filepath.Join(root, "internet-ranges", kind, strings.TrimPrefix(digest, "sha256:")), nil
}

func readInternetRangeValue(root, digest string) (InternetRangeValue, error) {
	path, err := rangeOriginalPath(root, "values", digest)
	if err != nil {
		return InternetRangeValue{}, err
	}
	body, err := readProtectedControlFile(path)
	if err != nil {
		return InternetRangeValue{}, err
	}
	return decodeInternetRangeValue(body, digest)
}

func decodeInternetRangeValue(body []byte, digest string) (InternetRangeValue, error) {
	var value InternetRangeValue
	if err := DecodeCanonical(body, &value, ContractDecodeLimits{MaxBytes: maxControlInputBytes, MaxDepth: 64, MaxItems: 1 << 20}); err != nil {
		return InternetRangeValue{}, err
	}
	actual, err := value.Proposal.Digest()
	if err != nil || actual != digest {
		return InternetRangeValue{}, errors.New("Internet range edit original differs from its proposal digest")
	}
	return value, nil
}

func rangeSourceDigests(value InternetRangeValue) map[string]bool {
	needed := map[string]bool{}
	for _, edit := range value.Edits.Services {
		if edit.Definition == nil || edit.Definition.Preset == nil {
			continue
		}
		for _, source := range edit.Definition.Preset.Sources {
			needed[source.Digest] = true
		}
	}
	return needed
}

func stageInternetRangeValue(root string, submission InternetRangeSubmission) error {
	value := submission.Value
	if err := submission.Validate(); err != nil {
		return err
	}
	needed := rangeSourceDigests(value)
	for digest, encoded := range submission.Sources {
		if !needed[digest] {
			return errors.New("unsolicited preset original")
		}
		body, err := decodeInternetRangeSource(digest, encoded)
		if err != nil {
			return err
		}
		if _, err := protectedMemberDirectory(root, "internet-ranges", "sources"); err != nil {
			return err
		}
		path, _ := rangeOriginalPath(root, "sources", digest)
		if err := putControlBytes(path, body); err != nil {
			return err
		}
	}
	for digest := range needed {
		path, _ := rangeOriginalPath(root, "sources", digest)
		body, err := readProtectedControlFile(path)
		if err != nil || endpointByteDigest(body) != digest {
			return errors.New("a referenced preset original is unavailable")
		}
	}
	if _, err := protectedMemberDirectory(root, "internet-ranges", "values"); err != nil {
		return err
	}
	body, err := CanonicalEncode(value)
	if err != nil || len(body) > maxControlInputBytes {
		return errors.New("range edit original exceeds the private input bounds")
	}
	digest, _ := value.Proposal.Digest()
	path, _ := rangeOriginalPath(root, "values", digest)
	return putControlBytes(path, body)
}

func decodeInternetRangeSource(digest, encoded string) ([]byte, error) {
	if len(encoded) > base64.StdEncoding.EncodedLen(maxPresetInputBytes) {
		return nil, errors.New("oversized preset original")
	}
	body, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(body) == 0 || len(body) > maxPresetInputBytes || base64.StdEncoding.EncodeToString(body) != encoded || endpointByteDigest(body) != digest {
		return nil, errors.New("preset original differs from its reviewed digest")
	}
	return body, nil
}

func (state *confirmedInternetRanges) applyStoredRange(root string, cert InternetRangeCertificate, certificateBytes []byte, apply func(InternetRangeValue) error) error {
	digest, err := cert.Proposal.Digest()
	if err != nil {
		return err
	}
	path, _ := rangeOriginalPath(root, "values", digest)
	body, err := readProtectedControlFile(path)
	if err != nil {
		return err
	}
	value, err := decodeInternetRangeValue(body, digest)
	if err != nil {
		return err
	}
	if err := apply(value); err != nil {
		return err
	}
	state.originals[path] = endpointByteDigest(body)
	state.originals[filepath.Join(root, "internet-ranges", "confirmed", rangeCertificateName(state.frontier.Sequence))] = endpointByteDigest(certificateBytes)
	for source := range rangeSourceDigests(value) {
		path, _ := rangeOriginalPath(root, "sources", source)
		state.originals[path] = source
	}
	return nil
}

func applyInternetRangeOriginal(graph *materialGraph, state *confirmedInternetRanges, cert InternetRangeCertificate, value InternetRangeValue,
	compile func(InternetRangeDefinition) (protocol.InternetRangeManifest, error),
) error {
	table, exists := graph.configs[cert.Proposal.Position.ControlConfigID]
	if !exists {
		return ErrMissingDependencies
	}
	frontier, err := VerifyInternetRangeCertificate(table, state.frontier, cert)
	if err != nil {
		return err
	}
	review, err := graph.internetRangeReview(value.Proposal, table)
	if err != nil {
		return err
	}
	if err := state.applyReviewedRules(frontier, cert, value, review, compile); err != nil {
		return err
	}
	return graph.addRangeMetadata(state.frontier.Digest, value, state)
}

func (state *confirmedInternetRanges) applyReviewedRules(frontier InternetRangeFrontier, cert InternetRangeCertificate, value InternetRangeValue, review Projection,
	compile func(InternetRangeDefinition) (protocol.InternetRangeManifest, error),
) error {
	if len(value.Edits.Ownership) != 0 {
		next, err := state.verifyOwnershipEdit(value)
		if err != nil {
			return err
		}
		state.ownership, state.frontier = next, frontier
		state.proof = append(state.proof, cert)
		return nil
	}
	manifests, index, err := verifyInternetRangeEdits(value.Proposal, value.Edits, review, state.byService, compile)
	if err != nil {
		return err
	}
	for i, edit := range value.Edits.Services {
		if edit.Definition == nil {
			delete(state.definitions, edit.ServiceID)
			delete(state.digestByID, edit.ServiceID)
			delete(state.summaries, edit.ServiceID)
		} else {
			state.definitions[edit.ServiceID] = *edit.Definition
			state.digestByID[edit.ServiceID] = value.Proposal.Services[i].AfterDigest
			state.summaries[edit.ServiceID] = summarizeInternetRange(InternetRangeReference{ServiceID: edit.ServiceID, Digest: state.digestByID[edit.ServiceID]}, manifests[edit.ServiceID], *edit.Definition)
		}
	}
	state.byService, state.frontier, state.index = manifests, frontier, index
	state.proof = append(state.proof, cert)
	return nil
}

func (state confirmedInternetRanges) verifyOwnershipEdit(value InternetRangeValue) (scopeOwnership, error) {
	if value.Validate() != nil || len(value.Edits.Ownership) == 0 {
		return nil, errors.New("invalid scope ownership submission")
	}
	return applyScopeOwnership(state.ownership, value.Edits.Ownership)
}

func evaluateRangeValue(root string, value InternetRangeValue, projection Projection, current map[string]protocol.InternetRangeManifest) (map[string]protocol.InternetRangeManifest, *protocol.InternetRangeIndex, error) {
	return verifyInternetRangeEdits(value.Proposal, value.Edits, projection, current, rangeCompiler(root))
}

func rangeCompiler(root string) func(InternetRangeDefinition) (protocol.InternetRangeManifest, error) {
	return func(definition InternetRangeDefinition) (protocol.InternetRangeManifest, error) {
		return compileInternetRange(definition, func(source InternetRangeSource) ([]byte, error) {
			path, err := rangeOriginalPath(root, "sources", source.Digest)
			if err != nil {
				return nil, err
			}
			return readProtectedControlFile(path)
		})
	}
}

func rangeCertificateName(sequence U64) string {
	return fmt.Sprintf("%020d.json", uint64(sequence))
}

func initialConfirmedInternetRanges() confirmedInternetRanges {
	return confirmedInternetRanges{frontier: EmptyInternetRangeFrontier(), proof: []InternetRangeCertificate{},
		byService: map[string]protocol.InternetRangeManifest{}, digestByID: map[string]string{}, definitions: map[string]InternetRangeDefinition{}, metadata: map[string]rangeServiceMetadata{}, summaries: map[string]InternetRangeSummary{}, originals: map[string]string{}}
}

// Manifests and their index are immutable. Editing a successor replaces both.
// Keep tentative metadata, proof and file fingerprints private until commit.
func (state confirmedInternetRanges) forAppend() confirmedInternetRanges {
	state.proof = slices.Clip(state.proof)
	state.digestByID = maps.Clone(state.digestByID)
	state.definitions = maps.Clone(state.definitions)
	state.metadata = maps.Clone(state.metadata)
	state.summaries = maps.Clone(state.summaries)
	state.originals = maps.Clone(state.originals)
	return state
}

func (a *Authority) rangeHistoryOnDisk() (positions int, prefixVerified bool, err error) {
	directory := filepath.Join(a.root, "internet-ranges", "confirmed")
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, false, err
	}
	if err == nil {
		if err := validateControlRoot(directory); err != nil {
			return 0, false, err
		}
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".material-") {
			continue
		}
		positions++
		if entry.Name() != rangeCertificateName(U64(positions)) {
			return 0, false, errors.New("confirmed range history has a missing or unexpected position")
		}
	}
	if U64(positions) < a.internetRanges.frontier.Sequence {
		return 0, false, errors.New("persisted range history rolled back an authenticated position")
	}
	for path, expected := range a.internetRanges.originals {
		body, err := readProtectedControlFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, false, err
		}
		if err != nil || endpointByteDigest(body) != expected {
			// A different signer subset may prove the same proposal. Only a
			// full replay can decide whether the new bytes are admissible.
			return positions, false, nil
		}
	}
	return positions, a.internetRanges.originals != nil && a.blocked == nil, nil
}

func (a *Authority) replayRangeHistory(genesis Material, certificates []ControlCertificate, materials []Material, positions int, prefixVerified bool) (*materialGraph, confirmedInternetRanges, error) {
	state := initialConfirmedInternetRanges()
	graph, err := newMaterialGraph(genesis, certificates, materials)
	if err != nil {
		return nil, state, err
	}
	if prefixVerified && reflect.DeepEqual(genesis, a.genesis) && reflect.DeepEqual(certificates, a.certificates) {
		state = a.internetRanges.forAppend()
		if err := state.restoreRangeDependencies(graph); err != nil {
			return nil, state, err
		}
		graph.reuseValidated(a.projectionGraph)
	}
	requests := map[string]bool{}
	for _, cert := range state.proof {
		requests[cert.Proposal.RequestID] = true
	}
	for sequence := len(state.proof) + 1; sequence <= positions; sequence++ {
		path := filepath.Join(a.root, "internet-ranges", "confirmed", rangeCertificateName(U64(sequence)))
		body, err := readProtectedControlFile(path)
		if err != nil {
			return nil, state, err
		}
		var cert InternetRangeCertificate
		if err := DecodeCanonical(body, &cert, ContractDecodeLimits{MaxBytes: maxControlInputBytes, MaxDepth: 64, MaxItems: 1 << 20}); err != nil {
			return nil, state, err
		}
		if requests[cert.Proposal.RequestID] {
			return nil, state, errors.New("range history repeats a committed request identity")
		}
		requests[cert.Proposal.RequestID] = true
		if err := state.applyStoredRange(a.root, cert, body, func(value InternetRangeValue) error {
			return applyInternetRangeOriginal(graph, &state, cert, value, rangeCompiler(a.root))
		}); err != nil {
			return nil, state, err
		}
	}
	if _, _, err := verifyInternetRangeHistory(ControlProof{Genesis: genesis, Successors: certificates}, state.proof); err != nil {
		return nil, state, err
	}
	if accepted := a.internetRanges.frontier; accepted.Sequence != 0 {
		digest, err := state.proof[accepted.Sequence-1].Proposal.Digest()
		if err != nil || digest != accepted.Digest {
			return nil, state, errors.New("persisted range history changed an authenticated position")
		}
	}
	return graph, state, nil
}

// An edit reviews exactly its named facts and their content-addressed causal
// closure under its member table. Revalidate those dependencies in order on
// the new graph, including forks and earlier coedited Service revisions.
func (state confirmedInternetRanges) restoreRangeDependencies(graph *materialGraph) error {
	for _, cert := range state.proof {
		digest, err := cert.Proposal.Digest()
		if err != nil {
			return err
		}
		for _, change := range cert.Proposal.Services {
			for _, parent := range change.ReviewedMaterialIDs {
				if err := graph.validate(parent); err != nil {
					return err
				}
			}
		}
		for _, change := range cert.Proposal.Services {
			id, err := rangeServiceRevision(digest, change.ServiceID)
			if err != nil {
				return err
			}
			if metadata, ok := state.metadata[id]; ok {
				if err := graph.addRangeFact(id, metadata.fact); err != nil {
					return err
				}
			}
		}
	}
	slices.Sort(graph.ordered)
	return nil
}

func rangeServiceRevision(digest, serviceID string) (string, error) {
	return digestContractValue("loom-range-service-revision-v3\x00", []string{digest, serviceID})
}

func (graph *materialGraph) internetRangeReview(proposal InternetRangeProposal, table ControlConfig) (Projection, error) {
	needed := map[string]bool{}
	for _, change := range proposal.Services {
		for _, id := range change.ReviewedMaterialIDs {
			if err := graph.validate(id); err != nil {
				return Projection{}, err
			}
			needed[id] = true
			for ancestor := range graph.ancestors[id] {
				needed[ancestor] = true
			}
		}
	}
	delete(needed, graph.genesisID)
	ids := make([]string, 0, len(needed))
	for id := range needed {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return graph.projectInConfig(ids, nil, table), nil
}

func (graph *materialGraph) addRangeMetadata(digest string, value InternetRangeValue, state *confirmedInternetRanges) error {
	for i, edit := range value.Edits.Services {
		if edit.Definition != nil && edit.Metadata == nil {
			continue
		}
		id, err := rangeServiceRevision(digest, edit.ServiceID)
		if err != nil {
			return err
		}
		parents := value.Proposal.Services[i].ReviewedMaterialIDs
		derived := Material{NetworkID: value.Proposal.Position.NetworkID, ControlConfigID: value.Proposal.Position.ControlConfigID,
			TargetKind: "service", TargetID: edit.ServiceID, Dependencies: parents}
		if edit.Metadata == nil {
			derived.Operation, derived.Payload = "service.delete", DeleteTarget{ID: edit.ServiceID}
		} else {
			derived.Operation = "service.put"
			derived.Payload = Service{ID: edit.ServiceID, Name: edit.Metadata.Name, Kind: "internet", ProbeURLs: edit.Metadata.ProbeURLs}
		}
		if err := graph.addRangeFact(id, derived); err != nil {
			return err
		}
		state.metadata[id] = rangeServiceMetadata{fact: derived, proposalDigest: digest}
	}
	slices.Sort(graph.ordered)
	return nil
}

func (graph *materialGraph) addRangeFact(id string, derived Material) error {
	if _, exists := graph.facts[id]; exists {
		return errors.New("range Service version is duplicated")
	}
	ancestors := map[string]bool{}
	for _, parent := range derived.Dependencies {
		ancestors[parent] = true
		maps.Copy(ancestors, graph.ancestors[parent])
	}
	graph.facts[id], graph.ancestors[id], graph.checked[id] = derived, ancestors, true
	graph.ordered = append(graph.ordered, id)
	return nil
}

func (a *Authority) withRangeLock(ctx context.Context, apply func() error) error {
	lock, err := lockAuthority(ctx, a.root)
	if err != nil {
		return err
	}
	defer lock.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.reloadLocked(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return apply()
}

func (state confirmedInternetRanges) project(ordinary Projection) Projection {
	ordinary.scopeOwnership = state.ownership
	if state.ownership != nil {
		ordinary.NetworkIntent.DNSRecords = slices.DeleteFunc(slices.Clone(ordinary.NetworkIntent.DNSRecords), func(record DNSRecord) bool {
			return !slices.Equal(state.ownership[scopeOwner{"dns_record", record.ID}].keys, []string{record.Name})
		})
	}
	if slices.ContainsFunc(ordinary.NetworkIntent.Services, func(service Service) bool { return service.NodeService != nil }) {
		ordinary.NetworkIntent.Services = slices.DeleteFunc(slices.Clone(ordinary.NetworkIntent.Services), func(service Service) bool {
			return service.NodeService != nil && !slices.Equal(state.ownership[scopeOwner{"node_service", service.ID}].keys, service.NodeService.ownershipKeys())
		})
	}
	enabled := state.index != nil
	refs := []InternetRangeReference{}
	summaries := []InternetRangeSummary{}
	for _, service := range ordinary.NetworkIntent.Services {
		if !service.HasInternetScope() {
			continue
		}
		enabled = true
		digest := state.digestByID[service.ID]
		if digest == "" {
			digest = emptyInternetRangeManifestDigest
		}
		ref := InternetRangeReference{ServiceID: service.ID, Digest: digest}
		refs = append(refs, ref)
		summary, stored := state.summaries[service.ID]
		if !stored {
			summary = summarizeInternetRange(ref, emptyInternetRangeManifest(), InternetRangeDefinition{})
		}
		summaries = append(summaries, summary)
	}
	if enabled || state.frontier.Sequence != 0 {
		frontier := state.frontier
		ordinary.InternetRangeFrontier = &frontier
	}
	if enabled {
		ordinary.InternetRanges = &refs
		ordinary.InternetRangeSummaries = summaries
	}
	return ordinary
}

func (a *Authority) graphWithRangeHistory(genesis Material, certificates []ControlCertificate, materials []Material) (*materialGraph, confirmedInternetRanges, error) {
	positions, verified, err := a.rangeHistoryOnDisk()
	if err != nil {
		return nil, confirmedInternetRanges{}, err
	}
	return a.replayRangeHistory(genesis, certificates, materials, positions, verified)
}

func (a *Authority) validateScopedOrdinaryWrite(operation Operation) error {
	business := effectiveOperation(operation)
	if a.internetRanges.ownership != nil {
		switch value := business.Payload.(type) {
		case Invite:
			claim := a.internetRanges.ownership[scopeOwner{"node", value.DeviceID}]
			if len(claim.keys) != 1 || claim.invite != value.ID {
				return errors.New("invitation requires the confirmed node name")
			}
		case DevicePut:
			current, authorized := authorizationFor(a.projection, value.ID)
			state, _ := a.projection.CurrentTarget("device", value.ID)
			preserved := authorized && current.Name == value.Name || state.DeviceForReview != nil && state.DeviceForReview.Name == value.Name
			name, err := NodeDNSName(value.Name)
			if !preserved && (err != nil || a.projection.NodeDNSName(value.ID) != name) {
				return errors.New("edit the confirmed node name through the rename operation")
			}
		case DNSRecord:
			if !slices.Equal(a.internetRanges.ownership[scopeOwner{"dns_record", value.ID}].keys, []string{value.Name}) {
				return errors.New("DNS record requires confirmed name ownership")
			}
		}
	}
	switch value := business.Payload.(type) {
	case Service:
		if value.NodeService != nil {
			if !slices.Equal(a.internetRanges.ownership[scopeOwner{"node_service", value.ID}].keys, value.NodeService.ownershipKeys()) {
				return errors.New("node Service requires confirmed port ownership")
			}
			return nil
		}
		if value.Kind == "local_network" && len(value.ProbeURLs) != 0 {
			return errors.New("Shared LAN does not accept probe URLs")
		}
		if value.Kind != "internet" {
			return nil
		}
		if !value.HasInternetScope() && a.projection.InternetRanges != nil {
			return errors.New("Internet Service edits require current scope metadata")
		}
		if value.HasInternetScope() {
			if len(value.ProbeURLs) != 0 && len(a.internetRanges.byService[value.ID].Rules) == 0 {
				return errors.New("probe URLs require a nonempty Internet range")
			}
			for _, service := range a.projection.NetworkIntent.Services {
				if service.Kind == "internet" && !service.HasInternetScope() {
					return errors.New("existing Internet Services require the reviewed range cutover")
				}
			}
		}
	case NetworkPolicy:
		for _, service := range a.projection.NetworkIntent.Services {
			if service.ID != value.ServiceID || !service.HasInternetScope() {
				continue
			}
			manifest, stored := a.internetRanges.byService[service.ID]
			if !stored {
				manifest = emptyInternetRangeManifest()
			}
			return value.ValidateForInternetRange(manifest)
		}
	case DeleteTarget:
		if business.Operation == "dns_record.delete" && len(a.internetRanges.ownership[scopeOwner{"dns_record", value.ID}].keys) != 0 ||
			business.Operation == "service.delete" && len(a.internetRanges.ownership[scopeOwner{"node_service", value.ID}].keys) != 0 {
			return errors.New("deletion requires releasing the confirmed scope")
		}
		if business.Operation == "service.delete" && len(a.internetRanges.byService[value.ID].Rules) != 0 {
			return errors.New("release the Service's range through a confirmed range edit")
		}
	}
	return nil
}
