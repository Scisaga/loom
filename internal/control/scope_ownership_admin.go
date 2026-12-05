package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

type scopeNameOperation struct {
	Schema    int    `json:"schema"`
	Operation string `json:"operation"`
	RequestID string `json:"request_id"`
	NodeID    string `json:"node_id,omitempty"`
	Name      string `json:"name,omitempty"`
}

func (request scopeNameOperation) Validate() error {
	if request.Schema != 3 || ValidateID(request.RequestID) != nil {
		return errors.New("invalid scope name request")
	}
	switch request.Operation {
	case "scope_ownership.initialize":
		if request.NodeID == "" && request.Name == "" {
			return nil
		}
	case "node_name.put":
		if _, err := NodeDNSName(request.Name); ValidateID(request.NodeID) == nil && err == nil {
			return nil
		}
	}
	return errors.New("invalid scope name operation")
}

func (a *Authority) initialScopeOwnershipLocked() ([]ScopeOwnershipEdit, error) {
	p := a.projection
	owners := scopeOwnership{}
	recordNode := func(id, label, invite string) error {
		key := scopeOwner{"node", id}
		name, err := NodeDNSName(label)
		if err != nil {
			return fmt.Errorf("node %q: %w", id, err)
		}
		if prior, found := owners[key]; found && (!slices.Equal(prior.keys, []string{name}) || prior.invite != invite) {
			return fmt.Errorf("node %q has conflicting initial names", id)
		}
		owners[key] = scopeClaim{[]string{name}, invite}
		return nil
	}
	for _, member := range p.Config.Members {
		if identity, ok := identityFor(p, member.NodeID); ok {
			if err := recordNode(member.NodeID, identity.Name, ""); err != nil {
				return nil, err
			}
		}
	}
	for _, device := range p.DeviceAuthorizations {
		if err := recordNode(device.ID, device.Name, ""); err != nil {
			return nil, err
		}
	}
	for _, invite := range p.Invites {
		status, err := a.enrollmentStateLocked(invite.ID)
		if err != nil {
			return nil, err
		}
		if status == "open" || status == "bound" {
			if err := recordNode(invite.DeviceID, invite.Name, invite.ID); err != nil {
				return nil, err
			}
		}
	}
	for _, member := range p.Config.Members {
		if _, found := owners[scopeOwner{"node", member.NodeID}]; !found {
			if err := recordNode(member.NodeID, member.NodeID, ""); err != nil {
				return nil, err
			}
		}
	}
	for _, state := range p.Targets {
		if state.TargetKind == "device" && state.DeviceForReview != nil {
			if _, found := owners[scopeOwner{"node", state.TargetID}]; !found {
				if err := recordNode(state.TargetID, state.DeviceForReview.Name, ""); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, record := range p.NetworkIntent.DNSRecords {
		owners[scopeOwner{"dns_record", record.ID}] = scopeClaim{keys: []string{record.Name}}
	}
	result := make([]ScopeOwnershipEdit, 0, len(owners))
	for owner, claim := range owners {
		result = append(result, ScopeOwnershipEdit{Kind: owner.kind, ID: owner.id, Before: []string{}, After: claim.keys, AfterInvite: claim.invite})
	}
	slices.SortFunc(result, func(left, right ScopeOwnershipEdit) int {
		return compareScopeOwners(left.owner(), right.owner())
	})
	return result, nil
}

func (runtime *Runtime) changeScopeOwnership(ctx context.Context, requestID string, edits []ScopeOwnershipEdit, now time.Time) (InternetRangeCertificate, error) {
	a := runtime.Authority
	a.mu.RLock()
	position := a.rangePositionLocked()
	a.mu.RUnlock()
	value := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{}, Ownership: edits}
	digest, err := value.Digest()
	if err != nil {
		return InternetRangeCertificate{}, err
	}
	proposal := InternetRangeProposal{Schema: 3, Position: position, RequestID: requestID,
		ChangesDigest: digest, Services: []InternetRangeServiceChange{}, Ownership: edits}
	return runtime.ChangeInternetRange(ctx, InternetRangeSubmission{Value: InternetRangeValue{
		Proposal: proposal, Edits: value,
	}}, now)
}

func (runtime *Runtime) prepareNameOwnership(ctx context.Context, operation Operation, now time.Time) error {
	projection := runtime.Authority.Snapshot()
	if projection.scopeOwnership == nil {
		return nil
	}
	var owner scopeOwner
	var keys []string
	var inviteID string
	business := effectiveOperation(operation)
	switch value := business.Payload.(type) {
	case Invite:
		name, err := NodeDNSName(value.Name)
		if err != nil {
			return err
		}
		owner = scopeOwner{"node", value.DeviceID}
		if prior := projection.scopeOwnership[owner].invite; prior != "" && prior != value.ID {
			return errors.New("another invitation already holds the name for this node")
		}
		if current := projection.NodeDNSName(value.DeviceID); current != "" && current != name {
			return errors.New("invitation must use the name already reserved for this node")
		}
		keys, inviteID = []string{name}, value.ID
	case DNSRecord:
		owner, keys = scopeOwner{"dns_record", value.ID}, []string{value.Name}
	case Service:
		if value.NodeService == nil {
			return nil
		}
		if _, ok := projection.nodeServiceRoute(value.NodeService.NodeID); !ok {
			return errors.New("node Service requires an active access target and an eligible gateway")
		}
		owner, keys = scopeOwner{"node_service", value.ID}, value.NodeService.ownershipKeys()
	case DeleteTarget:
		switch business.Operation {
		case "dns_record.delete":
			owner = scopeOwner{"dns_record", value.ID}
		case "service.delete":
			owner = scopeOwner{"node_service", value.ID}
		default:
			return nil
		}
		if target, found := projection.CurrentTarget(business.TargetKind, value.ID); !found ||
			!slices.Equal(slices.DeleteFunc(slices.Clone(operation.Dependencies), func(id string) bool { return !slices.Contains(target.MaterialIDs, id) }), target.MaterialIDs) {
			return errors.New("deletion requires the current reviewed object")
		}
		keys = []string{}
	default:
		return nil
	}
	before := projection.scopeOwnership[owner]
	if slices.Equal(before.keys, keys) && before.invite == inviteID {
		return nil
	}
	request, err := digestContractValue("loom-scope-write-v3\x00", operation)
	if err != nil {
		return err
	}
	_, err = runtime.changeScopeOwnership(ctx, request, []ScopeOwnershipEdit{{
		Kind: owner.kind, ID: owner.id, Before: append([]string{}, before.keys...), After: keys,
		BeforeInvite: before.invite, AfterInvite: inviteID,
	}}, now)
	return err
}

func (a *Authority) endedNodeScopeLocked(owner scopeOwner, claim scopeClaim) (ScopeOwnershipEdit, bool) {
	if owner.kind != "node" {
		return ScopeOwnershipEdit{}, false
	}
	p := a.projection
	edit := ScopeOwnershipEdit{Kind: owner.kind, ID: owner.id, Before: slices.Clone(claim.keys), After: []string{}, BeforeInvite: claim.invite}
	for _, certificate := range a.certificates {
		if certificate.Config.Operation == "delete" && certificate.Config.TargetNodeID == owner.id {
			return edit, true
		}
	}
	state, _ := p.CurrentTarget("device", owner.id)
	if state.Deleted && !state.Conflicted && state.DeviceForReview == nil {
		return edit, true
	}
	if claim.invite == "" {
		return ScopeOwnershipEdit{}, false
	}
	status, err := a.enrollmentStateLocked(claim.invite)
	if err != nil || status != "expired" && status != "cancelled" {
		return ScopeOwnershipEdit{}, false
	}
	if _, ok := identityFor(p, owner.id); ok || state.DeviceForReview != nil || slices.ContainsFunc(p.Config.Members, func(m Member) bool { return m.NodeID == owner.id }) {
		edit.After = slices.Clone(claim.keys)
	}
	return edit, true
}

// Retry from authenticated termination facts whenever control starts or learns
// a new fact. A missing or conflicted original keeps the reservation occupied.
func (runtime *Runtime) reconcileEndedNodeScopes(ctx context.Context, now time.Time) error {
	a := runtime.Authority
	a.mu.RLock()
	var edits []ScopeOwnershipEdit
	for owner, claim := range a.internetRanges.ownership {
		if edit, ended := a.endedNodeScopeLocked(owner, claim); ended {
			edits = append(edits, edit)
		}
	}
	sequence := a.internetRanges.frontier.Sequence
	a.mu.RUnlock()
	if len(edits) == 0 {
		return nil
	}
	slices.SortFunc(edits, func(left, right ScopeOwnershipEdit) int { return compareScopeOwners(left.owner(), right.owner()) })
	request, err := digestContractValue("loom-ended-node-scopes-v3\x00", struct {
		Sequence U64                  `json:"sequence"`
		Edits    []ScopeOwnershipEdit `json:"edits"`
	}{sequence, edits})
	if err != nil {
		return err
	}
	_, err = runtime.changeScopeOwnership(ctx, request, edits, now)
	return err
}

func (runtime *Runtime) changeNodeName(ctx context.Context, request scopeNameOperation, now time.Time) (InternetRangeCertificate, error) {
	a := runtime.Authority
	name, nameErr := NodeDNSName(request.Name)
	if request.Operation == "node_name.put" && nameErr != nil {
		return InternetRangeCertificate{}, nameErr
	}
	if prior, ok := a.rangeCertificateForRequest(request.RequestID); ok {
		digest, err := prior.Proposal.Digest()
		if err != nil {
			return InternetRangeCertificate{}, err
		}
		original, err := a.rangeOriginals(digest)
		if err != nil {
			return InternetRangeCertificate{}, err
		}
		edits := original.Value.Edits.Ownership
		if request.Operation == "node_name.put" && (len(edits) != 1 || edits[0].Kind != "node" ||
			edits[0].ID != request.NodeID || !slices.Equal(edits[0].After, []string{name})) {
			return InternetRangeCertificate{}, errors.New("request identity already names another ownership change")
		}
		if request.Operation == "scope_ownership.initialize" && prior.Proposal.Position.Sequence != a.firstScopeOwnershipPosition() {
			return InternetRangeCertificate{}, errors.New("request identity already names another ownership change")
		}
		return prior, nil
	}
	a.mu.RLock()
	if request.Operation == "scope_ownership.initialize" {
		if a.internetRanges.ownership != nil {
			a.mu.RUnlock()
			return InternetRangeCertificate{}, errors.New("scope ownership has already been initialized")
		}
		edits, err := a.initialScopeOwnershipLocked()
		a.mu.RUnlock()
		if err != nil {
			return InternetRangeCertificate{}, err
		}
		return runtime.changeScopeOwnership(ctx, request.RequestID, edits, now)
	}
	projection := a.projection
	a.mu.RUnlock()
	_, active := identityFor(projection, request.NodeID)
	for _, member := range projection.Config.Members {
		active = active || member.NodeID == request.NodeID
	}
	if projection.scopeOwnership == nil || !active {
		return InternetRangeCertificate{}, errors.New("node name requires initialized ownership and an active identity")
	}
	current := projection.scopeOwnership[scopeOwner{"node", request.NodeID}]
	return runtime.changeScopeOwnership(ctx, request.RequestID, []ScopeOwnershipEdit{{
		Kind: "node", ID: request.NodeID,
		Before: append([]string{}, current.keys...), After: []string{name}, BeforeInvite: current.invite, AfterInvite: current.invite,
	}}, now)
}

func (a *Authority) firstScopeOwnershipPosition() U64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, certificate := range a.internetRanges.proof {
		if len(certificate.Proposal.Services) == 0 {
			return certificate.Proposal.Position.Sequence
		}
	}
	return 0
}

func (server *Server) handleScopeNameOperation(w http.ResponseWriter, r *http.Request, body []byte) bool {
	var header struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(body, &header) != nil || header.Operation != "scope_ownership.initialize" && header.Operation != "node_name.put" {
		return false
	}
	var request scopeNameOperation
	if err := DecodeCanonical(body, &request, ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 5, MaxItems: 16}); err != nil || r.URL.RawQuery != "" {
		http.Error(w, "invalid canonical scope name operation", http.StatusBadRequest)
		return true
	}
	certificate, err := server.Runtime.changeNodeName(r.Context(), request, server.now())
	if err != nil {
		writeRangeError(w, err)
		return true
	}
	writeCanonical(w, http.StatusOK, certificate)
	return true
}
