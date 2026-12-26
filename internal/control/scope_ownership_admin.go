package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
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
	if request.Schema != 3 || request.Operation != "node_name.put" || ValidateID(request.RequestID) != nil || ValidateID(request.NodeID) != nil {
		return errors.New("invalid scope name request")
	}
	_, err := NodeDNSName(request.Name)
	return err
}

func (a *Authority) unregisteredScopeNamesLocked() ([]ScopeOwnershipEdit, error) {
	p := a.projection
	confirmed := a.internetRanges.ownership
	type candidate struct{ label, invite string }
	nodes := map[scopeOwner]candidate{}
	owners := scopeOwnership{}
	recordNode := func(id, label, invite string) error {
		key := scopeOwner{"node", id}
		if _, registered := confirmed[key]; registered {
			return nil
		}
		if _, ended := a.endedNodeScopeLocked(key, scopeClaim{}); ended {
			return nil
		}
		if name, err := NodeDNSName(label); err == nil {
			label = strings.TrimSuffix(name, ".loom")
		}
		value := candidate{label, invite}
		if prior, found := nodes[key]; found && prior != value {
			return fmt.Errorf("node %q has conflicting initial names", id)
		}
		nodes[key] = value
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
		if _, registered := confirmed[scopeOwner{"node", invite.DeviceID}]; registered {
			continue
		}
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
		if _, found := nodes[scopeOwner{"node", member.NodeID}]; !found {
			if err := recordNode(member.NodeID, member.NodeID, ""); err != nil {
				return nil, err
			}
		}
	}
	for _, state := range p.Targets {
		if state.TargetKind == "device" && state.DeviceForReview != nil {
			if _, found := nodes[scopeOwner{"node", state.TargetID}]; !found {
				if err := recordNode(state.TargetID, state.DeviceForReview.Name, ""); err != nil {
					return nil, err
				}
			}
		}
	}
	used := confirmed.occupiedNames()
	if confirmed == nil {
		for _, record := range p.NetworkIntent.DNSRecords {
			owners[scopeOwner{"dns_record", record.ID}] = scopeClaim{keys: []string{record.Name}}
			used[record.Name] = true
		}
	}
	ordered := slices.SortedFunc(maps.Keys(nodes), compareScopeOwners)
	for _, owner := range ordered {
		value := nodes[owner]
		if name, err := NodeDNSName(value.label); err == nil && !used[name] {
			used[name] = true
			owners[owner] = scopeClaim{keys: []string{name}, invite: value.invite}
		}
	}
	for _, owner := range ordered {
		if _, registered := owners[owner]; registered {
			continue
		}
		value := nodes[owner]
		name := availableNodeName(owner.id, value.label, used)
		used[name] = true
		owners[owner] = scopeClaim{keys: []string{name}, invite: value.invite}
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

const nodeScopeSlotDuration = time.Minute
const nodeScopeAttemptDuration = 30 * time.Second

// Automatic proposers take turns. Each slot leaves time for the three quorum
// calls to finish before another member starts a competing background round.
// All current members still vote, and an unavailable proposer loses its slot.
func nodeScopeProposer(members []Member, now time.Time) string {
	start := now.Truncate(nodeScopeSlotDuration)
	if len(members) == 0 || now.Sub(start) >= nodeScopeSlotDuration-nodeScopeAttemptDuration-3*time.Second {
		return ""
	}
	index := uint64(start.Unix()/int64(nodeScopeSlotDuration/time.Second)) % uint64(len(members))
	return members[index].ControlID
}

func (server *Server) reconcileNodeScopes(ctx context.Context) {
	now := server.now()
	if nodeScopeProposer(server.Runtime.Authority.Snapshot().Config.Members, now) != server.Config.ControlID {
		return
	}
	check, cancel := context.WithTimeout(ctx, nodeScopeAttemptDuration)
	defer cancel()
	if err := server.Runtime.reconcileNodeScopes(check, now); err != nil && ctx.Err() == nil {
		log.Print("control: node name registration or release pending; will retry")
	}
}

func (runtime *Runtime) reconcileNodeScopes(ctx context.Context, now time.Time) error {
	if err := runtime.reconcileEndedNodeScopes(ctx, now); err != nil {
		return err
	}
	a := runtime.Authority
	a.mu.RLock()
	edits, err := a.unregisteredScopeNamesLocked()
	sequence := a.internetRanges.frontier.Sequence
	a.mu.RUnlock()
	if err != nil || len(edits) == 0 {
		return err
	}
	request, err := digestContractValue("loom-unregistered-scope-names-v3\x00", struct {
		Sequence U64                  `json:"sequence"`
		Edits    []ScopeOwnershipEdit `json:"edits"`
	}{sequence, edits})
	if err != nil {
		return err
	}
	_, err = runtime.changeScopeOwnership(ctx, request, edits, now, nil)
	return err
}

func (runtime *Runtime) changeScopeOwnership(ctx context.Context, requestID string, edits []ScopeOwnershipEdit, now time.Time, publish func() error) (InternetRangeCertificate, error) {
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
	return runtime.changeInternetRange(ctx, InternetRangeSubmission{Value: InternetRangeValue{
		Proposal: proposal, Edits: value,
	}}, now, publish)
}

func (runtime *Runtime) prepareNameOwnership(ctx context.Context, operation Operation, now time.Time, result *Submission) error {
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
		owner = scopeOwner{"node", value.DeviceID}
		if prior := projection.scopeOwnership[owner].invite; prior != "" && prior != value.ID {
			return errors.New("another invitation already holds the name for this node")
		}
		name := projection.NodeDNSName(value.DeviceID)
		if name == "" {
			name = availableNodeName(value.DeviceID, value.Name, projection.scopeOwnership.occupiedNames())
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
	var publish func() error
	if owner.kind == "node_service" && business.Operation == "service.put" {
		publish = func() error {
			submitted, err := runtime.Authority.submitOperationLocked(ctx, operation, runtime.Config)
			if err == nil {
				*result = submitted
			}
			return err
		}
	}
	_, err = runtime.changeScopeOwnership(ctx, request, []ScopeOwnershipEdit{{
		Kind: owner.kind, ID: owner.id, Before: append([]string{}, before.keys...), After: keys,
		BeforeInvite: before.invite, AfterInvite: inviteID,
	}}, now, publish)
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
	_, err = runtime.changeScopeOwnership(ctx, request, edits, now, nil)
	return err
}

func (runtime *Runtime) changeNodeName(ctx context.Context, request scopeNameOperation, now time.Time) (InternetRangeCertificate, error) {
	a := runtime.Authority
	name, err := NodeDNSName(request.Name)
	if err != nil {
		return InternetRangeCertificate{}, err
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
		if len(edits) != 1 || edits[0].Kind != "node" || edits[0].ID != request.NodeID || !slices.Equal(edits[0].After, []string{name}) {
			return InternetRangeCertificate{}, errors.New("request identity already names another ownership change")
		}
		return prior, nil
	}
	projection := a.Snapshot()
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
	}}, now, nil)
}

func (server *Server) handleScopeNameOperation(w http.ResponseWriter, r *http.Request, body []byte) bool {
	var header struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(body, &header) != nil || header.Operation != "node_name.put" {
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
