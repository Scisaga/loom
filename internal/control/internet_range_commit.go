package control

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

type internetRangePrepare struct {
	Position InternetRangePosition `json:"position"`
	Round    ControlRound          `json:"round"`
}

type internetRangeAccept struct {
	Submission InternetRangeSubmission `json:"submission"`
	Round      ControlRound            `json:"round"`
	Promises   []InternetRangePromise  `json:"promises"`
}

type InternetRangeCommitOriginal struct {
	Submission  InternetRangeSubmission  `json:"submission"`
	Certificate InternetRangeCertificate `json:"certificate"`
	// Optional transport of the existing signed ordinary original. Never
	// included in the certificate, proposal, persisted proof or vote.
	NodeServiceMaterial string `json:"node_service_material,omitempty"`
}

func (original InternetRangeCommitOriginal) Validate() error {
	if original.Submission.Validate() != nil || original.Certificate.Validate() != nil ||
		!reflect.DeepEqual(original.Submission.Value.Proposal, original.Certificate.Proposal) ||
		len(original.Submission.Value.Edits.Services) != len(original.Certificate.Proposal.Services) {
		return errors.New("range certificate must carry its exact certified value")
	}
	if original.NodeServiceMaterial != "" {
		if _, _, _, err := original.nodeServiceFact(); err != nil {
			return err
		}
	}
	for i, edit := range original.Submission.Value.Edits.Services {
		if edit.ServiceID != original.Certificate.Proposal.Services[i].ServiceID {
			return errors.New("range certificate has an edit for another Service")
		}
	}
	return nil
}

func matchesNodeService(proposal InternetRangeProposal, material Material) bool {
	if len(proposal.Ownership) != 1 || len(proposal.Services) != 0 {
		return false
	}
	edit := proposal.Ownership[0]
	if edit.Kind != "node_service" || material.TargetKind != "service" || material.TargetID != edit.ID {
		return false
	}
	operation, err := material.OperationRequest()
	if err != nil {
		return false
	}
	business := effectiveOperation(operation)
	value, ok := business.Payload.(Service)
	if !ok || business.Operation != "service.put" || value.NodeService == nil || !slices.Equal(value.NodeService.ownershipKeys(), edit.After) {
		return false
	}
	request, err := digestContractValue("loom-scope-write-v3\x00", operation)
	return err == nil && proposal.RequestID == request
}

func (original InternetRangeCommitOriginal) nodeServiceFact() (Material, string, []byte, error) {
	body, err := base64.RawURLEncoding.Strict().DecodeString(original.NodeServiceMaterial)
	if err != nil || base64.RawURLEncoding.EncodeToString(body) != original.NodeServiceMaterial {
		return Material{}, "", nil, errors.New("invalid node Service original")
	}
	material, id, err := EncodeMaterialFromBytes(body)
	if err != nil || !matchesNodeService(original.Certificate.Proposal, material) {
		return Material{}, "", nil, errors.New("node Service original does not match the confirmed operation")
	}
	return material, id, body, nil
}
func (a *Authority) rangePositionLocked() InternetRangePosition {
	state := a.internetRanges.frontier
	return InternetRangePosition{NetworkID: a.projection.NetworkID, ControlConfigID: a.projection.ControlConfigID,
		Sequence: state.Sequence + 1, PreviousDigest: state.Digest}
}

func (a *Authority) rangeCertificateForRequest(requestID string) (InternetRangeCertificate, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.blocked == nil {
		for _, cert := range a.internetRanges.proof {
			if cert.Proposal.RequestID == requestID {
				return cert, true
			}
		}
	}
	return InternetRangeCertificate{}, false
}

func (a *Authority) rangePrepare(ctx context.Context, request internetRangePrepare, local NodeConfig) (InternetRangePromise, error) {
	var result InternetRangePromise
	err := a.withRangeLock(ctx, func() error {
		ballots, err := readInternetRangeBallots(a.root, a.projection.Config, a.internetRanges.frontier, request.Position, request.Round, local)
		if err != nil {
			return err
		}
		if last := len(ballots.promises) - 1; last >= 0 && compareControlRound(request.Round, ballots.promises[last].Body.Round) < 0 {
			result = ballots.promises[last]
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		result, err = ballots.prepare(request.Round, local)
		return err
	})
	return result, err
}

func (a *Authority) rangeAccept(ctx context.Context, request internetRangeAccept, local NodeConfig) (InternetRangeVote, error) {
	var vote InternetRangeVote
	err := a.withRangeLock(ctx, func() error {
		proposal := request.Submission.Value.Proposal
		if proposal.Position != a.rangePositionLocked() {
			return errors.New("reviewed range predecessor advanced")
		}
		inherited, err := SelectInternetRangeProposal(a.projection.Config, proposal.Position, request.Round, request.Promises)
		if err != nil {
			return err
		}
		promises, votes, err := a.localMemberMessages(a.projection.Config, local)
		if err != nil {
			return err
		}
		if len(votes) != 0 || inherited == "" && len(promises) != 0 {
			return errors.New("member handoff allows only recovery of an accepted range value before sealing")
		}
		digest, err := proposal.Digest()
		if err != nil || inherited != "" && inherited != digest {
			return errors.New("range proposal differs from the value required by the prepare quorum")
		}
		if inherited == "" {
			if err := request.Submission.Value.Edits.validateNewProbeConfiguration(); err != nil {
				return err
			}
		}
		if err := stageInternetRangeValue(a.root, request.Submission); err != nil {
			return err
		}
		review := a.projection
		if inherited != "" {
			graph, _, err := a.graphWithRangeHistory(a.genesis, a.certificates, a.materials)
			if err != nil {
				return err
			}
			review, err = graph.internetRangeReview(proposal, a.projection.Config)
			if err != nil {
				return err
			}
		}
		if len(request.Submission.Value.Edits.Ownership) != 0 {
			if inherited == "" && a.internetRanges.ownership == nil {
				initial, err := a.unregisteredScopeNamesLocked()
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(initial, request.Submission.Value.Edits.Ownership) {
					return errors.New("initial scope ownership must cover the reviewed nodes, invitations and DNS records")
				}
			} else if inherited == "" {
				for _, edit := range request.Submission.Value.Edits.Ownership {
					if edit.Kind == "node" && (len(edit.After) == 0 || edit.BeforeInvite != "" && edit.AfterInvite == "") {
						expected, ended := a.endedNodeScopeLocked(edit.owner(), a.internetRanges.ownership[edit.owner()])
						if !ended || !reflect.DeepEqual(edit, expected) {
							return errors.New("node name release requires authenticated termination")
						}
					}
				}
			}
			if _, err := a.internetRanges.verifyOwnershipEdit(request.Submission.Value); err != nil {
				return err
			}
		} else if _, _, err := evaluateRangeValue(a.root, request.Submission.Value, review, a.internetRanges.byService); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		vote, err = acceptInternetRangeLocked(a.root, a.projection.Config, a.internetRanges.frontier, proposal, request.Round, request.Promises, local)
		return err
	})
	return vote, err
}

func (a *Authority) confirmInternetRange(ctx context.Context, confirmation InternetRangeCommitOriginal) (InternetRangeCertificate, error) {
	var publish func() error
	if confirmation.NodeServiceMaterial != "" {
		material, id, body, err := confirmation.nodeServiceFact()
		if err != nil {
			return InternetRangeCertificate{}, err
		}
		publish = func() error { _, err := a.putMaterialLocked(material, id, body); return err }
	}
	return a.confirmAndPublish(ctx, confirmation, publish)
}

func (a *Authority) confirmAndPublish(ctx context.Context, confirmation InternetRangeCommitOriginal, publish func() error) (InternetRangeCertificate, error) {
	var result InternetRangeCertificate
	err := a.withRangeLock(ctx, func() error {
		cert := confirmation.Certificate
		proposal := cert.Proposal
		if err := confirmation.Validate(); err != nil {
			return err
		}
		digest, err := proposal.Digest()
		if err != nil {
			return err
		}
		if proposal.Position.Sequence <= a.internetRanges.frontier.Sequence {
			existing := a.internetRanges.proof[proposal.Position.Sequence-1]
			if known, _ := existing.Proposal.Digest(); known != digest {
				return errors.New("confirmed range position has a different proposal")
			}
			if confirmation.Submission.Value.Validate() != nil {
				return errors.New("confirmed range retry lacks its exact edit value")
			}
			result = existing
			if publish != nil {
				return publish()
			}
			return nil
		}
		if proposal.Position != a.rangePositionLocked() {
			return errors.New("range certificate has not reached the local predecessor and member table")
		}
		for _, existing := range a.internetRanges.proof {
			if existing.Proposal.RequestID == proposal.RequestID {
				return errors.New("request identity was already confirmed")
			}
		}
		// Publish only a prefix that would also pass cold replay, including
		// member seals and the prohibition on reusing a deleted Service ID.
		proof := ControlProof{Genesis: a.genesis, Successors: a.certificates}
		frontier, _, err := verifyInternetRangeHistory(proof, append(slices.Clip(a.internetRanges.proof), cert))
		if err != nil {
			return err
		}
		if err := stageInternetRangeValue(a.root, confirmation.Submission); err != nil {
			return err
		}
		body, err := CanonicalEncode(cert)
		if err != nil {
			return err
		}
		state, projection, graph, err := a.projectRangeConfirmation(confirmation, body, frontier)
		if err != nil {
			return err
		}
		if err := confirmRangeBlobs(a.root, state); err != nil {
			return err
		}
		directory, err := protectedMemberDirectory(a.root, "internet-ranges", "confirmed")
		if err != nil {
			return err
		}
		if err := putControlBytes(filepath.Join(directory, rangeCertificateName(proposal.Position.Sequence)), body); err != nil {
			return err
		}
		a.internetRanges, a.projection, a.projectionGraph = state, projection, graph
		result = cert
		// The grant is durable and irrevocable first. Publish only once,
		// before releasing either writer lock. Failure still invalidates the
		// old ports, including across restart between the two durable writes.
		revision := a.deviceConfigRevision
		if publish != nil {
			err = publish()
		}
		if revision == a.deviceConfigRevision {
			a.changedDeviceConfigLocked()
		}
		return err
	})
	return result, err
}

// A rule-only edit creates no ordinary fact. When every reviewed Service is
// still current, its authenticated projection supplies the exact review,
// even if the bounded material graph has already been discarded.
func (a *Authority) projectRangeConfirmation(original InternetRangeCommitOriginal, certificateBytes []byte, frontier InternetRangeFrontier) (confirmedInternetRanges, Projection, *materialGraph, error) {
	cert := original.Certificate
	current := a.projection
	rulesOnly := true
	for i, edit := range original.Submission.Value.Edits.Services {
		target, found := current.CurrentTarget("service", edit.ServiceID)
		if edit.Definition == nil || edit.Metadata != nil || !found || target.Deleted || target.Conflicted ||
			!slices.Equal(target.MaterialIDs, cert.Proposal.Services[i].ReviewedMaterialIDs) {
			rulesOnly = false
			break
		}
	}
	if rulesOnly {
		state := a.internetRanges.forAppend()
		if err := state.applyStoredRange(a.root, cert, certificateBytes, func(value InternetRangeValue) error {
			return state.applyReviewedRules(frontier, cert, value, current, rangeCompiler(a.root))
		}); err != nil {
			return state, Projection{}, nil, err
		}
		return state, state.project(current), a.projectionGraph, nil
	}
	graph, state, err := a.graphWithRangeHistory(a.genesis, a.certificates, a.materials)
	if err == nil {
		err = state.applyStoredRange(a.root, cert, certificateBytes, func(value InternetRangeValue) error {
			return applyInternetRangeOriginal(graph, &state, cert, value, rangeCompiler(a.root))
		})
	}
	if err != nil {
		return state, Projection{}, nil, err
	}
	return state, state.project(graph.project()), reusableMaterialGraph(graph), nil
}

func confirmRangeBlobs(root string, state confirmedInternetRanges) error {
	if _, err := protectedMemberDirectory(root, "internet-ranges", "manifests"); err != nil {
		return err
	}
	for id, manifest := range state.byService {
		path, err := rangeOriginalPath(root, "manifests", state.digestByID[id])
		if err != nil {
			return err
		}
		body, err := encodeInternetRangeManifest(manifest)
		if err != nil {
			return err
		}
		if err := putControlBytes(path, body); err != nil {
			return err
		}
	}
	return nil
}

func (a *Authority) rangeOriginals(digest string) (InternetRangeSubmission, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	value, err := readInternetRangeValue(a.root, digest)
	if err != nil {
		return InternetRangeSubmission{}, err
	}
	result := InternetRangeSubmission{Value: value}
	for source := range rangeSourceDigests(value) {
		if result.Sources == nil {
			result.Sources = map[string]string{}
		}
		path, _ := rangeOriginalPath(a.root, "sources", source)
		body, err := readProtectedControlFile(path)
		if err != nil || endpointByteDigest(body) != source {
			return InternetRangeSubmission{}, errors.New("referenced preset original is unavailable")
		}
		result.Sources[source] = base64.StdEncoding.EncodeToString(body)
	}
	return result, nil
}

// ChangeInternetRange returns a confirmed value. If a prepare quorum requires a
// different request, publish its result first and recheck the original review.
func (runtime *Runtime) ChangeInternetRange(ctx context.Context, submission InternetRangeSubmission, now time.Time) (InternetRangeCertificate, error) {
	return runtime.changeInternetRange(ctx, submission, now, nil)
}
func (runtime *Runtime) changeInternetRange(ctx context.Context, submission InternetRangeSubmission, now time.Time, publish func() error) (InternetRangeCertificate, error) {
	if err := submission.Validate(); err != nil {
		return InternetRangeCertificate{}, err
	}
	requested := submission.Value.Proposal
	counter := U64(max(1, now.UnixNano()))
	for attempt := 0; attempt < 5; attempt++ {
		runtime.Authority.mu.RLock()
		base := runtime.Authority.projection.Config
		position := runtime.Authority.rangePositionLocked()
		for _, cert := range runtime.Authority.internetRanges.proof {
			if cert.Proposal.RequestID != requested.RequestID {
				continue
			}
			runtime.Authority.mu.RUnlock()
			if cert.Proposal.ChangesDigest != requested.ChangesDigest || !reflect.DeepEqual(cert.Proposal.Services, requested.Services) {
				return InternetRangeCertificate{}, errors.New("request identity already names another range edit")
			}
			return cert, nil
		}
		runtime.Authority.mu.RUnlock()
		if position.ControlConfigID != requested.Position.ControlConfigID || position.NetworkID != requested.Position.NetworkID || requested.Position.Sequence > position.Sequence {
			return InternetRangeCertificate{}, errors.New("range edit does not extend the reviewed member table and known position")
		}
		if requested.Position.Sequence == position.Sequence && requested.Position.PreviousDigest != position.PreviousDigest {
			return InternetRangeCertificate{}, errors.New("range edit reviewed a different predecessor")
		}
		if _, err := activeLocalMember(runtime.Config, base); err != nil {
			return InternetRangeCertificate{}, err
		}
		prepared, err := runtime.prepareRangeQuorum(ctx, base, position, counter)
		if err != nil {
			return InternetRangeCertificate{}, err
		}
		value := submission
		value.Value.Proposal.Position = position
		if prepared.inherited != "" {
			value, err = runtime.recoverRangeValue(ctx, prepared.inherited, prepared.replies)
			if err != nil {
				return InternetRangeCertificate{}, err
			}
		}
		// Recovery of another proposer's value cannot sign our operation.
		var paired func() error
		if value.Value.Proposal.RequestID == requested.RequestID && value.Value.Proposal.ChangesDigest == requested.ChangesDigest {
			paired = publish
		}
		local, err := runtime.commitPreparedRange(ctx, base, prepared, value, paired)
		if err != nil {
			return InternetRangeCertificate{}, err
		}
		if local.Proposal.RequestID == requested.RequestID {
			return local, nil
		}
		counter = prepared.round.Counter + 1
	}
	return InternetRangeCertificate{}, errors.New("range edit remains pending after bounded recovery")
}

type preparedRangeQuorum struct {
	round     ControlRound
	inherited string
	promises  []InternetRangePromise
	replies   []rangeReply[InternetRangePromise]
}

func (runtime *Runtime) prepareRangeQuorum(ctx context.Context, base ControlConfig, position InternetRangePosition, counter U64) (preparedRangeQuorum, error) {
	for attempt := 0; attempt < 5; attempt++ {
		round := ControlRound{Counter: counter, ProposerControlID: runtime.Config.ControlID}
		request := internetRangePrepare{Position: position, Round: round}
		prepared := preparedRangeQuorum{round: round, promises: []InternetRangePromise{}}
		prepared.replies = collectRangeReplies(ctx, base.Members, func(call context.Context, member Member) (InternetRangePromise, error) {
			if member.ControlID == runtime.Config.ControlID {
				return runtime.Authority.rangePrepare(call, request, runtime.Config)
			}
			return rangePeerRequest[InternetRangePromise](call, runtime, member, http.MethodPost, "/internal/ranges/prepare", request)
		})
		higher := ControlRound{}
		for _, result := range prepared.replies {
			promise := result.value
			if promise.Body.ResponderControlID != result.member.ControlID || promise.Body.Position != position || verifyContractSignature(internetRangePromiseDomain, promise.Body, promise.Signature, result.member.PublicKey) != nil {
				continue
			}
			if promise.Body.Round == round {
				prepared.promises = append(prepared.promises, promise)
			} else if compareControlRound(promise.Body.Round, higher) > 0 {
				higher = promise.Body.Round
			}
		}
		if len(prepared.promises) <= len(base.Members)/2 && compareControlRound(higher, round) > 0 && higher.Counter != ^U64(0) {
			counter = higher.Counter + 1
			continue
		}
		slices.SortFunc(prepared.promises, func(a, b InternetRangePromise) int {
			return strings.Compare(a.Body.ResponderControlID, b.Body.ResponderControlID)
		})
		var err error
		prepared.inherited, err = SelectInternetRangeProposal(base, position, round, prepared.promises)
		return prepared, err
	}
	return preparedRangeQuorum{}, errors.New("range promises were superseded during recovery")
}

// The callers already hold a durable member prepare quorum. New values can no
// longer get an old-table range majority. Recover any value required by the
// range prepare quorum before giving a member successor its exact seal.
func (runtime *Runtime) recoverRangeBeforeControlChange(ctx context.Context, base ControlConfig, baseID string, now time.Time) error {
	for _, reply := range collectRangeReplies(ctx, base.Members, func(call context.Context, member Member) (InternetRangeFrontier, error) {
		point := EmptyInternetRangeFrontier()
		if member.ControlID == runtime.Config.ControlID {
			return point, nil
		}
		_, sameTable, _, err := runtime.peerFrontier(call, member, &point)
		if err == nil && !sameTable {
			return EmptyInternetRangeFrontier(), nil
		}
		return point, err
	}) {
		if reply.value.Sequence == 0 {
			continue
		}
		if err := runtime.reconcileInternetRanges(ctx, reply.member, reply.value); err != nil {
			return err
		}
	}
	counter := U64(max(1, now.UnixNano()))
	for attempt := 0; attempt < 5; attempt++ {
		runtime.Authority.mu.RLock()
		position := runtime.Authority.rangePositionLocked()
		runtime.Authority.mu.RUnlock()
		if position.ControlConfigID != baseID {
			return errors.New("member table advanced while recovering the range seal")
		}
		prepared, err := runtime.prepareRangeQuorum(ctx, base, position, counter)
		if err != nil || prepared.inherited == "" {
			return err
		}
		value, err := runtime.recoverRangeValue(ctx, prepared.inherited, prepared.replies)
		if err != nil {
			return err
		}
		if _, err := runtime.commitPreparedRange(ctx, base, prepared, value, nil); err != nil {
			return err
		}
		counter = prepared.round.Counter + 1
	}
	return errors.New("accepted range values remain pending during member handoff")
}

func (runtime *Runtime) commitPreparedRange(ctx context.Context, base ControlConfig, prepared preparedRangeQuorum, value InternetRangeSubmission, publish func() error) (InternetRangeCertificate, error) {
	request := internetRangeAccept{Submission: value, Round: prepared.round, Promises: prepared.promises}
	localVote, err := runtime.Authority.rangeAccept(ctx, request, runtime.Config)
	if err != nil {
		return InternetRangeCertificate{}, err
	}
	localValue, err := runtime.Authority.rangeOriginals(localVote.Body.ProposalDigest)
	if err != nil {
		return InternetRangeCertificate{}, err
	}
	request.Submission = localValue
	votes := []InternetRangeVote{}
	for _, result := range collectRangeReplies(ctx, base.Members, func(call context.Context, member Member) (InternetRangeVote, error) {
		if member.ControlID == runtime.Config.ControlID {
			return localVote, nil
		}
		return rangePeerRequest[InternetRangeVote](call, runtime, member, http.MethodPost, "/internal/ranges/accept", request)
	}) {
		if result.value.Body.VoterControlID == result.member.ControlID {
			votes = append(votes, result.value)
		}
	}
	slices.SortFunc(votes, func(a, b InternetRangeVote) int { return strings.Compare(a.Body.VoterControlID, b.Body.VoterControlID) })
	cert := InternetRangeCertificate{Proposal: value.Value.Proposal, Round: prepared.round, Votes: votes}
	confirmation := InternetRangeCommitOriginal{Submission: localValue, Certificate: cert}
	local, err := runtime.Authority.confirmAndPublish(ctx, confirmation, publish)
	if err != nil && local.Proposal.RequestID == "" {
		return InternetRangeCertificate{}, err
	}
	// A failed ordinary submission never suppresses a committed revocation.
	runtime.Authority.attachNodeService(&confirmation)
	collectRangeReplies(ctx, base.Members, func(call context.Context, member Member) (InternetRangeCertificate, error) {
		if member.ControlID == runtime.Config.ControlID {
			return local, nil
		}
		return rangePeerRequest[InternetRangeCertificate](call, runtime, member, http.MethodPost, "/internal/ranges/confirm", confirmation)
	})
	return local, err
}

type rangeReply[T any] struct {
	member Member
	value  T
	err    error
}

func collectRangeReplies[T any](ctx context.Context, members []Member, call func(context.Context, Member) (T, error)) []rangeReply[T] {
	replies := make(chan rangeReply[T], len(members))
	for _, member := range members {
		go func() {
			attempt, cancel := context.WithTimeout(ctx, 7*time.Second)
			defer cancel()
			value, err := call(attempt, member)
			replies <- rangeReply[T]{member, value, err}
		}()
	}
	result := make([]rangeReply[T], 0, len(members))
	for range members {
		if reply := <-replies; reply.err == nil {
			result = append(result, reply)
		}
	}
	return result
}

func rangePeerRequest[T any](ctx context.Context, rt *Runtime, peer Member, method, path string, input any) (T, error) {
	var body []byte
	var err error
	var output T
	if input != nil {
		body, err = CanonicalEncode(input)
		if err != nil {
			return output, err
		}
	}
	err = rt.peerJSON(ctx, peer, method, path, body, &output)
	return output, err
}

func (runtime *Runtime) recoverRangeValue(ctx context.Context, digest string, replies []rangeReply[InternetRangePromise]) (InternetRangeSubmission, error) {
	if value, err := runtime.Authority.rangeOriginals(digest); err == nil {
		return value, nil
	}
	for _, reply := range replies {
		if accepted := reply.value.Body.Accepted; accepted == nil || accepted.Body.ProposalDigest != digest {
			continue
		}
		value, err := rangePeerRequest[InternetRangeSubmission](ctx, runtime, reply.member, http.MethodGet, "/internal/ranges/value/"+digest, nil)
		if actual, _ := value.Value.Proposal.Digest(); err == nil && actual == digest {
			if err := runtime.fetchRangeReview(ctx, reply.member, value.Value.Proposal); err == nil {
				return value, nil
			}
		}
	}
	return InternetRangeSubmission{}, errors.New("required accepted range original is unavailable")
}
