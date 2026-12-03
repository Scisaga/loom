package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestInternetRangeBallotsRecoverAfterLostProposer(t *testing.T) {
	fixture := newMaterialFixtureWithMembers(t, "a", "b", "c")
	authority, configs := materialAuthorities(t, fixture)
	base := fixture.genesis.Payload.(Genesis).ControlConfig
	previous := EmptyInternetRangeFrontier()
	position := InternetRangePosition{
		NetworkID: base.NetworkID, ControlConfigID: fixture.configID, Sequence: 1, PreviousDigest: previous.Digest,
	}
	proposal := InternetRangeProposal{
		Schema: 3, Position: position, RequestID: "demo-original", ChangesDigest: endpointByteDigest([]byte("demo-change")),
		Services: []InternetRangeServiceChange{
			{ServiceID: "demo-service", ReviewedMaterialIDs: []string{}, AfterDigest: endpointByteDigest([]byte("demo-new"))},
		},
	}
	other := proposal
	other.RequestID = "demo-competing-request"
	prepare := func(index int, round ControlRound) (InternetRangePromise, error) {
		root := authority[index].root
		lock, err := lockAuthority(context.Background(), root)
		if err != nil {
			return InternetRangePromise{}, err
		}
		defer lock.Close()
		return prepareInternetRangeLocked(root, base, previous, position, round, configs[index])
	}
	accept := func(index int, value InternetRangeProposal, round ControlRound, promises []InternetRangePromise) (InternetRangeVote, error) {
		root := authority[index].root
		lock, err := lockAuthority(context.Background(), root)
		if err != nil {
			return InternetRangeVote{}, err
		}
		defer lock.Close()
		return acceptInternetRangeLocked(root, base, previous, value, round, promises, configs[index])
	}
	first := ControlRound{Counter: 1, ProposerControlID: fixture.members[0].ControlID}
	promises := make([]InternetRangePromise, 2)
	firstVotes := make([]InternetRangeVote, len(promises))
	for index := range promises {
		var err error
		promises[index], err = prepare(index, first)
		if err != nil {
			t.Fatal(err)
		}
	}
	for index := range firstVotes {
		var err error
		firstVotes[index], err = accept(index, proposal, first, promises)
		if err != nil {
			t.Fatal(err)
		}
	}
	scratch := filepath.Join(authority[1].root, "internet-range-ballots", strings.TrimPrefix(fixture.configID, "sha256:"), "1", "votes", ".material-interrupted")
	if err := os.WriteFile(scratch, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	authority[1], err = OpenAuthority(authority[1].root)
	if err != nil {
		t.Fatal(err)
	}
	oldPromise, err := prepare(1, first)
	if err != nil || !reflect.DeepEqual(oldPromise, promises[1]) {
		t.Fatal("same-round replay changed the protected original promise", err)
	}
	oldVote, err := accept(1, proposal, first, promises)
	if err != nil || oldVote != firstVotes[1] {
		t.Fatal("lost answer did not return the original durable acceptance", err)
	}
	if _, err := accept(1, other, first, promises); err == nil {
		t.Fatal("a durable vote was replaced by another same-round proposal")
	}
	second := ControlRound{Counter: 2, ProposerControlID: fixture.members[2].ControlID}
	for index := range promises {
		promises[index], err = prepare(index+1, second)
		if err != nil {
			t.Fatal(err)
		}
	}
	if prior := promises[0].Body.Accepted; prior == nil || *prior != oldVote {
		t.Fatal("higher round failed to recover the persisted lowest surviving vote")
	}
	if _, err := accept(2, other, second, promises); err == nil {
		t.Fatal("new majority could vote for a different proposal after the proposer was lost")
	}
	certificate := InternetRangeCertificate{Proposal: proposal, Round: second, Votes: make([]InternetRangeVote, 2)}
	for index := range certificate.Votes {
		certificate.Votes[index], err = accept(index+1, proposal, second, promises)
		if err != nil {
			t.Fatal(err)
		}
	}
	confirmed, err := VerifyInternetRangeCertificate(base, previous, certificate)
	if err != nil || confirmed.Digest != oldVote.Body.ProposalDigest {
		t.Fatal("recovered certificate did not confirm the original proposal", err)
	}
	if _, err := prepare(1, first); !errors.Is(err, errControlRoundSuperseded) {
		t.Fatal("replayed old prepare escaped the durable higher promise", err)
	}
}

func TestInternetRangeMajorityBindsPositionRoundAndProposal(t *testing.T) {
	fixture := newMaterialFixtureWithMembers(t, "a", "b", "c")
	base := fixture.genesis.Payload.(Genesis).ControlConfig
	previous := EmptyInternetRangeFrontier()
	position := InternetRangePosition{
		NetworkID: base.NetworkID, ControlConfigID: fixture.configID,
		Sequence: 1, PreviousDigest: previous.Digest,
	}
	proposal := InternetRangeProposal{
		Schema: 3, Position: position, RequestID: "demo-claim", ChangesDigest: endpointByteDigest([]byte("demo-changes")),
		Services: []InternetRangeServiceChange{
			{ServiceID: "demo-service", ReviewedMaterialIDs: []string{}, AfterDigest: endpointByteDigest([]byte("demo-scope"))},
		},
	}
	digest, err := proposal.Digest()
	if err != nil {
		t.Fatal(err)
	}
	round := ControlRound{Counter: 1, ProposerControlID: fixture.members[0].ControlID}
	a := signRangeTestVote(t, fixture, 0, position, round, digest)
	b := signRangeTestVote(t, fixture, 1, position, round, digest)
	c := signRangeTestVote(t, fixture, 2, position, round, digest)
	first := InternetRangeCertificate{Proposal: proposal, Round: round, Votes: []InternetRangeVote{a, b}}
	second := InternetRangeCertificate{Proposal: proposal, Round: round, Votes: []InternetRangeVote{b, c}}
	firstPoint, err := VerifyInternetRangeCertificate(base, previous, first)
	if err != nil || firstPoint.Sequence != 1 || firstPoint.Digest != digest {
		t.Fatal("valid two-member certificate failed", err)
	}
	secondPoint, err := VerifyInternetRangeCertificate(base, previous, second)
	if err != nil || secondPoint != firstPoint {
		t.Fatal("valid alternate voter subset changed the authenticated position", err)
	}
	for name, votes := range map[string][]InternetRangeVote{
		"minority":       {a},
		"duplicate":      {a, a},
		"mixed round":    {a, signRangeTestVote(t, fixture, 1, position, ControlRound{Counter: 2, ProposerControlID: round.ProposerControlID}, digest)},
		"mixed proposal": {a, signRangeTestVote(t, fixture, 1, position, round, endpointByteDigest([]byte("demo-different")))},
	} {
		invalid := first
		invalid.Votes = votes
		if _, err := VerifyInternetRangeCertificate(base, previous, invalid); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if _, err := VerifyInternetRangeCertificate(base, firstPoint, first); err == nil {
		t.Fatal("accepted a replay at a new position")
	}
	forged := first
	forged.Votes = slices.Clone(first.Votes)
	forged.Votes[1].Signature = a.Signature
	if _, err := VerifyInternetRangeCertificate(base, previous, forged); err == nil {
		t.Fatal("voter's signature was not bound to their identity")
	}
	body, err := CanonicalEncode(first)
	if err != nil {
		t.Fatal(err)
	}
	var decoded InternetRangeCertificate
	if err := DecodeCanonical(body, &decoded, ContractDecodeLimits{MaxBytes: 8192, MaxDepth: 16, MaxItems: 128}); err != nil {
		t.Fatal("range certificate did not round trip", err)
	}
}

func TestInternetRangePrepareRecoveryInheritsHighestAccepted(t *testing.T) {
	fixture := newMaterialFixtureWithMembers(t, "a", "b", "c")
	base := fixture.genesis.Payload.(Genesis).ControlConfig
	position := InternetRangePosition{
		NetworkID: base.NetworkID, ControlConfigID: fixture.configID,
		Sequence: 1, PreviousDigest: EmptyInternetRangeFrontier().Digest,
	}
	first := ControlRound{Counter: 1, ProposerControlID: fixture.members[0].ControlID}
	second := ControlRound{Counter: 2, ProposerControlID: fixture.members[1].ControlID}
	recovery := ControlRound{Counter: 3, ProposerControlID: fixture.members[2].ControlID}
	digest := endpointByteDigest([]byte("demo-selected"))
	a := signRangeTestVote(t, fixture, 0, position, first, endpointByteDigest([]byte("demo-lower")))
	b := signRangeTestVote(t, fixture, 1, position, second, digest)
	promiseA := signRangeTestPromise(t, fixture, 0, position, recovery, &a)
	promiseB := signRangeTestPromise(t, fixture, 1, position, recovery, &b)
	promiseC := signRangeTestPromise(t, fixture, 2, position, recovery, nil)
	for _, promises := range [][]InternetRangePromise{{promiseB, promiseC}, {promiseB, promiseA}, {promiseA, promiseB, promiseC}} {
		selected, err := SelectInternetRangeProposal(base, position, recovery, promises)
		if selected != digest || err != nil {
			t.Fatal("recovery did not inherit the highest accepted proposal", err)
		}
	}
	if _, err := SelectInternetRangeProposal(base, position, recovery, []InternetRangePromise{promiseB}); err == nil {
		t.Fatal("minority response formed a prepare quorum")
	}
	equivocation := signRangeTestVote(t, fixture, 0, position, second, a.Body.ProposalDigest)
	promiseA = signRangeTestPromise(t, fixture, 0, position, recovery, &equivocation)
	if _, err := SelectInternetRangeProposal(base, position, recovery, []InternetRangePromise{promiseA, promiseB}); err == nil {
		t.Fatal("same-round different proposal was accepted")
	}
}

func signRangeTestVote(t *testing.T, fixture materialFixture, voter int, position InternetRangePosition, round ControlRound, digest string) InternetRangeVote {
	t.Helper()
	body := InternetRangeVoteBody{Schema: 3, Position: position, Round: round, ProposalDigest: digest, VoterControlID: fixture.members[voter].ControlID}
	signature, err := signControlValue(internetRangeVoteDomain, body, fixture.keys[voter])
	if err != nil {
		t.Fatal(err)
	}
	return InternetRangeVote{Body: body, Signature: signature}
}

func signRangeTestPromise(t *testing.T, fixture materialFixture, voter int, position InternetRangePosition, round ControlRound, accepted *InternetRangeVote) InternetRangePromise {
	t.Helper()
	body := InternetRangePromiseBody{Schema: 3, Position: position, Round: round, ResponderControlID: fixture.members[voter].ControlID, Accepted: accepted}
	signature, err := signControlValue(internetRangePromiseDomain, body, fixture.keys[voter])
	if err != nil {
		t.Fatal(err)
	}
	return InternetRangePromise{Body: body, Signature: signature}
}
