package control

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The caller holds the Authority lock and supplies its authenticated current
// member table and range predecessor. These files are original ballot
// evidence. Current promise and accepted value are recovered by reading them.
type internetRangeBallots struct {
	position   InternetRangePosition
	member     Member
	base       ControlConfig
	promiseDir string
	voteDir    string
	promises   []InternetRangePromise
	votes      []InternetRangeVote
}

func readInternetRangeBallots(root string, base ControlConfig, previous InternetRangeFrontier,
	position InternetRangePosition, round ControlRound, local NodeConfig,
) (internetRangeBallots, error) {
	if previous.Validate() != nil || position.Sequence != previous.Sequence+1 || position.PreviousDigest != previous.Digest {
		return internetRangeBallots{}, errors.New("range ballot does not extend the current confirmed position")
	}
	if err := verifyInternetRangeRound(base, position, round); err != nil {
		return internetRangeBallots{}, err
	}
	member, err := activeLocalMember(local, base)
	if err != nil {
		return internetRangeBallots{}, err
	}
	table := strings.TrimPrefix(position.ControlConfigID, "sha256:")
	slot := strconv.FormatUint(uint64(position.Sequence), 10)
	promiseDir, err := protectedMemberDirectory(root, "internet-range-ballots", table, slot, "promises")
	if err != nil {
		return internetRangeBallots{}, err
	}
	voteDir, err := protectedMemberDirectory(root, "internet-range-ballots", table, slot, "votes")
	if err != nil {
		return internetRangeBallots{}, err
	}
	ballots := internetRangeBallots{position: position, base: base, member: member, promiseDir: promiseDir, voteDir: voteDir}
	if err := ballots.read(); err != nil {
		return internetRangeBallots{}, err
	}
	return ballots, nil
}

func (ballots *internetRangeBallots) read() error {
	limits := ContractDecodeLimits{MaxBytes: 8192, MaxDepth: 16, MaxItems: 128}
	for _, directory := range []string{ballots.promiseDir, ballots.voteDir} {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			// A writer interrupted before atomic publication can leave its
			// scratch file. Only final round names carry ballot evidence.
			if strings.HasPrefix(entry.Name(), ".material-") {
				continue
			}
			body, err := readProtectedControlFile(filepath.Join(directory, entry.Name()))
			if err != nil {
				return err
			}
			if directory == ballots.promiseDir {
				var promise InternetRangePromise
				if err := DecodeCanonical(body, &promise, limits); err != nil {
					return err
				}
				p := promise.Body
				if p.Position != ballots.position || p.ResponderControlID != ballots.member.ControlID ||
					entry.Name() != controlRoundFile(p.Round) || verifyInternetRangeRound(ballots.base, p.Position, p.Round) != nil {
					return errors.New("persisted range promise has another position or identity")
				}
				if err := verifyContractSignature(internetRangePromiseDomain, p, promise.Signature, ballots.member.PublicKey); err != nil {
					return err
				}
				ballots.promises = append(ballots.promises, promise)
			} else {
				var vote InternetRangeVote
				if err := DecodeCanonical(body, &vote, limits); err != nil {
					return err
				}
				if vote.Body.Position != ballots.position || vote.Body.VoterControlID != ballots.member.ControlID ||
					entry.Name() != controlRoundFile(vote.Body.Round) {
					return errors.New("persisted range vote has another position or identity")
				}
				if err := verifyInternetRangeVote(ballots.base, vote); err != nil {
					return err
				}
				ballots.votes = append(ballots.votes, vote)
			}
		}
	}
	slices.SortFunc(ballots.promises, func(a, b InternetRangePromise) int {
		return compareControlRound(a.Body.Round, b.Body.Round)
	})
	slices.SortFunc(ballots.votes, func(a, b InternetRangeVote) int {
		return compareControlRound(a.Body.Round, b.Body.Round)
	})
	var accepted *InternetRangeVote
	nextVote := 0
	for _, promise := range ballots.promises {
		p := promise.Body
		if (p.Accepted == nil) != (accepted == nil) || accepted != nil && *p.Accepted != *accepted {
			return errors.New("range promise and persisted acceptances do not agree")
		}
		if nextVote < len(ballots.votes) && ballots.votes[nextVote].Body.Round == p.Round {
			accepted = &ballots.votes[nextVote]
			nextVote++
		}
	}
	if nextVote != len(ballots.votes) {
		return errors.New("persisted range vote has no durable promise")
	}
	return nil
}

func prepareInternetRangeLocked(root string, base ControlConfig, previous InternetRangeFrontier,
	position InternetRangePosition, round ControlRound, local NodeConfig,
) (InternetRangePromise, error) {
	ballots, err := readInternetRangeBallots(root, base, previous, position, round, local)
	if err != nil {
		return InternetRangePromise{}, err
	}
	return ballots.prepare(round, local)
}

func (ballots *internetRangeBallots) prepare(round ControlRound, local NodeConfig) (InternetRangePromise, error) {
	if count := len(ballots.promises); count != 0 {
		last := ballots.promises[count-1]
		switch compareControlRound(round, last.Body.Round) {
		case -1:
			return InternetRangePromise{}, errControlRoundSuperseded
		case 0:
			return last, nil
		}
	}
	body := InternetRangePromiseBody{Schema: 3, Position: ballots.position, Round: round, ResponderControlID: ballots.member.ControlID}
	if count := len(ballots.votes); count != 0 {
		body.Accepted = &ballots.votes[count-1]
	}
	key, err := local.PrivateKey()
	if err != nil {
		return InternetRangePromise{}, err
	}
	signature, err := signControlValue(internetRangePromiseDomain, body, key)
	if err != nil {
		return InternetRangePromise{}, err
	}
	promise := InternetRangePromise{Body: body, Signature: signature}
	if err := verifyContractSignature(internetRangePromiseDomain, body, signature, ballots.member.PublicKey); err != nil {
		return InternetRangePromise{}, err
	}
	encoded, err := CanonicalEncode(promise)
	if err != nil {
		return InternetRangePromise{}, err
	}
	if err := putControlBytes(filepath.Join(ballots.promiseDir, controlRoundFile(round)), encoded); err != nil {
		return InternetRangePromise{}, err
	}
	return promise, nil
}

// acceptInternetRangeLocked is called only for a proposal whose complete edit
// and dependencies have already been verified against the predecessor.
func acceptInternetRangeLocked(root string, base ControlConfig, previous InternetRangeFrontier,
	proposal InternetRangeProposal, round ControlRound, promises []InternetRangePromise, local NodeConfig,
) (InternetRangeVote, error) {
	digest, err := proposal.Digest()
	if err != nil {
		return InternetRangeVote{}, err
	}
	inherited, err := SelectInternetRangeProposal(base, proposal.Position, round, promises)
	if err != nil {
		return InternetRangeVote{}, err
	}
	if inherited != "" && inherited != digest {
		return InternetRangeVote{}, errors.New("range vote must inherit the highest accepted proposal")
	}
	ballots, err := readInternetRangeBallots(root, base, previous, proposal.Position, round, local)
	if err != nil {
		return InternetRangeVote{}, err
	}
	if _, err := ballots.prepare(round, local); err != nil {
		return InternetRangeVote{}, err
	}
	if count := len(ballots.votes); count != 0 && ballots.votes[count-1].Body.Round == round {
		vote := ballots.votes[count-1]
		if vote.Body.ProposalDigest != digest {
			return InternetRangeVote{}, errors.New("range member already accepted another proposal in this round")
		}
		return vote, nil
	}
	key, err := local.PrivateKey()
	if err != nil {
		return InternetRangeVote{}, err
	}
	body := InternetRangeVoteBody{Schema: 3, Position: proposal.Position, Round: round, ProposalDigest: digest, VoterControlID: ballots.member.ControlID}
	signature, err := signControlValue(internetRangeVoteDomain, body, key)
	if err != nil {
		return InternetRangeVote{}, err
	}
	vote := InternetRangeVote{Body: body, Signature: signature}
	if err := verifyInternetRangeVote(base, vote); err != nil {
		return InternetRangeVote{}, err
	}
	encoded, err := CanonicalEncode(vote)
	if err != nil {
		return InternetRangeVote{}, err
	}
	if err := putControlBytes(filepath.Join(ballots.voteDir, controlRoundFile(round)), encoded); err != nil {
		return InternetRangeVote{}, err
	}
	return vote, nil
}
