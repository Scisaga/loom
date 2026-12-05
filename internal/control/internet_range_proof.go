package control

import "errors"

const internetRangeProposalDomain = "loom-internet-range-proposal-v3\x00"
const internetRangeVoteDomain = "loom-internet-range-vote-v3\x00"
const internetRangePromiseDomain = "loom-internet-range-promise-v3\x00"

var emptyInternetRangeDigest = endpointByteDigest([]byte("loom-empty-internet-range-v3\x00"))
var emptyInternetRangeManifestDigest = endpointByteDigest([]byte(internetRangeDigestDomain + `{"rules":[],"schema":3}`))

type InternetRangeFrontier struct {
	Sequence U64    `json:"sequence"`
	Digest   string `json:"digest"`
}

func EmptyInternetRangeFrontier() InternetRangeFrontier {
	return InternetRangeFrontier{Digest: emptyInternetRangeDigest}
}

func (frontier InternetRangeFrontier) Validate() error {
	if ValidateDigest(frontier.Digest) != nil || (frontier.Sequence == 0) != (frontier.Digest == emptyInternetRangeDigest) {
		return errors.New("invalid Internet range frontier")
	}
	return nil
}

type InternetRangePosition struct {
	NetworkID       string `json:"network_id"`
	ControlConfigID string `json:"control_config_id"`
	Sequence        U64    `json:"sequence"`
	PreviousDigest  string `json:"previous_digest"`
}

func (position InternetRangePosition) Validate() error {
	if ValidateID(position.NetworkID) != nil || ValidateDigest(position.ControlConfigID) != nil ||
		position.Sequence == 0 || ValidateDigest(position.PreviousDigest) != nil ||
		(position.Sequence == 1) != (position.PreviousDigest == emptyInternetRangeDigest) {
		return errors.New("invalid Internet range position")
	}
	return nil
}

type InternetRangeServiceChange struct {
	ServiceID           string   `json:"service_id"`
	ReviewedMaterialIDs []string `json:"reviewed_material_ids"`
	BeforeDigest        string   `json:"before_digest,omitempty"`
	AfterDigest         string   `json:"after_digest,omitempty"`
}

func (change InternetRangeServiceChange) Validate() error {
	if ValidateID(change.ServiceID) != nil || validateDigests(change.ReviewedMaterialIDs) != nil ||
		change.BeforeDigest != "" && ValidateDigest(change.BeforeDigest) != nil ||
		change.AfterDigest != "" && ValidateDigest(change.AfterDigest) != nil ||
		change.BeforeDigest == "" && change.AfterDigest == "" {
		return errors.New("invalid Internet range Service change")
	}
	return nil
}

type InternetRangeProposal struct {
	Schema        int                          `json:"schema"`
	Position      InternetRangePosition        `json:"position"`
	RequestID     string                       `json:"request_id"`
	ChangesDigest string                       `json:"changes_digest"`
	Services      []InternetRangeServiceChange `json:"services"`
	Ownership     []ScopeOwnershipEdit         `json:"ownership,omitempty"`
}

func (proposal InternetRangeProposal) Validate() error {
	if proposal.Schema != 3 || proposal.Position.Validate() != nil || ValidateID(proposal.RequestID) != nil ||
		ValidateDigest(proposal.ChangesDigest) != nil || proposal.Services == nil {
		return errors.New("invalid Internet range proposal")
	}
	// The full ownership edits are small. Include them in the proposal so a
	// device can verify the allocation from the certificate it already receives.
	if len(proposal.Services) == 0 {
		edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{}, Ownership: proposal.Ownership}
		digest, err := edits.Digest()
		if err != nil || digest != proposal.ChangesDigest {
			return errors.New("invalid scope ownership proposal")
		}
		return nil
	}
	if proposal.Ownership != nil {
		return errors.New("Internet range proposal cannot include node or DNS ownership")
	}
	var changesRange bool
	for i, change := range proposal.Services {
		if change.Validate() != nil || i > 0 && proposal.Services[i-1].ServiceID >= change.ServiceID {
			return errors.New("proposed Internet range changes must be valid and uniquely sorted")
		}
		before, after := change.BeforeDigest, change.AfterDigest
		if before == "" {
			before = emptyInternetRangeManifestDigest
		}
		if after == "" {
			after = emptyInternetRangeManifestDigest
		}
		changesRange = changesRange || before != after
	}
	if !changesRange {
		return errors.New("range proposal must change the confirmed range")
	}
	return nil
}

func (proposal InternetRangeProposal) Digest() (string, error) {
	return digestContractValue(internetRangeProposalDomain, proposal)
}

type InternetRangeVoteBody struct {
	Schema         int                   `json:"schema"`
	Position       InternetRangePosition `json:"position"`
	Round          ControlRound          `json:"round"`
	ProposalDigest string                `json:"proposal_digest"`
	VoterControlID string                `json:"voter_control_id"`
}

func (body InternetRangeVoteBody) Validate() error {
	if body.Schema != 3 || body.Position.Validate() != nil || body.Round.Validate() != nil ||
		ValidateDigest(body.ProposalDigest) != nil || ValidateID(body.VoterControlID) != nil {
		return errors.New("invalid Internet range vote body")
	}
	return nil
}

type InternetRangeVote struct {
	Body      InternetRangeVoteBody `json:"body"`
	Signature string                `json:"signature"`
}

func (vote InternetRangeVote) Validate() error {
	if vote.Body.Validate() != nil || validateControlSignature(vote.Signature) != nil {
		return errors.New("invalid Internet range vote")
	}
	return nil
}

type InternetRangePromiseBody struct {
	Schema             int                   `json:"schema"`
	Position           InternetRangePosition `json:"position"`
	Round              ControlRound          `json:"round"`
	ResponderControlID string                `json:"responder_control_id"`
	Accepted           *InternetRangeVote    `json:"accepted,omitempty"`
}

func (body InternetRangePromiseBody) Validate() error {
	if body.Schema != 3 || body.Position.Validate() != nil || body.Round.Validate() != nil ||
		ValidateID(body.ResponderControlID) != nil {
		return errors.New("invalid Internet range promise body")
	}
	if body.Accepted != nil {
		vote := body.Accepted
		if vote.Validate() != nil || vote.Body.Position != body.Position || vote.Body.VoterControlID != body.ResponderControlID ||
			compareControlRound(vote.Body.Round, body.Round) >= 0 {
			return errors.New("promise has an invalid previously accepted range vote")
		}
	}
	return nil
}

type InternetRangePromise struct {
	Body      InternetRangePromiseBody `json:"body"`
	Signature string                   `json:"signature"`
}

func (promise InternetRangePromise) Validate() error {
	if promise.Body.Validate() != nil || validateControlSignature(promise.Signature) != nil {
		return errors.New("invalid Internet range promise")
	}
	return nil
}

type InternetRangeCertificate struct {
	Proposal InternetRangeProposal `json:"proposal"`
	Round    ControlRound          `json:"round"`
	Votes    []InternetRangeVote   `json:"votes"`
}

func (certificate InternetRangeCertificate) Validate() error {
	digest, err := certificate.Proposal.Digest()
	if err != nil || certificate.Round.Validate() != nil || len(certificate.Votes) == 0 {
		return errors.New("invalid Internet range certificate")
	}
	for i, vote := range certificate.Votes {
		if vote.Validate() != nil || vote.Body.Position != certificate.Proposal.Position ||
			vote.Body.Round != certificate.Round || vote.Body.ProposalDigest != digest ||
			i > 0 && certificate.Votes[i-1].Body.VoterControlID >= vote.Body.VoterControlID {
			return errors.New("range certificate votes must bind the same proposal and round")
		}
	}
	return nil
}

func verifyInternetRangeRound(base ControlConfig, position InternetRangePosition, round ControlRound) error {
	digest, err := ConfigID(base)
	if err != nil || position.Validate() != nil || position.NetworkID != base.NetworkID || position.ControlConfigID != digest ||
		round.Validate() != nil {
		return errors.New("range round does not belong to the authenticated member table")
	}
	if _, ok := proofMember(base, round.ProposerControlID); !ok {
		return errors.New("range proposer is not a member")
	}
	return nil
}

func verifyInternetRangeVote(base ControlConfig, vote InternetRangeVote) error {
	member, ok := proofMember(base, vote.Body.VoterControlID)
	if !ok {
		return errors.New("range voter is not a member")
	}
	if _, ok := proofMember(base, vote.Body.Round.ProposerControlID); !ok {
		return errors.New("range vote has an unknown proposer")
	}
	return verifyContractSignature(internetRangeVoteDomain, vote.Body, vote.Signature, member.PublicKey)
}

// VerifyInternetRangeCertificate verifies the majority and authenticated
// predecessor. The caller also needs the referenced edit and manifest bytes
// before projecting the new range into executable configuration.
func VerifyInternetRangeCertificate(base ControlConfig, previous InternetRangeFrontier, certificate InternetRangeCertificate) (InternetRangeFrontier, error) {
	position := certificate.Proposal.Position
	if previous.Validate() != nil || position.Sequence != previous.Sequence+1 || position.PreviousDigest != previous.Digest ||
		certificate.Validate() != nil {
		return InternetRangeFrontier{}, errors.New("range certificate does not extend the authenticated position")
	}
	if err := verifyInternetRangeRound(base, position, certificate.Round); err != nil {
		return InternetRangeFrontier{}, err
	}
	if len(certificate.Votes) < len(base.Members)/2+1 || len(certificate.Votes) > len(base.Members) {
		return InternetRangeFrontier{}, errors.New("range certificate does not have a majority")
	}
	for _, vote := range certificate.Votes {
		if err := verifyInternetRangeVote(base, vote); err != nil {
			return InternetRangeFrontier{}, err
		}
	}
	return InternetRangeFrontier{Sequence: position.Sequence, Digest: certificate.Votes[0].Body.ProposalDigest}, nil
}

// SelectInternetRangeProposal validates a prepare quorum and returns the
// proposal digest that the next round must inherit. An empty result permits
// a new proposal at this position.
func SelectInternetRangeProposal(base ControlConfig, position InternetRangePosition, round ControlRound, promises []InternetRangePromise) (string, error) {
	if err := verifyInternetRangeRound(base, position, round); err != nil {
		return "", err
	}
	if len(promises) < len(base.Members)/2+1 || len(promises) > len(base.Members) {
		return "", errors.New("range promises do not have a majority")
	}
	responders := make(map[string]bool)
	proposals := make(map[ControlRound]string)
	var highest *InternetRangeVote
	for _, promise := range promises {
		body := promise.Body
		member, ok := proofMember(base, body.ResponderControlID)
		if !ok || responders[body.ResponderControlID] || body.Position != position || body.Round != round || promise.Validate() != nil {
			return "", errors.New("range promises must have distinct voters in the same position and round")
		}
		if err := verifyContractSignature(internetRangePromiseDomain, body, promise.Signature, member.PublicKey); err != nil {
			return "", err
		}
		responders[body.ResponderControlID] = true
		vote := body.Accepted
		if vote == nil {
			continue
		}
		if err := verifyInternetRangeVote(base, *vote); err != nil {
			return "", err
		}
		if seen := proposals[vote.Body.Round]; seen != "" && seen != vote.Body.ProposalDigest {
			return "", errors.New("conflicting range proposals were accepted in the same round")
		}
		proposals[vote.Body.Round] = vote.Body.ProposalDigest
		if highest == nil || compareControlRound(vote.Body.Round, highest.Body.Round) > 0 {
			highest = vote
		}
	}
	if highest == nil {
		return "", nil
	}
	return highest.Body.ProposalDigest, nil
}
