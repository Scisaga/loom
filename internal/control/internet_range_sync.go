package control

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

func (runtime *Runtime) reconcileInternetRanges(ctx context.Context, member Member, remote InternetRangeFrontier) error {
	if err := remote.Validate(); err != nil {
		return err
	}
	for {
		authority := runtime.Authority
		authority.mu.RLock()
		local := authority.internetRanges.frontier
		if local.Sequence >= remote.Sequence {
			digest, err := authority.rangeDigestAtLocked(remote.Sequence)
			authority.mu.RUnlock()
			if err != nil || digest != remote.Digest {
				return errors.New("peer range history diverges from the confirmed local prefix")
			}
			return nil
		}
		authority.mu.RUnlock()
		path := fmt.Sprintf("/internal/ranges/confirmed/%d", local.Sequence+1)
		confirmation, err := rangePeerRequest[InternetRangeCommitOriginal](ctx, runtime, member, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		proposal := confirmation.Certificate.Proposal
		if proposal.Position.Sequence != local.Sequence+1 {
			return errors.New("peer did not return the exact next confirmed range")
		}
		if err := runtime.fetchRangeReview(ctx, member, proposal); err != nil {
			return err
		}
		if _, err := authority.confirmInternetRange(ctx, confirmation); err != nil {
			return err
		}
	}
}

func (a *Authority) rangeDigestAtLocked(sequence U64) (string, error) {
	if sequence == 0 {
		return EmptyInternetRangeFrontier().Digest, nil
	}
	if sequence > a.internetRanges.frontier.Sequence || a.blocked != nil {
		return "", errors.New("range position is unavailable")
	}
	return a.internetRanges.proof[sequence-1].Proposal.Digest()
}

func (a *Authority) rangeConfirmationAt(sequence U64) (InternetRangeCommitOriginal, error) {
	a.mu.RLock()
	if sequence == 0 || sequence > a.internetRanges.frontier.Sequence || a.blocked != nil {
		a.mu.RUnlock()
		return InternetRangeCommitOriginal{}, errors.New("range position is unavailable")
	}
	certificate := a.internetRanges.proof[sequence-1]
	a.mu.RUnlock()
	digest, err := certificate.Proposal.Digest()
	if err != nil {
		return InternetRangeCommitOriginal{}, err
	}
	value, err := a.rangeOriginals(digest)
	original := InternetRangeCommitOriginal{Submission: value, Certificate: certificate}
	if err == nil {
		a.attachNodeService(&original)
	}
	return original, err
}

// Live delivery and catch-up carry exactly the same signed bytes. The
// ordinary log remains sufficient to reconstruct this disposable pairing.
func (a *Authority) attachNodeService(original *InternetRangeCommitOriginal) {
	proposal := original.Certificate.Proposal
	if len(proposal.Ownership) != 1 || proposal.Ownership[0].Kind != "node_service" || len(proposal.Ownership[0].After) == 0 {
		return
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for i := len(a.materials) - 1; i >= 0; i-- {
		fact := a.materials[i]
		if matchesNodeService(proposal, fact) {
			if body, _, err := EncodeMaterial(fact); err == nil {
				original.NodeServiceMaterial = base64.RawURLEncoding.EncodeToString(body)
			}
			return
		}
	}
}

func (runtime *Runtime) fetchRangeReview(ctx context.Context, member Member, proposal InternetRangeProposal) error {
	seen := map[string]bool{}
	for _, change := range proposal.Services {
		for _, id := range change.ReviewedMaterialIDs {
			if err := runtime.fetchRangeAncestor(ctx, member, id, seen); err != nil {
				return err
			}
		}
	}
	return nil
}

func (runtime *Runtime) pushInternetRanges(ctx context.Context, member Member, facts []FactFrontier, remote, through InternetRangeFrontier, tables map[string]bool) error {
	if remote.Sequence >= through.Sequence {
		return nil
	}
	a := runtime.Authority
	a.mu.RLock()
	digest, err := a.rangeDigestAtLocked(remote.Sequence)
	a.mu.RUnlock()
	if err != nil || digest != remote.Digest {
		return errors.New("peer range history diverges from the published prefix")
	}
	for sequence := remote.Sequence + 1; sequence <= through.Sequence; sequence++ {
		confirmation, err := a.rangeConfirmationAt(sequence)
		if err != nil {
			return err
		}
		proposal := confirmation.Certificate.Proposal
		var dependencies []string
		a.mu.RLock()
		for _, change := range proposal.Services {
			for _, id := range change.ReviewedMaterialIDs {
				if _, derived := a.internetRanges.metadata[id]; !derived {
					dependencies = append(dependencies, id)
				}
			}
		}
		a.mu.RUnlock()
		if err := runtime.pushMaterialIDs(ctx, member, facts, tables, dependencies); err != nil {
			return err
		}
		accepted, err := rangePeerRequest[InternetRangeCertificate](ctx, runtime, member, http.MethodPost, "/internal/ranges/confirm", confirmation)
		actual, _ := accepted.Proposal.Digest()
		expected, _ := proposal.Digest()
		if err != nil {
			return err
		}
		if actual != expected {
			return errors.New("peer did not accept the exact confirmed range")
		}
	}
	return nil
}

func (runtime *Runtime) fetchRangeAncestor(ctx context.Context, member Member, id string, seen map[string]bool) error {
	a := runtime.Authority
	a.mu.RLock()
	_, derived := a.internetRanges.metadata[id]
	known := derived || a.projectionGraph != nil && a.projectionGraph.checked[id] && a.projectionGraph.failures[id] == nil
	a.mu.RUnlock()
	if known || seen[id] {
		return nil
	}
	if ValidateDigest(id) != nil || len(seen) >= 1<<16 {
		return errors.New("range review exceeds bounded original dependencies")
	}
	seen[id] = true
	body, err := a.Material(id)
	if err != nil {
		body, err = runtime.peerBody(ctx, member, http.MethodGet, "/internal/materials/"+strings.TrimPrefix(id, "sha256:"), nil)
		if err != nil {
			return err
		}
	}
	material, actual, err := EncodeMaterialFromBytes(body)
	if err != nil || actual != id {
		return errors.New("range review dependency differs from its original digest")
	}
	if material.Operation == "genesis" {
		return nil
	}
	parents := append([]string{}, material.Dependencies...)
	if material.Sequence > 1 {
		parents = append(parents, material.PreviousMaterialID)
	}
	for _, parent := range parents {
		if err := runtime.fetchRangeAncestor(ctx, member, parent, seen); err != nil {
			return err
		}
	}
	_, err = a.PutMaterial(body)
	return err
}
