package control

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"loom/protocol"
)

type internetRangePresetRequest struct {
	RequestID string   `json:"request_id"`
	Digest    string   `json:"digest"`
	Reviewed  []string `json:"reviewed_material_ids"`
	Revision  string   `json:"revision"`
	Review    string   `json:"review,omitempty"`
	Offset    int      `json:"offset,omitempty"`
	Confirm   bool     `json:"confirm,omitempty"`
}

func (request internetRangePresetRequest) Validate() error {
	commit, err := hex.DecodeString(request.Revision)
	if ValidateID(request.RequestID) != nil || ValidateDigest(request.Digest) != nil || validateDigests(request.Reviewed) != nil ||
		err != nil || len(commit) != 20 || hex.EncodeToString(commit) != request.Revision || request.Offset < 0 ||
		request.Review != "" && ValidateDigest(request.Review) != nil ||
		(request.Confirm || request.Offset > 0) && request.Review == "" || request.Confirm && request.Offset != 0 {
		return errors.New("invalid preset review request")
	}
	return nil
}

type internetRangePresetConflict struct {
	Rule           protocol.InternetRule `json:"rule"`
	OwnerServiceID string                `json:"owner_service_id"`
}

type internetRangePresetReview struct {
	PreviousRevision string                        `json:"previous_revision"`
	Preset           InternetRangePreset           `json:"preset"`
	Review           string                        `json:"review"`
	Additions        int                           `json:"additions"`
	Removals         int                           `json:"removals"`
	ManualAdditions  int                           `json:"manual_additions"`
	ManualRemovals   int                           `json:"manual_removals"`
	ClearsProbeURLs  bool                          `json:"clears_probe_urls,omitempty"`
	Incompatible     []string                      `json:"incompatible_policy_ids"`
	Conflicts        []internetRangePresetConflict `json:"conflicts"`
	ConflictCount    int                           `json:"conflict_count"`
	Next             int                           `json:"next,omitempty"`
}

func (server *Server) serviceRangePreset(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); !localAdmin(r) && origin != "" && origin != "https://"+r.Host {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	var request internetRangePresetRequest
	if !readDeviceJSON(w, r, &request) {
		return
	}
	serviceID := r.PathValue("service")
	if ValidateID(serviceID) != nil || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	authority := server.Runtime.Authority
	if request.Confirm {
		if cert, found, err := authority.confirmedPresetReview(serviceID, request); found || err != nil {
			if err != nil {
				writeRangeError(w, err)
			} else {
				writeCanonical(w, http.StatusOK, cert)
			}
			return
		}
	}
	value, err := authority.rangeAdminView(serviceID)
	if err != nil || value.definition.Preset == nil {
		http.NotFound(w, r)
		return
	}
	if request.Digest != value.ref.Digest || !slices.Equal(request.Reviewed, value.target.MaterialIDs) {
		http.Error(w, "reviewed Service metadata or range changed", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	fetch := server.presetSource
	if fetch == nil {
		fetch = fetchMetaCubeXRangeSource
	}
	review, submission, err := prepareInternetRangePresetReview(ctx, value, request, fetch)
	if err != nil {
		writeRangeError(w, err)
		return
	}
	if !request.Confirm {
		writeCanonical(w, http.StatusOK, review)
		return
	}
	if review.ConflictCount != 0 || len(review.Incompatible) != 0 || review.Additions+review.Removals == 0 {
		http.Error(w, "preset review has no confirmable range change", http.StatusConflict)
		return
	}
	if encoded, err := CanonicalEncode(submission); err != nil || len(encoded) > controlHTTPBodyLimit {
		writeRangeError(w, errors.New("preset originals and edits exceed the maximum control operation size"))
		return
	}
	certificate, err := server.Runtime.ChangeInternetRange(r.Context(), submission, server.now())
	if err != nil {
		writeRangeError(w, err)
		return
	}
	writeCanonical(w, http.StatusOK, certificate)
}

func (a *Authority) confirmedPresetReview(serviceID string, request internetRangePresetRequest) (InternetRangeCertificate, bool, error) {
	certificate, found := a.rangeCertificateForRequest(request.RequestID)
	if !found {
		return InternetRangeCertificate{}, false, nil
	}
	proposal := certificate.Proposal
	mismatch := errors.New("request identity already names another reviewed change")
	if len(proposal.Services) != 1 {
		return InternetRangeCertificate{}, true, mismatch
	}
	previous := proposal.Services[0]
	digest, err := presetReviewDigest(proposal, []internetRangePresetConflict{}, []string{})
	if err != nil || digest != request.Review || previous.ServiceID != serviceID || previous.BeforeDigest != request.Digest || !slices.Equal(previous.ReviewedMaterialIDs, request.Reviewed) {
		return InternetRangeCertificate{}, true, mismatch
	}
	proposalDigest, _ := proposal.Digest()
	value, err := readInternetRangeValue(a.root, proposalDigest)
	if err != nil {
		return InternetRangeCertificate{}, true, err
	}
	definition := value.Edits.Services[0].Definition
	if definition == nil || definition.Preset == nil || definition.Preset.Revision != request.Revision {
		return InternetRangeCertificate{}, true, mismatch
	}
	return certificate, true, nil
}

func fetchMetaCubeXRangeSource(ctx context.Context, revision, path string) ([]byte, error) {
	endpoint := "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/" + revision + "/geo/" + path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("MetaCubeX preset input download failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("MetaCubeX preset input does not exist at the selected commit")
	}
	return io.ReadAll(io.LimitReader(response.Body, maxPresetInputBytes+1))
}

func prepareInternetRangePresetReview(ctx context.Context, value internetRangeAdminView, request internetRangePresetRequest,
	fetch func(context.Context, string, string) ([]byte, error),
) (internetRangePresetReview, InternetRangeSubmission, error) {
	definition := value.definition
	preset := InternetRangePreset{Revision: request.Revision, Sources: slices.Clone(definition.Preset.Sources)}
	originals := make(map[string][]byte, len(preset.Sources))
	sources := make(map[string]string, len(preset.Sources))
	total := 0
	for i, source := range preset.Sources {
		body, err := fetch(ctx, preset.Revision, source.Path)
		if err != nil {
			return internetRangePresetReview{}, InternetRangeSubmission{}, err
		}
		if len(body) == 0 || len(body) > maxPresetInputBytes {
			return internetRangePresetReview{}, InternetRangeSubmission{}, errors.New("MetaCubeX preset input is empty or exceeds its bound")
		}
		digest := endpointByteDigest(body)
		preset.Sources[i].Digest, originals[digest] = digest, body
		if _, present := sources[digest]; !present {
			total += base64.StdEncoding.EncodedLen(len(body))
			if total > controlHTTPBodyLimit {
				return internetRangePresetReview{}, InternetRangeSubmission{}, errors.New("preset originals exceed the maximum control operation size")
			}
			sources[digest] = base64.StdEncoding.EncodeToString(body)
		}
	}
	definition.Preset = &preset
	manifest, err := compileInternetRange(definition, func(source InternetRangeSource) ([]byte, error) { return originals[source.Digest], nil })
	if err != nil {
		return internetRangePresetReview{}, InternetRangeSubmission{}, err
	}
	delta, err := DiffInternetRanges(value.manifest, manifest)
	if err != nil {
		return internetRangePresetReview{}, InternetRangeSubmission{}, err
	}
	conflicts := []internetRangePresetConflict{}
	for _, rule := range delta.Additions {
		for serviceID, owned := range value.confirmed {
			if serviceID == value.ref.ServiceID {
				continue
			}
			if _, found := slices.BinarySearch(owned.Rules, rule); found {
				conflicts = append(conflicts, internetRangePresetConflict{Rule: rule, OwnerServiceID: serviceID})
				break
			}
		}
	}
	incompatible := []string{}
	for _, policy := range value.policies {
		if policy.ServiceID == value.ref.ServiceID && policy.Action == "allow" && policy.ValidateForInternetRange(manifest) != nil {
			incompatible = append(incompatible, policy.ID)
		}
	}
	slices.Sort(incompatible)
	rangeEdit, clearsProbes := value.rangeEdit(definition, delta)
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{rangeEdit}}
	changes, err := edits.Digest()
	if err != nil {
		return internetRangePresetReview{}, InternetRangeSubmission{}, err
	}
	proposal := InternetRangeProposal{Schema: 3, Position: value.position, RequestID: request.RequestID, ChangesDigest: changes,
		Services: []InternetRangeServiceChange{{ServiceID: value.ref.ServiceID, BeforeDigest: delta.BaseDigest, AfterDigest: delta.ResultDigest, ReviewedMaterialIDs: request.Reviewed}}}
	submission := InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits}, Sources: sources}
	digest, err := presetReviewDigest(proposal, conflicts, incompatible)
	if err != nil || request.Review != "" && request.Review != digest || request.Offset > len(conflicts) {
		return internetRangePresetReview{}, InternetRangeSubmission{}, errors.New("preset, policies or range ownership changed since review")
	}
	end := min(request.Offset+50, len(conflicts))
	review := internetRangePresetReview{PreviousRevision: value.definition.Preset.Revision, Preset: preset, Review: digest,
		Additions: len(delta.Additions), Removals: len(delta.Removals), ManualAdditions: len(definition.Additions), ManualRemovals: len(definition.Removals),
		ClearsProbeURLs: clearsProbes, Incompatible: incompatible, Conflicts: conflicts[request.Offset:end], ConflictCount: len(conflicts)}
	if end < len(conflicts) {
		review.Next = end
	}
	return review, submission, nil
}

func presetReviewDigest(proposal InternetRangeProposal, conflicts []internetRangePresetConflict, incompatible []string) (string, error) {
	return digestContractValue("loom-internet-range-preset-review-v3\x00", []any{proposal.Position.NetworkID, proposal.Position.ControlConfigID,
		proposal.RequestID, proposal.ChangesDigest, proposal.Services, conflicts, incompatible})
}
