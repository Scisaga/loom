package control

import (
	"errors"
	"net/http"

	"loom/protocol"
)

const InternetRangeMaxBytes = 8 << 20
const InternetRangeDeltaHeader = "Loom-Range-Delta"

type DeviceInternetRangeRequest struct {
	Schema     int    `json:"schema"`
	ServiceID  string `json:"service_id"`
	Digest     string `json:"digest"`
	BaseDigest string `json:"base_digest,omitempty"`
}

func (request DeviceInternetRangeRequest) Validate() error {
	if request.Schema != 3 || ValidateID(request.ServiceID) != nil || ValidateDigest(request.Digest) != nil ||
		request.BaseDigest != "" && ValidateDigest(request.BaseDigest) != nil {
		return errors.New("invalid requested Internet range")
	}
	return nil
}

func DecodeInternetRangeContent(body []byte, expected string) (protocol.InternetRangeManifest, error) {
	content, err := VerifyInternetRangeContent(body, expected)
	return content.manifest, err
}

func (server *Server) deviceInternetRange(w http.ResponseWriter, r *http.Request) {
	identity, ok := tunnelAuth(r)
	if !ok || identity.Mode != "device" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	var input DeviceInternetRangeRequest
	if !readDeviceJSON(w, r, &input) {
		return
	}
	request, err := server.newDeviceConfigRequest()
	if err != nil {
		http.Error(w, "authenticated range unavailable", http.StatusServiceUnavailable)
		return
	}
	view, _, err := request.view(r.Context(), identity.DeviceID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ref, present := view.InternetRangeFor(input.ServiceID)
	if !present || ref.Digest != input.Digest {
		http.NotFound(w, r)
		return
	}
	manifest, present := request.input.ranges.byService[ref.ServiceID]
	if !present && ref.IsDefault() {
		manifest = emptyInternetRangeManifest()
	}
	body, err := encodeInternetRangeManifest(manifest)
	if err != nil || len(body) > InternetRangeMaxBytes || request.finish() != nil {
		http.Error(w, "authenticated range unavailable", http.StatusServiceUnavailable)
		return
	}
	if delta := request.input.ranges.smallerDelta(request.authority.root, input, manifest, len(body)); delta != nil {
		body = delta
		w.Header().Set(InternetRangeDeltaHeader, "1")
	}
	if request.current() != nil {
		http.Error(w, "authenticated range changed", http.StatusConflict)
		return
	}
	writeReportBody(w, r, body)
}

// The caller has already authorized the exact Service and result digest.
func (ranges confirmedInternetRanges) smallerDelta(root string, input DeviceInternetRangeRequest, manifest protocol.InternetRangeManifest, fullSize int) []byte {
	// A delta always carries both digests. Even retaining every rule in
	// the base saves at most the length of its canonical body. The delta
	// envelope without the digests is already larger than a manifest's.
	digests := len(input.BaseDigest) + len(input.Digest)
	if input.BaseDigest == "" || input.BaseDigest == emptyInternetRangeManifestDigest || fullSize <= digests {
		return nil
	}
	// Deltas can disclose removed rules. Only consult this Service's signed chain.
	if !ranges.hadDigest(input.ServiceID, input.BaseDigest) {
		return nil
	}
	base := manifest
	if input.BaseDigest != input.Digest {
		path, err := rangeOriginalPath(root, "manifests", input.BaseDigest)
		if err != nil {
			return nil
		}
		original, err := readProtectedControlFile(path)
		if err != nil || len(original) <= digests {
			return nil
		}
		base, err = DecodeInternetRangeContent(original, input.BaseDigest)
		if err != nil {
			return nil
		}
	}
	delta, err := DiffInternetRanges(base, manifest)
	if err != nil {
		return nil
	}
	encoded, err := CanonicalEncode(delta)
	if err != nil || len(encoded) >= fullSize {
		return nil
	}
	return encoded
}

func (ranges confirmedInternetRanges) hadDigest(serviceID, digest string) bool {
	for _, cert := range ranges.proof {
		for _, change := range cert.Proposal.Services {
			if change.ServiceID == serviceID && change.AfterDigest == digest {
				return true
			}
		}
	}
	return false
}
