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
	var manifest protocol.InternetRangeManifest
	limits := ContractDecodeLimits{MaxBytes: InternetRangeMaxBytes, MaxDepth: 8, MaxItems: 1 << 20}
	if err := DecodeCanonical(body, &manifest, limits); err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	if digest, err := InternetRangeDigest(manifest); err != nil || digest != expected {
		return protocol.InternetRangeManifest{}, errors.New("Internet range content differs from the authenticated digest")
	}
	return manifest, nil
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
	if input.BaseDigest != "" {
		var base protocol.InternetRangeManifest
		if input.BaseDigest == ref.Digest {
			base = manifest
		} else if input.BaseDigest == emptyInternetRangeManifestDigest {
			base = emptyInternetRangeManifest()
		} else {
			path, _ := rangeOriginalPath(request.authority.root, "manifests", input.BaseDigest)
			if original, err := readProtectedControlFile(path); err == nil {
				base, _ = DecodeInternetRangeContent(original, input.BaseDigest)
			}
		}
		// Deltas must never disclose another Service's current or historical
		// rules. The base must be a digest from this same Service's signed chain.
		if base.Schema == 3 && request.input.ranges.hadDigest(ref.ServiceID, input.BaseDigest) {
			if delta, err := DiffInternetRanges(base, manifest); err == nil {
				if encoded, err := CanonicalEncode(delta); err == nil && len(encoded) < len(body) {
					body = encoded
					w.Header().Set(InternetRangeDeltaHeader, "1")
				}
			}
		}
	}
	if request.current() != nil {
		http.Error(w, "authenticated range changed", http.StatusConflict)
		return
	}
	writeReportBody(w, r, body)
}

func (ranges confirmedInternetRanges) hadDigest(serviceID, digest string) bool {
	if digest == emptyInternetRangeManifestDigest {
		return true
	}
	for _, cert := range ranges.proof {
		for _, change := range cert.Proposal.Services {
			if change.ServiceID == serviceID && change.AfterDigest == digest {
				return true
			}
		}
	}
	return false
}
