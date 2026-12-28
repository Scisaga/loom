package control

import (
	"encoding/json"
	"errors"
	"io"
	"slices"

	"loom/protocol"
)

// VerifiedInternetRange owns the canonical content of one authenticated
// digest. Its rules are immutable and carry no Service or Policy assignment.
type VerifiedInternetRange struct {
	digest   string
	manifest protocol.InternetRangeManifest
	body     string
}

var errInternetRangeContentMismatch = errors.New("Internet range content differs from the authenticated digest")

func VerifyInternetRangeContent(body []byte, expected string) (VerifiedInternetRange, error) {
	if len(body) > InternetRangeMaxBytes || internetRangeContentDigest(body) != expected {
		return VerifiedInternetRange{}, errInternetRangeContentMismatch
	}
	var manifest protocol.InternetRangeManifest
	limits := ContractDecodeLimits{MaxBytes: InternetRangeMaxBytes, MaxDepth: 8, MaxItems: 1 << 20}
	canonical, err := decodeInternetRangeManifest(body, &manifest, limits)
	if err != nil {
		return VerifiedInternetRange{}, err
	}
	return VerifiedInternetRange{digest: expected, manifest: manifest, body: canonical}, nil
}

// DecodedSize bounds the owned body and the rule slice's string headers.
func (content VerifiedInternetRange) DecodedSize() int {
	const maxStringHeaderBytes = 16
	return len(content.body) + cap(content.manifest.Rules)*maxStringHeaderBytes
}

func (content VerifiedInternetRange) Manifest() protocol.InternetRangeManifest {
	manifest := content.manifest
	manifest.Rules = slices.Clone(manifest.Rules)
	return manifest
}

// CheckBytes requires the complete current file to equal the exact originally
// verified content. The rules already share that same immutable backing text.
func (content VerifiedInternetRange) CheckBytes(source io.Reader) error {
	if content.body == "" {
		return errInternetRangeContentMismatch
	}
	match := internetRangeByteComparison{remaining: content.body}
	if _, err := io.Copy(&match, io.LimitReader(source, int64(len(content.body))+1)); err != nil {
		return err
	}
	if match.remaining != "" {
		return errInternetRangeContentMismatch
	}
	return nil
}

type internetRangeByteComparison struct {
	remaining string
}

func (comparison *internetRangeByteComparison) Write(part []byte) (int, error) {
	n := len(part)
	if n > len(comparison.remaining) || string(part) != comparison.remaining[:n] {
		return 0, errInternetRangeContentMismatch
	}
	comparison.remaining = comparison.remaining[n:]
	return n, nil
}

// After CheckInternetRangePolicies the references are sorted, unique and bound
// to the verified digests. Copy only their canonical bytes into the native
// projection. A missing field and an explicit empty object remain distinct.
func verifiedRangeTable(view DeviceView, verified map[string]VerifiedInternetRange, previous []byte) ([]byte, error) {
	if view.InternetRanges == nil {
		return nil, nil
	}
	refs := *view.InternetRanges
	// Native compileRangeTable marshals a map using encoding/json. Its
	// decoded UTF-8 key order matches the certified Service references.
	// Escape only those keys. The manifests are already ordered ASCII JSON.
	parts := make([]string, 0, len(refs)*4+2)
	parts = append(parts, "{")
	for i, ref := range refs {
		if i != 0 {
			parts = append(parts, ",")
		}
		key, err := json.Marshal(ref.ServiceID)
		if err != nil {
			return nil, err
		}
		parts = append(parts, string(key), ":", verified[ref.Digest].body)
	}
	parts = append(parts, "}")

	// Compare every byte, including escaped bindings and delimiters, before
	// allocating a replacement. Never write through the old projection.
	size := 0
	same := previous != nil
	for _, part := range parts {
		end := size + len(part)
		same = same && end <= len(previous) && string(previous[size:end]) == part
		size = end
	}
	if same && size == len(previous) {
		return previous, nil
	}
	table := make([]byte, 0, size)
	for _, part := range parts {
		table = append(table, part...)
	}
	return table, nil
}
