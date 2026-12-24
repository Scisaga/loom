package control

import (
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
