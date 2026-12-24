package control

import (
	"errors"
	"strings"

	"loom/protocol"
)

const internetRangeJSONPrefix = `{"rules":[`
const internetRangeJSONSuffix = `],"schema":3}`

// The exact same contract JSON has an ASCII-only value grammar here. Avoid
// reflection and repeated generic value validation on large rule arrays.
func encodeInternetRangeManifest(manifest protocol.InternetRangeManifest) ([]byte, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	size := len(internetRangeJSONPrefix) + len(internetRangeJSONSuffix)
	for i, rule := range manifest.Rules {
		size += len(rule) + 2
		if i > 0 {
			size++
		}
	}
	body := make([]byte, 0, size)
	body = append(body, internetRangeJSONPrefix...)
	for i, rule := range manifest.Rules {
		if i > 0 {
			body = append(body, ',')
		}
		body = append(body, '"')
		body = append(body, rule...)
		body = append(body, '"')
	}
	return append(body, internetRangeJSONSuffix...), nil
}

func decodeInternetRangeManifest(body []byte, out *protocol.InternetRangeManifest, limits ContractDecodeLimits) (string, error) {
	if out == nil || limits.MaxBytes <= 0 || len(body) > limits.MaxBytes || limits.MaxDepth < 2 || limits.MaxItems < 3 {
		return "", errors.New("range manifest exceeds entry-point bounds or has no output")
	}
	// Own one string for the canonical body. Each rule can share its
	// backing storage with the other rules and never aliases caller bytes.
	canonical := string(body)
	rules, prefix := strings.CutPrefix(canonical, internetRangeJSONPrefix)
	rules, suffix := strings.CutSuffix(rules, internetRangeJSONSuffix)
	if !prefix || !suffix {
		return "", errors.New("range manifest has noncanonical JSON")
	}
	count := 0
	if len(rules) != 0 {
		count = 1 + strings.Count(rules, ",")
		if count > limits.MaxItems-3 || limits.MaxDepth < 3 {
			return "", errors.New("range manifest exceeds entry-point bounds")
		}
	}
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: make([]protocol.InternetRule, 0, count)}
	for i := 0; i < count; i++ {
		value, quoted := strings.CutPrefix(rules, `"`)
		key, tail, closed := strings.Cut(value, `"`)
		if !quoted || !closed {
			return "", errors.New("range manifest rule must be a canonical string")
		}
		manifest.Rules = append(manifest.Rules, protocol.InternetRule(key))
		if i+1 == count {
			if len(tail) != 0 {
				return "", errors.New("range manifest has trailing rule content")
			}
		} else {
			var separated bool
			rules, separated = strings.CutPrefix(tail, ",")
			if !separated {
				return "", errors.New("range manifest needs a separator between rules")
			}
		}
	}
	if err := manifest.Validate(); err != nil {
		return "", err
	}
	*out = manifest
	return canonical, nil
}
