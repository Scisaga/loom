package control

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"

	"loom/protocol"
)

const internetRangeJSONPrefix = `{"rules":[`
const internetRangeJSONSuffix = `],"schema":3}`

func (codec *contractCodec) inspectRangeSubmission(submission InternetRangeSubmission, active map[contractVisit]bool) error {
	if submission.Sources != nil {
		if err := codec.inspect(reflect.ValueOf(submission.Sources), active); err != nil {
			return err
		}
	}
	return codec.inspect(reflect.ValueOf(submission.Value.Proposal), active)
}

// The exact same contract JSON has an ASCII-only value grammar here. Avoid
// reflection and repeated generic value validation on large rule arrays.
func encodeInternetRangeManifest(manifest protocol.InternetRangeManifest) ([]byte, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	body := appendValidatedRules([]byte(internetRangeJSONPrefix), manifest.Rules, len(internetRangeJSONSuffix))
	return append(body, internetRangeJSONSuffix...), nil
}

// The validated rule grammar contains no quotes, backslashes or controls.
func appendValidatedRules(body []byte, rules []protocol.InternetRule, tail int) []byte {
	if len(rules) == 0 {
		return body
	}
	if cap(body)-len(body) < len(rules)*3+tail {
		size := len(rules)*3 - 1 + tail
		for _, rule := range rules {
			size += len(rule)
		}
		body = slices.Grow(body, size)
	}
	for i, rule := range rules {
		if i > 0 {
			body = append(body, ',')
		}
		body = append(body, '"')
		body = append(body, rule...)
		body = append(body, '"')
	}
	return body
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
	parsed, err := parseInternetRules(rules, limits.MaxItems-3, limits.MaxDepth >= 3)
	if err != nil {
		return "", err
	}
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: parsed}
	if err := manifest.Validate(); err != nil {
		return "", err
	}
	*out = manifest
	return canonical, nil
}

// The opening bracket and the array item have already been consumed.
// A rule can contain a closing bracket in an IPv6 endpoint, but cannot
// contain a quote. Stop at the closing quote immediately followed by ']'.
func (parser *contractJSONParser) internetRules(depth int) ([]protocol.InternetRule, error) {
	if parser.take(']') {
		return []protocol.InternetRule{}, nil
	}
	tail := parser.body[parser.offset:]
	end := bytes.Index(tail, []byte(`"]`))
	if end < 0 {
		return nil, errors.New("unterminated Internet rule array")
	}
	rules, err := parseInternetRules(string(tail[:end+1]), parser.limits.MaxItems-parser.items, depth < parser.limits.MaxDepth)
	if err != nil {
		return nil, err
	}
	parser.offset += end + 2
	parser.items += len(rules)
	return rules, nil
}

// Share one owned string. The enclosing contract still validates the rule
// grammar, ordering and (where applicable) digest before publishing output.
func parseInternetRules(rules string, remaining int, allowItems bool) ([]protocol.InternetRule, error) {
	count := 0
	if len(rules) != 0 {
		count = 1 + strings.Count(rules, ",")
		if count > remaining || !allowItems {
			return nil, errors.New("range manifest exceeds entry-point bounds")
		}
	}
	result := make([]protocol.InternetRule, 0, count)
	for i := 0; i < count; i++ {
		value, quoted := strings.CutPrefix(rules, `"`)
		key, tail, closed := strings.Cut(value, `"`)
		if !quoted || !closed {
			return nil, errors.New("range manifest rule must be a canonical string")
		}
		result = append(result, protocol.InternetRule(key))
		if i+1 == count {
			if len(tail) != 0 {
				return nil, errors.New("range manifest has trailing rule content")
			}
		} else {
			var separated bool
			rules, separated = strings.CutPrefix(tail, ",")
			if !separated {
				return nil, errors.New("range manifest needs a separator between rules")
			}
		}
	}
	return result, nil
}
