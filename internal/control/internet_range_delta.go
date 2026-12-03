package control

import (
	"errors"

	"loom/protocol"
)

type InternetRangeDelta struct {
	Schema       int                     `json:"schema"`
	BaseDigest   string                  `json:"base_digest"`
	ResultDigest string                  `json:"result_digest"`
	Additions    []protocol.InternetRule `json:"additions"`
	Removals     []protocol.InternetRule `json:"removals"`
}

func (delta InternetRangeDelta) Validate() error {
	if delta.Schema != 3 || ValidateDigest(delta.BaseDigest) != nil || ValidateDigest(delta.ResultDigest) != nil ||
		(delta.BaseDigest == delta.ResultDigest) != (len(delta.Additions) == 0 && len(delta.Removals) == 0) {
		return errors.New("invalid Internet range delta")
	}
	return (InternetRangeDefinition{Additions: delta.Additions, Removals: delta.Removals}).Validate()
}

func DiffInternetRanges(base, next protocol.InternetRangeManifest) (InternetRangeDelta, error) {
	oldDigest, err := InternetRangeDigest(base)
	if err != nil {
		return InternetRangeDelta{}, err
	}
	newDigest, err := InternetRangeDigest(next)
	if err != nil {
		return InternetRangeDelta{}, err
	}
	delta := InternetRangeDelta{
		Schema: 3, BaseDigest: oldDigest, ResultDigest: newDigest,
		Additions: []protocol.InternetRule{}, Removals: []protocol.InternetRule{},
	}
	removed, added := base.Rules, next.Rules
	for len(removed) != 0 && len(added) != 0 {
		switch {
		case removed[0] == added[0]:
			removed, added = removed[1:], added[1:]
		case removed[0] < added[0]:
			delta.Removals = append(delta.Removals, removed[0])
			removed = removed[1:]
		default:
			delta.Additions = append(delta.Additions, added[0])
			added = added[1:]
		}
	}
	delta.Removals = append(delta.Removals, removed...)
	delta.Additions = append(delta.Additions, added...)
	return delta, nil
}

// ApplyInternetRangeDelta verifies the known base and the independent result
// digest authenticated by the caller before returning any replacement.
func ApplyInternetRangeDelta(base protocol.InternetRangeManifest, delta InternetRangeDelta, expectedDigest string) (protocol.InternetRangeManifest, error) {
	if err := delta.Validate(); err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	current, err := InternetRangeDigest(base)
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	if current != delta.BaseDigest || expectedDigest != delta.ResultDigest {
		return protocol.InternetRangeManifest{}, errors.New("range delta does not match the current base and authenticated result")
	}
	if current == expectedDigest {
		return base, nil
	}
	result := protocol.InternetRangeManifest{Schema: 3, Rules: make([]protocol.InternetRule, 0, len(base.Rules)+len(delta.Additions))}
	removed, added := delta.Removals, delta.Additions
	for _, rule := range base.Rules {
		if len(removed) != 0 && removed[0] == rule {
			removed = removed[1:]
			continue
		}
		for len(added) != 0 && added[0] < rule {
			result.Rules = append(result.Rules, added[0])
			added = added[1:]
		}
		if len(added) != 0 && added[0] == rule {
			return protocol.InternetRangeManifest{}, errors.New("range delta adds a key already in the base")
		}
		result.Rules = append(result.Rules, rule)
	}
	if len(removed) != 0 {
		return protocol.InternetRangeManifest{}, errors.New("range delta removes a key absent from the base")
	}
	result.Rules = append(result.Rules, added...)
	digest, err := InternetRangeDigest(result)
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	if digest != expectedDigest {
		return protocol.InternetRangeManifest{}, errors.New("range delta result failed authenticated digest verification")
	}
	return result, nil
}
