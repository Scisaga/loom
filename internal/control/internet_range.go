package control

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"loom/protocol"
)

const internetRangeDigestDomain = "loom-internet-range-v3\x00"

type InternetRangeDefinition struct {
	Preset    *InternetRangePreset    `json:"preset,omitempty"`
	Additions []protocol.InternetRule `json:"additions"`
	Removals  []protocol.InternetRule `json:"removals"`
}

type InternetRangePreset struct {
	Revision string                `json:"revision"`
	Sources  []InternetRangeSource `json:"sources"`
}

type InternetRangeSource struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Mode   string `json:"mode"`
}

func (source InternetRangeSource) Validate() error {
	kind, file, ok := strings.Cut(source.Path, "/")
	group, extension := strings.CutSuffix(file, ".list")
	if !ok || kind != "geosite" && kind != "geoip" || !extension || group == "" ||
		source.Mode != "include" && source.Mode != "exclude" || ValidateDigest(source.Digest) != nil {
		return errors.New("invalid MetaCubeX range input")
	}
	for _, c := range group {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-_@", c)) {
			return errors.New("invalid MetaCubeX range group")
		}
	}
	return nil
}

func (preset InternetRangePreset) Validate() error {
	commit, err := hex.DecodeString(preset.Revision)
	if err != nil || len(commit) != 20 || hex.EncodeToString(commit) != preset.Revision || len(preset.Sources) == 0 {
		return errors.New("MetaCubeX preset requires an exact Git commit and named inputs")
	}
	hasInclude := false
	for i, source := range preset.Sources {
		if source.Validate() != nil || i > 0 && preset.Sources[i-1].Path >= source.Path {
			return errors.New("MetaCubeX preset inputs are invalid or not uniquely sorted")
		}
		hasInclude = hasInclude || source.Mode == "include"
	}
	if !hasInclude {
		return errors.New("MetaCubeX preset requires an included group")
	}
	return nil
}

func (definition InternetRangeDefinition) Validate() error {
	if definition.Preset != nil {
		if err := definition.Preset.Validate(); err != nil {
			return err
		}
	}
	add := protocol.InternetRangeManifest{Schema: 3, Rules: definition.Additions}
	remove := protocol.InternetRangeManifest{Schema: 3, Rules: definition.Removals}
	if err := add.Validate(); err != nil {
		return fmt.Errorf("Internet range additions: %w", err)
	}
	if err := remove.Validate(); err != nil {
		return fmt.Errorf("Internet range removals: %w", err)
	}
	added, removed := definition.Additions, definition.Removals
	for len(added) != 0 && len(removed) != 0 {
		switch {
		case added[0] < removed[0]:
			added = added[1:]
		case removed[0] < added[0]:
			removed = removed[1:]
		default:
			return errors.New("Internet range cannot add and remove the same key")
		}
	}
	return nil
}

// CompileInternetRange verifies original inputs before generating a canonical
// manifest. The caller supplies the input files; rendering has no network I/O.
func CompileInternetRange(definition InternetRangeDefinition, inputs fs.FS) (protocol.InternetRangeManifest, error) {
	return compileInternetRange(definition, func(source InternetRangeSource) ([]byte, error) {
		if inputs == nil {
			return nil, errors.New("Internet range preset inputs are missing")
		}
		return readInternetRangeSource(inputs, source.Path)
	})
}

func compileInternetRange(definition InternetRangeDefinition, read func(InternetRangeSource) ([]byte, error)) (protocol.InternetRangeManifest, error) {
	if err := definition.Validate(); err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	if definition.Preset == nil {
		// Removals apply to the empty starting set. Validation already
		// proved that additions are sorted, unique and disjoint from them.
		return protocol.InternetRangeManifest{Schema: 3, Rules: slices.Clone(definition.Additions)}, nil
	}
	rules := make(map[protocol.InternetRule]struct{})
	excluded := make(map[protocol.InternetRule]struct{})
	for _, source := range definition.Preset.Sources {
		target := rules
		if source.Mode == "exclude" {
			target = excluded
		}
		body, err := read(source)
		if err != nil {
			return protocol.InternetRangeManifest{}, fmt.Errorf("%s: %w", source.Path, err)
		}
		if err := importInternetRangeSource(body, source, target); err != nil {
			return protocol.InternetRangeManifest{}, fmt.Errorf("%s: %w", source.Path, err)
		}
	}
	for rule := range excluded {
		delete(rules, rule)
	}
	for _, rule := range definition.Removals {
		delete(rules, rule)
	}
	for _, rule := range definition.Additions {
		rules[rule] = struct{}{}
	}
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: make([]protocol.InternetRule, 0, len(rules))}
	for rule := range rules {
		manifest.Rules = append(manifest.Rules, rule)
	}
	slices.Sort(manifest.Rules)
	return manifest, nil
}

const maxPresetInputBytes = 32 << 20

func readInternetRangeSource(inputs fs.FS, path string) ([]byte, error) {
	file, err := inputs.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("Internet range input must be a regular file")
	}
	return io.ReadAll(io.LimitReader(file, maxPresetInputBytes+1))
}

func importInternetRangeSource(body []byte, source InternetRangeSource, rules map[protocol.InternetRule]struct{}) error {
	if len(body) == 0 || len(body) > maxPresetInputBytes {
		return errors.New("Internet range input is empty or exceeds the import bound")
	}
	sum := sha256.Sum256(body)
	if "sha256:"+hex.EncodeToString(sum[:]) != source.Digest {
		return errors.New("Internet range input digest differs from the reviewed preset")
	}

	networkGroup := strings.HasPrefix(source.Path, "geoip/")
	scanner := bufio.NewScanner(bytes.NewReader(body))
	count := 0
	for line := 1; scanner.Scan(); line++ {
		value := scanner.Text()
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		if networkGroup != strings.Contains(value, "/") || !networkGroup && strings.Contains(value, ":") {
			return fmt.Errorf("unsupported MetaCubeX rule on line %d", line)
		}
		rule, err := protocol.NormalizeInternetRule(value)
		if err != nil || networkGroup != strings.Contains(string(rule), "/") {
			return fmt.Errorf("invalid MetaCubeX rule on line %d", line)
		}
		rules[rule] = struct{}{}
		count++
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if count == 0 {
		return errors.New("Internet range input has no rules")
	}
	return nil
}

func InternetRangeDigest(manifest protocol.InternetRangeManifest) (string, error) {
	body, err := encodeInternetRangeManifest(manifest)
	if err != nil {
		return "", err
	}
	return internetRangeContentDigest(body), nil
}

func internetRangeContentDigest(canonical []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(internetRangeDigestDomain))
	_, _ = hash.Write(canonical)
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func (policy NetworkPolicy) ValidateForInternetRange(manifest protocol.InternetRangeManifest) error {
	if manifest.Schema != 3 || manifest.Rules == nil {
		return errors.New("Internet range manifest is missing")
	}
	if policy.Validate() != nil || policy.Action != "allow" || policy.ExitScope == nil {
		return errors.New("Internet range requires a valid allow Policy with explicit exit permissions")
	}
	scope := *policy.ExitScope
	direct := *policy.AllowDirect
	if scope.Mode == "none" && !direct {
		return errors.New("Internet Policy must allow an exit")
	}
	fixed := scope.Mode == "none" && direct || scope.Mode == "only" && len(scope.NodeIDs) == 1 && !direct
	if !fixed && !manifest.AllowsAuto() {
		return errors.New("only a single exact Internet endpoint can use Auto")
	}
	return nil
}
