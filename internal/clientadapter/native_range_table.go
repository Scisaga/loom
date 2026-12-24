package clientadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"loom/internal/control"
	P "loom/protocol"
)

const runtimeRangeTableKey = "loom_internet_ranges"
const runtimeRangeTablePath = "/loom/internet-ranges"

func sameNativeRangeServices(before, after any) bool {
	if before == nil || after == nil {
		return before == nil && after == nil
	}
	previous, p := before.(map[string]any)
	next, n := after.(map[string]any)
	if !p || !n || len(previous) != len(next) {
		return false
	}
	for id := range previous {
		if _, ok := next[id]; !ok {
			return false
		}
	}
	return true
}

func runtimeRangeTable(source string) (json.RawMessage, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(source), &document); err != nil {
		return nil, err
	}
	return document[runtimeRangeTableKey], nil
}

// Only the canonical per-Service selectors and their one dispatcher are
// replaceable. Never erase a listener, capture rule, receiver or local adapter
// from the comparison just because its tag resembles a service ID.
type internetDispatch struct {
	owner     string
	selectors map[string]map[string]any
	entries   []any
}

func splitInternetDispatch(document map[string]any) (internetDispatch, error) {
	bad := errors.New("invalid scoped Internet dispatch")
	var result internetDispatch
	ranges, ok := document[runtimeRangeTableKey].(map[string]any)
	if !ok {
		return result, bad
	}
	ids := make([]string, 0, len(ranges))
	for id := range ranges {
		if P.ValidateID(id) != nil {
			return result, bad
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	services, members := []any{}, []any{"reject"}
	for _, id := range ids {
		services = append(services, id)
		members = append(members, "internet:"+id)
	}
	result.selectors = map[string]map[string]any{}
	entries, _ := document["outbounds"].([]any)
	kept := make([]any, 0, len(entries))
	dispatch := false
	for _, raw := range entries {
		entry, ok := raw.(map[string]any)
		if !ok {
			return result, bad
		}
		tag, _ := entry["tag"].(string)
		if id, scoped := strings.CutPrefix(tag, "internet:"); scoped {
			access, _ := entry["access"].(map[string]any)
			owner, _ := access["node_id"].(string)
			if len(entry) != 5 || entry["type"] != "selector" || entry["default"] != "reject" ||
				access["kind"] != "internet" || access["service_id"] != id || access["forward"] != false ||
				P.ValidateID(owner) != nil || result.owner != "" && result.owner != owner ||
				ranges[id] == nil || result.selectors[tag] != nil || validateAccessMemberReferences(entry) != nil {
				return result, bad
			}
			result.owner = owner
			result.selectors[tag] = entry
		} else if tag == "access" {
			if dispatch || !reflect.DeepEqual(entry, map[string]any{"type": "selector", "tag": "access", "default": "reject", "outbounds": members, "internet_services": services}) {
				return result, bad
			}
			dispatch = true
		} else {
			kept = append(kept, raw)
			continue
		}
		result.entries = append(result.entries, entry)
	}
	if !dispatch || len(result.selectors) != len(ranges) {
		return result, bad
	}
	document["outbounds"] = kept
	return result, nil
}

// Keep large rule bodies and unrelated platform fields in their original
// representation. Only a change of membership needs a new dispatcher.
func withRuntimeRangeTable(running, after string) (string, bool, error) {
	var current, source map[string]json.RawMessage
	if err := json.Unmarshal([]byte(after), &source); err != nil {
		return "", false, err
	}
	wanted := source[runtimeRangeTableKey]
	if wanted == nil {
		return running, false, nil
	}
	if err := json.Unmarshal([]byte(running), &current); err != nil {
		return "", false, err
	}
	previous := current[runtimeRangeTableKey]
	if bytes.Equal(previous, wanted) {
		return running, false, nil
	}
	dispatch := func(document map[string]json.RawMessage) (map[string]any, error) {
		var rules map[string]json.RawMessage
		if err := json.Unmarshal(document[runtimeRangeTableKey], &rules); err != nil {
			return nil, err
		}
		ids := make(map[string]any, len(rules))
		for id := range rules {
			ids[id] = true
		}
		return map[string]any{runtimeRangeTableKey: ids}, nil
	}
	left, err := dispatch(current)
	if err != nil {
		return "", false, err
	}
	right, err := dispatch(source)
	if err != nil {
		return "", false, err
	}
	changed := !sameNativeRangeServices(left[runtimeRangeTableKey], right[runtimeRangeTableKey])
	if changed {
		split := func(fields map[string]any, entries json.RawMessage) (internetDispatch, error) {
			var list []any
			if err := json.Unmarshal(entries, &list); err != nil {
				return internetDispatch{}, err
			}
			fields["outbounds"] = list
			return splitInternetDispatch(fields)
		}
		a, err := split(left, current["outbounds"])
		if err != nil {
			return "", false, err
		}
		b, err := split(right, source["outbounds"])
		if err != nil || a.owner == "" || b.owner != "" && a.owner != b.owner {
			return "", false, errors.New("inconsistent Internet scope owner")
		}
		current["outbounds"], err = json.Marshal(append(left["outbounds"].([]any), b.entries...))
		if err != nil {
			return "", false, err
		}
	}
	current[runtimeRangeTableKey] = wanted
	body, err := json.Marshal(current)
	return string(body), changed, err
}

func (selector *HTTPSelector) confirmRuntimeRangeTable(ctx context.Context, source string, apply bool) error {
	return selector.checkRuntimeRanges(ctx, "", source, apply)
}

func (selector *HTTPSelector) replaceRuntimeRanges(ctx context.Context, before, after string) error {
	return selector.checkRuntimeRanges(ctx, before, after, true)
}

func (selector *HTTPSelector) checkRuntimeRanges(ctx context.Context, before, source string, apply bool) error {
	raw, err := runtimeRangeTable(source)
	if err != nil || raw == nil {
		return err
	}
	// The native box hashes the canonical nested map. Hash the same value
	// regardless of which platform transformed the capture-related fields.
	var ranges map[string]any
	if err := json.Unmarshal(raw, &ranges); err != nil || ranges == nil {
		return errors.New("invalid local Internet range table")
	}
	canonical, err := json.Marshal(ranges)
	if err != nil {
		return err
	}
	expected := control.ReleaseDigest(canonical)
	body, err := selector.request(ctx, http.MethodGet, runtimeRangeTablePath, nil)
	if err != nil {
		return err
	}
	current, err := decodeReceiverReadback(body)
	if err != nil || current.ConfigHash == expected {
		return err
	}
	if before != "" {
		previous, e := runtimeRangeTable(before)
		var prior map[string]any
		if e != nil || json.Unmarshal(previous, &prior) != nil {
			return ErrSelectionSuperseded
		}
		canonical, e := json.Marshal(prior)
		if e != nil || current.ConfigHash != control.ReleaseDigest(canonical) {
			return ErrSelectionSuperseded
		}
	}
	if !apply {
		return ErrSelectionSuperseded
	}
	update, err := json.Marshal(map[string]any{"expected_revision": current.Revision, "ranges": json.RawMessage(canonical)})
	if err != nil {
		return err
	}
	body, err = selector.request(ctx, http.MethodPut, runtimeRangeTablePath, update)
	if err != nil {
		return err
	}
	updated, err := decodeReceiverReadback(body)
	if err != nil || updated.ConfigHash != expected || updated.Revision == current.Revision {
		return ErrSelectionSuperseded
	}
	return nil
}
