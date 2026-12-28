package clientadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
)

// Changes to the set of owned Hy2 sockets are independent of permissions on
// sockets that survive the edit. Align just those tags for the usual complete
// facility check. In particular this cannot conceal a moved socket or a change
// to any unrelated inbound.
func listenerDelta(before, after string) (string, []string, []any, error) {
	old, err := RuntimeDocument(before)
	if err != nil {
		return "", nil, nil, err
	}
	next, err := RuntimeDocument(after)
	if err != nil {
		return "", nil, nil, err
	}
	type entries map[string]any
	index := func(doc entries) (entries, []any, error) {
		managed := entries{}
		seen := map[string]bool{}
		var rest []any
		if doc["inbounds"] == nil {
			return managed, rest, nil
		}
		raw, ok := doc["inbounds"].([]any)
		if !ok {
			return nil, nil, errors.New("invalid receiving facilities")
		}
		for _, v := range raw {
			item, _ := v.(map[string]any)
			tag, _ := item["tag"].(string)
			if tag != "" && seen[tag] {
				return nil, nil, errors.New("duplicate receiving facility")
			}
			seen[tag] = true
			if item["type"] != "hysteria2" || item["execution"] == nil || !strings.HasPrefix(tag, "resource:") {
				rest = append(rest, v)
				continue
			}
			managed[tag] = v
		}
		return managed, rest, nil
	}
	a, rest, err := index(old)
	if err != nil {
		return "", nil, nil, err
	}
	b, kept, err := index(next)
	if err != nil {
		return "", nil, nil, err
	}
	if !reflect.DeepEqual(rest, kept) {
		return before, nil, nil, nil
	}
	remove := []string{}
	add := []any{}
	for tag := range a {
		if b[tag] == nil {
			remove = append(remove, tag)
		}
	}
	slices.Sort(remove)
	aligned := []any{}
	inbounds, _ := next["inbounds"].([]any)
	for _, v := range inbounds {
		item, _ := v.(map[string]any)
		tag, _ := item["tag"].(string)
		if b[tag] != nil {
			if a[tag] != nil {
				v = a[tag]
			} else {
				add = append(add, v)
			}
		}
		aligned = append(aligned, v)
	}
	if len(add)+len(remove) == 0 {
		return before, nil, nil, nil
	}
	old["inbounds"] = aligned
	if next["inbounds"] == nil {
		delete(old, "inbounds")
	}
	slices.SortFunc(add, func(a, b any) int {
		return strings.Compare(a.(map[string]any)["tag"].(string), b.(map[string]any)["tag"].(string))
	})
	raw, err := json.Marshal(old)
	return string(raw), remove, add, err
}

// ApplyReceivingAuthorization is the Linux supervisor's edit of the same
// certified runtime. Leave the immutable range projection in Go while
// comparing listeners. A successful socket update is not a permission receipt.
func (s *HTTPSelector) ApplyReceivingAuthorization(ctx context.Context, before, after string) (RuntimeApplication, error) {
	if before == after {
		return s.ApplyRuntimeAuthorization(ctx, before, after, before)
	}
	result := RuntimeApplication{Config: before}
	old, err := parseRuntimeConfig(before)
	if err != nil {
		return result, err
	}
	next, err := parseRuntimeConfig(after)
	if err != nil {
		return result, err
	}
	aligned, remove, add, err := listenerDelta(old.host, next.host)
	if err != nil {
		return result, err
	}
	if len(remove)+len(add) == 0 {
		return next.apply(ctx, s, old, before, old.host, true)
	}
	old = &RuntimeConfig{host: aligned, ranges: old.ranges, expected: old.expected}
	// Check all surviving facilities, range transitions and permission
	// projections before allowing the first mutation in the native process.
	if _, ok, err := prepareRuntimeHost(old, next, aligned); err != nil || !ok {
		return result, err
	}
	body, err := s.request(ctx, http.MethodGet, "/loom/resources", nil)
	if err != nil {
		return result, err
	}
	state, err := decodeResourceReadback(body)
	if err != nil {
		return result, err
	}
	change, err := json.Marshal(map[string]any{"expected_revision": state.Revision, "authorization_revisions": state.AuthorizationRevisions, "remove": remove, "add": add})
	if err != nil {
		return result, err
	}
	if _, err = s.request(ctx, http.MethodPost, "/loom/resources", change); err != nil {
		return result, err
	}
	return next.apply(ctx, s, old, before, aligned, true)
}
