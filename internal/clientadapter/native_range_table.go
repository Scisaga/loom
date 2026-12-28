package clientadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	P "loom/protocol"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"loom/internal/control"
)

const runtimeRangeTableKey = "loom_internet_ranges"
const runtimeRangeTablePath = "/loom/internet-ranges"

// RuntimeDocument decodes the disposable host projection. Host and resource
// edits never inspect individual Internet rules. Keep their exact JSON in the
// document for the native range table and its independent digest check.
func RuntimeDocument(config string) (map[string]any, error) {
	doc := make(map[string]any)
	err := eachRuntimeField(config, func(name string, raw json.RawMessage) error {
		if name == runtimeRangeTableKey {
			doc[name] = raw
			return nil
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		doc[name] = value
		return nil
	})
	if err != nil {
		return nil, err
	}
	return doc, nil
}

func runtimeJSONFields(config string) (map[string]json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	err := eachRuntimeField(config, func(name string, raw json.RawMessage) error { fields[name] = raw; return nil })
	if err != nil {
		return nil, err
	}
	return fields, nil
}

// ReadValue checks nested objects, including duplicate names. Take field
// slices from our own input using the decoder offsets. The decoder's returned
// value itself is only valid until the next read.
func eachRuntimeField(config string, visit func(string, json.RawMessage) error) error {
	return eachObjectField([]byte(config), func(name string, value json.RawMessage) error {
		if name == runtimeRangeTableKey && value[0] != '{' {
			return errors.New("invalid runtime range table")
		}
		return visit(name, value)
	})
}

func eachObjectField(body []byte, visit func(string, json.RawMessage) error) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(body))
	start, err := dec.ReadToken()
	if err != nil || start.Kind() != '{' {
		return errors.New("invalid runtime object")
	}

	for dec.PeekKind() != '}' {
		key, err := dec.ReadToken()
		if err != nil {
			return err
		}
		name := key.String()
		raw, err := dec.ReadValue()
		if err != nil {
			return err
		}
		end := int(dec.InputOffset())
		if err := visit(name, body[end-len(raw):end:end]); err != nil {
			return err
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return errors.New("trailing runtime content")
	}
	return nil
}

func sameNativeRangeServices(a, b json.RawMessage) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if bytes.Equal(a, b) {
		return true
	}
	// The two documents already own their rule bytes. Compare their
	// decoded service names without copying either set of nested values.
	services := make(map[string]struct{})
	if err := eachObjectField(a, func(id string, _ json.RawMessage) error {
		services[id] = struct{}{}
		return nil
	}); err != nil {
		return false
	}
	err := eachObjectField(b, func(id string, _ json.RawMessage) error {
		if _, ok := services[id]; !ok {
			return errors.New("different runtime range service")
		}
		delete(services, id)
		return nil
	})
	return err == nil && len(services) == 0
}

// A table is independent of local facilities, selector permissions and sender
// descriptions. Only the complete native configuration and the range endpoint
// need its contents. Keep it out of the intervening edits and comparisons.
func splitRuntimeRanges(source string) (string, json.RawMessage, error) {
	fields, err := runtimeJSONFields(source)
	if err != nil {
		return "", nil, err
	}
	table := fields[runtimeRangeTableKey]
	if table == nil {
		return source, nil, nil
	}
	delete(fields, runtimeRangeTableKey)
	body, err := json.Marshal(fields)
	return string(body), table, err
}

func withRuntimeRangeTable(host string, table json.RawMessage) (string, error) {
	fields, err := runtimeJSONFields(host)
	if err != nil {
		return "", err
	}
	if fields[runtimeRangeTableKey] != nil {
		return "", errors.New("host edit supplied a runtime range table")
	}
	if table == nil {
		return host, nil
	}
	fields[runtimeRangeTableKey] = table
	body, err := json.Marshal(fields)
	return string(body), err
}

func nativeRangeDigest(table json.RawMessage) (jsontext.Value, string, error) {
	if table == nil {
		return nil, "", nil
	}
	// The native process hashes encoding/json output. Rule values are
	// canonical ASCII, but Service IDs may contain HTML or JS separators.
	canonical := jsontext.Value(table)
	if err := canonical.Canonicalize(jsontext.EscapeForHTML(true), jsontext.EscapeForJS(true)); err != nil {
		return nil, "", err
	}
	// JSON canonical order and native UTF-8 key order can differ only
	// with supplementary code points. Preserve duplicate-name rejection
	// above before sorting such a table through the native map encoder.
	// Valid UTF-8 uses one of five leading bytes for those characters.
	// IndexByte skips the large ASCII rule arrays without decoding each rune.
	for lead := byte(0xf0); lead <= 0xf4; lead++ {
		if bytes.IndexByte(canonical, lead) < 0 {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(canonical, &fields); err != nil {
			return nil, "", err
		}
		body, err := json.Marshal(fields)
		if err != nil {
			return nil, "", err
		}
		canonical = body
		break
	}
	return canonical, control.ReleaseDigest(canonical), nil
}

func (selector *HTTPSelector) confirmRuntimeRangeTable(ctx context.Context, canonical jsontext.Value, expected string, apply bool) error {
	return selector.updateRuntimeTable(ctx, canonical, expected, "", apply)
}

func (selector *HTTPSelector) updateRuntimeTable(ctx context.Context, canonical jsontext.Value, expected, prior string, apply bool) error {
	if canonical == nil {
		return nil
	}
	body, err := selector.request(ctx, http.MethodGet, runtimeRangeTablePath, nil)
	if err != nil {
		return err
	}
	current, err := decodeReceiverReadback(body)
	if err != nil || current.ConfigHash == expected {
		return err
	}
	if !apply || prior != "" && current.ConfigHash != prior {
		return ErrSelectionSuperseded
	}
	// Only the revision needs encoding. Send the exact validated table
	// whose digest is checked after the write and on the independent GET.
	revision, err := json.Marshal(current.Revision)
	if err != nil {
		return err
	}
	const prefix, middle = `{"expected_revision":`, `,"ranges":`
	update := make([]byte, 0, len(prefix)+len(revision)+len(middle)+len(canonical)+1)
	update = append(update, prefix...)
	update = append(update, revision...)
	update = append(update, middle...)
	update = append(update, canonical...)
	update = append(update, '}')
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

// Only the canonical per-Service selectors and their one dispatcher are
// replaceable. Never erase a listener, capture rule, receiver or local adapter
// from the comparison just because its tag resembles a service ID.
type internetDispatch struct {
	owner     string
	selectors map[string]map[string]any
	entries   []any
}

func splitInternetDispatch(document map[string]any, table json.RawMessage) (internetDispatch, error) {
	bad := errors.New("invalid scoped Internet dispatch")
	var result internetDispatch
	ranges := make(map[string]bool)
	if err := eachObjectField(table, func(id string, _ json.RawMessage) error {
		ranges[id] = true
		return nil
	}); err != nil {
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
				!ranges[id] || result.selectors[tag] != nil || validateAccessMemberReferences(entry) != nil {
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

// Only the validated dispatcher may change when a Service is added or removed.
// Keep the prepared host's network boundaries and all unrelated facilities.
func replaceInternetDispatch(host string, previous, current *RuntimeConfig) (string, error) {
	left, err := RuntimeDocument(host)
	if err != nil {
		return "", err
	}
	right, err := RuntimeDocument(current.host)
	if err != nil {
		return "", err
	}
	a, err := splitInternetDispatch(left, json.RawMessage(previous.ranges))
	if err != nil {
		return "", err
	}
	b, err := splitInternetDispatch(right, json.RawMessage(current.ranges))
	if err != nil || a.owner == "" || b.owner != "" && a.owner != b.owner {
		return "", errors.New("inconsistent Internet scope owner")
	}
	left["outbounds"] = append(left["outbounds"].([]any), b.entries...)
	body, err := json.Marshal(left)
	return string(body), err
}
