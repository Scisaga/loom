package clientadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"loom/internal/control"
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

func withRuntimeRangeTable(running, after string) (string, error) {
	desired, err := runtimeRangeTable(after)
	if err != nil || desired == nil {
		return running, err
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(running), &document); err != nil {
		return "", err
	}
	document[runtimeRangeTableKey] = desired
	body, err := json.Marshal(document)
	return string(body), err
}

func (selector *HTTPSelector) confirmRuntimeRangeTable(ctx context.Context, source string, apply bool) error {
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
