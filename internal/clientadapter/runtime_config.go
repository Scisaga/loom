package clientadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"

	"loom/internal/control"
)

// RuntimeConfig keeps the range projection with the exact host render that
// produced it. It is immutable, scoped to its caller and owns no native state.
// A successful digest computation never substitutes for a native readback.
type RuntimeConfig struct {
	host     string
	ranges   jsontext.Value
	expected string
}

func parseRuntimeConfig(source string) (*RuntimeConfig, error) {
	host, table, err := splitRuntimeRanges(source)
	if err != nil {
		return nil, err
	}
	return runtimeConfig(host, table)
}

func runtimeConfig(host string, table json.RawMessage) (*RuntimeConfig, error) {
	canonical, expected, err := nativeRangeDigest(table)
	if err != nil {
		return nil, err
	}
	return &RuntimeConfig{host: host, ranges: canonical, expected: expected}, nil
}

// Equal bytes include the exact Service bindings. Share only immutable
// table storage, never previous permissions, host state or a readback.
func runtimeWithCanonicalTable(host string, table jsontext.Value, previous *RuntimeConfig) *RuntimeConfig {
	current := &RuntimeConfig{host: host, ranges: table}
	if table == nil {
		return current
	}
	if previous != nil && bytes.Equal(previous.ranges, table) {
		current.ranges, current.expected = previous.ranges, previous.expected
	} else {
		current.expected = control.ReleaseDigest(table)
	}
	return current
}

// Host excludes the table, which is never needed for local selector access.
func (r *RuntimeConfig) Host() string { return r.host }

// ExpectedRangeDigest identifies the projected table. Only a readback from
// the running selector can establish what the native process installed.
func (r *RuntimeConfig) ExpectedRangeDigest() string { return r.expected }

// WithRangeTable completes a prepared capture for a supervised process.
// The captured host must not supply a table of its own.
func (r *RuntimeConfig) WithRangeTable(host string) (string, error) {
	return withRuntimeRangeTable(host, json.RawMessage(r.ranges))
}

func (r *RuntimeConfig) NativeResourceBase() (string, error) {
	return nativeResourceBase(r.host, json.RawMessage(r.ranges))
}

// Apply uses a prepared host from the same session, retaining its network
// boundaries. Only a successful application may pair the result with r.
func (r *RuntimeConfig) Apply(ctx context.Context, previous *RuntimeConfig, running string) (RuntimeApplication, error) {
	selector, err := NewHostSelector(running)
	if err != nil {
		return RuntimeApplication{Config: running}, err
	}
	return r.apply(ctx, selector, previous, running, running, false)
}

func (r *RuntimeConfig) apply(ctx context.Context, selector *HTTPSelector, previous *RuntimeConfig, running, prepared string, complete bool) (RuntimeApplication, error) {
	result := RuntimeApplication{Config: running}
	if previous == nil || r == nil {
		return result, errors.New("missing runtime source")
	}
	next, hot, err := prepareRuntimeHost(previous, r, prepared)
	if err != nil || !hot {
		return result, err
	}
	if complete {
		next, err = r.WithRangeTable(next)
		if err != nil {
			return result, err
		}
	}
	if !sameNativeRangeServices(json.RawMessage(previous.ranges), json.RawMessage(r.ranges)) {
		// Native membership replacement starts new scopes at reject. Require
		// the previous table or an already installed target before changing grants.
		if err = selector.updateRuntimeTable(ctx, r.ranges, r.expected, previous.expected, true); err != nil {
			return result, err
		}
	}
	return r.applyAuthorization(ctx, selector, running, next)
}

// NewHostSelector requires a compact projection. Range content may only
// come from the corresponding immutable runtime configuration.
func NewHostSelector(host string) (*HTTPSelector, error) {
	document, err := RuntimeDocument(host)
	if err != nil {
		return nil, err
	}
	if document[runtimeRangeTableKey] != nil {
		return nil, errors.New("prepared host supplied an independent range table")
	}
	return newHTTPSelector(host, document)
}

// Confirm checks the native state again after each resource operation.
func (r *RuntimeConfig) Confirm(ctx context.Context, selector *HTTPSelector, host string) error {
	if _, err := selector.readRuntimePermissions(ctx, host); err != nil {
		return err
	}
	return selector.confirmRuntimeRangeTable(ctx, r.ranges, r.expected, false)
}
