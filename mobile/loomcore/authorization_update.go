package loomcore

import (
	"context"
	"encoding/json"
	"errors"
	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/protocol"
	"time"
)

func (c *AndroidRuntimeConfig) valid() bool { return c != nil && c.runtime != nil }

var errMissingRuntime = errors.New("missing Android runtime projection")

// NewAndroidRuntimeResourcesRequest owns cancellable description installation. It
// runs outside the host configuration lock and never accepts authority itself.
func NewAndroidRuntimeResourcesRequest(source *AndroidRuntimeConfig, running string) (*AndroidDeviceRequest, error) {
	if !source.valid() {
		return nil, errMissingRuntime
	}
	selector, err := clientadapter.NewHostSelector(running)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(androidNetworkContext(), 8*time.Second)
	return &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		ready, err := selector.ReconcileRuntimeResources(ctx, source.runtime.Host())
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Description installation cannot undo the already confirmed permissions.
		// Its failure remains unknown and is retried from the current source.
		current := source.runtime.Confirm(ctx, selector, source.runtime.Host()) == nil
		result := clientadapter.RuntimeApplication{Supported: true, PermissionCurrent: current, ResourcesReady: err == nil && ready, Config: running}
		return json.Marshal(result)
	}}, nil
}

// ExpectedRangeDigest exposes only the expected hash to local contract
// fixtures. It carries no native revision or confirmation.
func (c *AndroidRuntimeConfig) ExpectedRangeDigest() (string, error) {
	if !c.valid() {
		return "", errMissingRuntime
	}
	return c.runtime.ExpectedRangeDigest(), nil
}

// AndroidNativeResourceBase is a Go-only handoff. The generic option parser
// sees only the host. The native constructor receives its own rule slices and
// still validates, indexes and reports the actual table it installs.
func AndroidNativeResourceBase(config *AndroidRuntimeConfig) (string, map[string]protocol.InternetRangeManifest, error) {
	if !config.valid() {
		return "", nil, errMissingRuntime
	}
	host, err := clientadapter.NativeResourceBase(config.runtime.Host())
	if err != nil || config.ranges == nil {
		return host, nil, err
	}
	table := make(map[string]protocol.InternetRangeManifest, len(config.ranges))
	for id, content := range config.ranges {
		table[id] = content.Manifest()
	}
	return host, table, nil
}

func NewAndroidSelectionResourcesRequest(source *AndroidRuntimeConfig, host string, body []byte) (*AndroidDeviceRequest, error) {
	if !source.valid() {
		return nil, errMissingRuntime
	}
	var desired clientmodel.Selection
	if err := decodeStrictJSON(body, 1<<20, &desired); err != nil {
		return nil, err
	}
	if err := clientmodel.ValidateAccessSelection(desired); err != nil {
		return nil, err
	}
	selector, err := clientadapter.NewHostSelector(host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(androidNetworkContext(), 8*time.Second)
	return &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		ready, err := selector.PrepareSelectionResources(ctx, desired)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		current := source.runtime.Confirm(ctx, selector, host) == nil
		return json.Marshal(map[string]bool{"supported": true, "permission_current": current, "resources_ready": err == nil && ready})
	}}, nil
}

// NewAndroidRuntimeAuthorizationRequest gives the host real cancellation and
// join for its serialized permission call, without accepting identity itself.
func NewAndroidRuntimeAuthorizationRequest(beforeSource, afterSource *AndroidRuntimeConfig, running string) (*AndroidDeviceRequest, error) {
	if !beforeSource.valid() || !afterSource.valid() {
		return nil, errMissingRuntime
	}
	ctx, cancel := context.WithTimeout(androidNetworkContext(), 5*time.Second)
	return &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		result, err := afterSource.runtime.Apply(ctx, beforeSource.runtime, running)
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	}}, nil
}
