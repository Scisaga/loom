package loomcore

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"time"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

// AndroidLinkObservationSnapshot is the verified, disposable merge base for one
// recipient View. Its cursor and original samples travel together.
type AndroidLinkObservationSnapshot struct {
	batch          control.DeviceLinkObservations
	visibility     androidPolicyVisibility
	samplesChanged bool
}

func (snapshot *AndroidLinkObservationSnapshot) Matches(deviceID, viewDigest string) bool {
	return snapshot.batch.DeviceID == deviceID && snapshot.batch.ViewDigest == viewDigest
}

// ChangedObservations returns nil when the request's exact base already has
// these records. An empty replacement is encoded as [].
func (snapshot *AndroidLinkObservationSnapshot) ChangedObservations() ([]byte, error) {
	if !snapshot.samplesChanged {
		return nil, nil
	}
	return control.CanonicalEncode(snapshot.batch.Observations)
}

func (snapshot *AndroidLinkObservationSnapshot) HiddenPolicies() []byte {
	return bytes.Clone(snapshot.visibility.body)
}

// AndroidLinkObservationRequest owns the cancellable private batch fetch and
// its immutable input. The host still owns the runtime commit.
type AndroidLinkObservationRequest struct {
	ctx      context.Context
	cancel   context.CancelFunc
	state    deviceclient.State
	previous *AndroidLinkObservationSnapshot
}

func NewAndroidLinkObservationRequest(body []byte, previous *AndroidLinkObservationSnapshot) (*AndroidLinkObservationRequest, error) {
	state, err := decodeState(body)
	if err != nil {
		return nil, err
	}
	if state.LKG == nil {
		return nil, errors.New("shared observations require an accepted configuration")
	}
	if previous != nil && (!previous.Matches(state.LKG.View.DeviceID, state.LKG.ViewDigest) ||
		previous.batch.NetworkID != state.LKG.View.NetworkID) {
		previous = nil
	}
	ctx, cancel := context.WithTimeout(androidNetworkContext(), 3*time.Second)
	return &AndroidLinkObservationRequest{ctx: ctx, cancel: cancel, state: state, previous: previous}, nil
}

func (request *AndroidLinkObservationRequest) Cancel() { request.cancel() }

func (request *AndroidLinkObservationRequest) Run() (*AndroidLinkObservationSnapshot, error) {
	defer request.cancel()
	var base *control.DeviceLinkObservations
	if request.previous != nil {
		base = &request.previous.batch
	}
	batch, err := deviceclient.FetchLinkObservations(request.ctx, &androidIdentity{state: request.state}, base)
	if err != nil {
		return nil, err
	}
	snapshot, err := projectAndroidLinkObservationSnapshot(request.state.LKG.View, batch, request.previous, time.Now())
	if err != nil {
		return nil, err
	}
	if err := request.ctx.Err(); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func projectAndroidLinkObservationSnapshot(view control.DeviceView, batch control.DeviceLinkObservations, previous *AndroidLinkObservationSnapshot, now time.Time) (*AndroidLinkObservationSnapshot, error) {
	snapshot := &AndroidLinkObservationSnapshot{batch: batch, samplesChanged: true}
	if previous != nil && previous.Matches(batch.DeviceID, batch.ViewDigest) && previous.batch.NetworkID == batch.NetworkID &&
		reflect.DeepEqual(previous.batch.Observations, batch.Observations) {
		snapshot.batch.Observations = previous.batch.Observations
		snapshot.samplesChanged = false
		if previous.visibility.covers(now.UnixMilli()) {
			snapshot.visibility = previous.visibility
			return snapshot, nil
		}
	}
	visibility, err := projectAndroidPolicyVisibility(view, snapshot.batch.Observations, now)
	if err != nil {
		return nil, err
	}
	snapshot.visibility = visibility
	return snapshot, nil
}
