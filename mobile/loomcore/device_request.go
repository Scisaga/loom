package loomcore

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

// AndroidDeviceRequest owns one cancellable private I/O call, never a profile
// or persistent state. The host rechecks the current record before committing.
type AndroidDeviceRequest struct {
	mu                   sync.Mutex
	ctx                  context.Context
	cancel               context.CancelFunc
	run                  func(context.Context) ([]byte, error)
	stoppedReportBinding []byte
}

// ReportBinding is an owned, read-only public projection of a prepared stopped
// report. It proves no delivery; only Run's existing authenticated ACK can do so.
func (request *AndroidDeviceRequest) ReportBinding() []byte {
	return append([]byte(nil), request.stoppedReportBinding...)
}

// The mobile bridge may retain the request after its one call. Transfer
// ownership of the closure to the caller so a finished bridge handle cannot
// keep a decoded profile or an observer alive. Never hold the lock over I/O.
func (request *AndroidDeviceRequest) takeRun() func(context.Context) ([]byte, error) {
	request.mu.Lock()
	defer request.mu.Unlock()
	run := request.run
	request.run = nil
	return run
}

func (request *AndroidDeviceRequest) Cancel() {
	request.cancel()
	request.takeRun()
}

func (request *AndroidDeviceRequest) Run() ([]byte, error) {
	run := request.takeRun()
	if err := request.ctx.Err(); err != nil {
		return nil, err
	}
	if run == nil {
		return nil, errors.New("Android device request already started")
	}
	defer request.cancel()
	return run(request.ctx)
}

// NewAndroidConfigurationRequest fetches the signed envelope only. Accepting it
// against the latest protected record preserves concurrent report reservations.
func NewAndroidConfigurationRequest(body []byte, waitForChange bool, round int64) (*AndroidDeviceRequest, error) {
	return NewAndroidConfigurationRequestWithRanges(body, waitForChange, round, "")
}

func NewAndroidConfigurationRequestWithRanges(body []byte, waitForChange bool, round int64, rangeDirectory string) (*AndroidDeviceRequest, error) {
	if round < 0 {
		return nil, errors.New("configuration request round must be nonnegative")
	}
	state, err := decodeState(body)
	if err != nil {
		return nil, err
	}
	if state.LKG == nil {
		return nil, errors.New("configuration request requires an accepted LKG")
	}
	ctx, cancel := context.WithTimeout(androidUnderlayContext(waitForChange), 30*time.Second)
	return &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		var envelope control.DeviceViewEnvelope
		var err error
		store := &androidIdentity{state: state, rangeFiles: deviceclient.InternetRangeFiles(rangeDirectory)}
		if waitForChange {
			envelope, err = deviceclient.AwaitConfiguration(ctx, store, uint64(round))
		} else {
			envelope, err = deviceclient.Fetch(ctx, store)
		}
		if err != nil {
			if errors.Is(err, deviceclient.ErrInternetRangeContentUnavailable) {
				if _, changed, acceptErr := deviceclient.AcceptSupersedingRangeAuthority(state, envelope); acceptErr != nil {
					return nil, acceptErr
				} else if changed {
					return androidConfigurationChange(*state.LKG, envelope)
				}
			}
			return nil, err
		}
		return androidConfigurationChange(*state.LKG, envelope)
	}}, nil
}

// Both values are owned outputs of the authenticated input/fetch boundaries.
// Full domain equality implies identical canonical bytes; ViewDigest alone
// cannot identify an unchanged member proof or fact frontier.
func androidConfigurationChange(previous, envelope control.DeviceViewEnvelope) ([]byte, error) {
	if reflect.DeepEqual(previous, envelope) {
		return nil, nil
	}
	return control.CanonicalEncode(envelope)
}

func NewAndroidEnrollmentRequest(body []byte) (*AndroidDeviceRequest, error) {
	return NewAndroidEnrollmentRequestWithRanges(body, "")
}

func NewAndroidEnrollmentRequestWithRanges(body []byte, rangeDirectory string) (*AndroidDeviceRequest, error) {
	state, err := decodeState(body)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(androidNetworkContext(), 30*time.Second)
	return &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		store := &androidIdentity{state: state, rangeFiles: deviceclient.InternetRangeFiles(rangeDirectory)}
		var callErr error
		if state.LKG == nil {
			_, callErr = deviceclient.Claim(ctx, store)
		} else {
			_, callErr = deviceclient.Resume(ctx, store)
		}
		if callErr != nil {
			return nil, callErr
		}
		return deviceclient.EncodeIdentityState(store.state)
	}}, nil
}
