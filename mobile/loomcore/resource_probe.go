package loomcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/protocol"
)

func androidSelectedCandidates(view control.DeviceExecution, body, memoryBody []byte, generation string) (map[string]clientmodel.Selection, []string, error) {
	var selections []androidSelection
	if err := decodeStrictJSON(body, 1<<20, &selections); err != nil {
		return nil, nil, err
	}
	if selections == nil {
		return nil, nil, errors.New("Android selector readback is missing")
	}
	var memory map[string]clientmodel.SelectionMemory
	if len(memoryBody) > 0 {
		if err := decodeStrictJSON(memoryBody, 1<<20, &memory); err != nil {
			return nil, nil, err
		}
	}
	routes := map[string]control.RouteCandidate{}
	for _, route := range view.Routes {
		routes[route.ID] = route
	}
	current := map[string]clientmodel.Selection{}
	selected := make([]string, 0, len(selections))
	for _, value := range selections {
		route, found := routes[value.CandidateID]
		if !found || clientmodel.CandidateSelectorScope(clientmodel.RouteCandidate{Scope: route.Scope}) != value.Scope || current[value.Scope].CandidateID != "" {
			return nil, nil, errors.New("Android selector readback is outside the current authorization")
		}
		for target, id := range value.Targets {
			_, _, _, targetErr := protocol.ParseConnectionTargetKey(target)
			if candidate, exists := routes[id]; !exists || targetErr != nil || candidate.PolicyID != route.PolicyID {
				return nil, nil, errors.New("target priority is outside the actual Policy")
			}
		}
		actual := clientmodel.Selection{Scope: value.Scope, PolicyID: route.PolicyID, CandidateID: value.CandidateID, Targets: value.Targets}
		current[value.Scope] = actual
		for _, id := range clientmodel.MeasurementCandidates(actual, memory[value.Scope], generation) {
			if candidate, allowed := routes[id]; allowed && candidate.PolicyID == route.PolicyID &&
				clientmodel.CandidateSelectorScope(clientmodel.RouteCandidate{Scope: candidate.Scope}) == value.Scope {
				selected = append(selected, id)
			}
		}
	}
	slices.Sort(selected)
	return current, slices.Compact(selected), nil
}

// AndroidMeasurementObserver receives original sample completions serially.
// Diagnostic is a log-only callback from the actual shared measurement flight;
// it may be concurrent and never commits samples or runtime state.
type AndroidMeasurementObserver interface {
	Completed(body []byte) error
	Calibrated(body []byte) error
	Diagnostic(line string) error
	NextCheck(atMillis int64)
}

// NewAndroidFirstHopRequest reuses the cancellable call used for private I/O.
// The host rechecks its current runtime inputs before committing each delta.
func NewAndroidFirstHopRequest(stateBody, selectionsBody, previousBody, memoryBody, currentBody, nativeBody, linksBody []byte, generation string, prioritize, interactive, allowBackupBackoff bool, observer AndroidMeasurementObserver) (*AndroidDeviceRequest, error) {
	state, projection, err := androidStateReads.routing(stateBody)
	if err != nil {
		return nil, err
	}
	// gomobile borrows byte-array arguments only for this constructor call.
	// Run is a separate call, so its deferred inputs must be owned by Go.
	selectionsBody = bytes.Clone(selectionsBody)
	previousBody = bytes.Clone(previousBody)
	memoryBody = bytes.Clone(memoryBody)
	currentBody = bytes.Clone(currentBody)
	nativeBody = bytes.Clone(nativeBody)
	linksBody = bytes.Clone(linksBody)
	ctx, cancel := context.WithCancel(androidNetworkContext())
	return &AndroidDeviceRequest{ctx: ctx, cancel: cancel, run: func(ctx context.Context) ([]byte, error) {
		return projection.observeAndroidFirstHops(ctx, state, selectionsBody, previousBody, memoryBody, generation, prioritize, interactive, allowBackupBackoff, time.Now,
			currentBody, nativeBody, linksBody, observer)
	}}, nil
}

// The graph is reusable. Its evidence must still match the current owner,
// generation and exact first-hop credentials on every read.
func (first androidFirstHops) readObservations(body []byte, identity, generation string) ([]control.Observation, error) {
	if len(body) == 0 {
		return []control.Observation{}, nil
	}
	cached, err := clientadapter.ReadResourceObservationCache(body, identity, generation)
	if err != nil {
		return nil, err
	}
	return clientadapter.RetainResourceObservations(first.probes, cached, generation), nil
}

func (projection *androidRouteProjection) observeAndroidFirstHops(ctx context.Context, state deviceclient.State, selectionsBody, previousBody, memoryBody []byte, generation string, prioritize, interactive, allowBackupBackoff bool, now func() time.Time, currentBody, nativeBody, linksBody []byte, observer AndroidMeasurementObserver) ([]byte, error) {
	if !projection.matches(state) {
		return nil, errors.New("Android first-hop sampling requires the current View and preference")
	}
	preference := androidPreference(state)
	execution, err := projection.execution()
	if err != nil {
		return nil, err
	}
	current, required, err := androidSelectedCandidates(execution, selectionsBody, memoryBody, generation)
	if err != nil {
		return nil, err
	}
	first, err := projection.firstHops()
	if err != nil {
		return nil, err
	}
	probes, byCandidate := first.probes, first.byCandidate
	identity, err := clientadapter.ResourceCacheIdentity(*state.LKG)
	if err != nil {
		return nil, err
	}
	previous, err := first.readObservations(previousBody, identity, generation)
	if err != nil {
		return nil, err
	}
	diagnostic, err := clientadapter.NativeDiagnosticContext(ctx, androidLocalRuntimeSecret(state), nil)
	if err != nil {
		return nil, err
	}
	if observer != nil {
		diagnostic = clientadapter.WithEchoDiagnosticLog(diagnostic, func(line string) { _ = observer.Diagnostic(line) })
	}
	var recovery *clientadapter.TCPRecoveryInput
	if len(currentBody) > 0 && len(nativeBody) > 0 && !bytes.Equal(bytes.TrimSpace(nativeBody), []byte("[]")) && len(memoryBody) > 0 {
		inputs, current, decodeErr := decodeAndroidRoutingSamples(nil, currentBody, nil, linksBody, memoryBody, generation)
		if decodeErr != nil {
			return nil, decodeErr
		}
		if err := decodeStrictJSON(nativeBody, clientadapter.NativeObservationReadbackLimit, &inputs.NativeObservations); err != nil {
			return nil, err
		}
		prepared, err := projection.inputs()
		if err != nil {
			return nil, err
		}
		inputs.Preference, inputs.Graphs = preference, prepared.graphs
		inputs.NativeExecutionSpec = prepared.nativeSpec
		nativeSelector, err := clientadapter.NativeDiagnosticSelector(diagnostic)
		if err != nil {
			return nil, err
		}
		actual := current[control.AccessSelectorScope]
		actual.Scope = control.AccessSelectorScope
		if clientadapter.NativeBindingMatches(inputs.SelectionMemory[control.AccessSelectorScope], actual, generation, inputs.NativeExecutionSpec) {
			recovery = &clientadapter.TCPRecoveryInput{Selector: nativeSelector, Routes: prepared.routes, State: inputs}
			recovery.Progress = func(batch []clientmodel.Observation) error {
				if observer == nil {
					return nil
				}
				body, err := json.Marshal(batch)
				if err != nil {
					return err
				}
				return observer.Calibrated(body)
			}
		}
	}
	timing := clientadapter.DefaultMeasurementTiming
	if allowBackupBackoff {
		timing.Standby = clientadapter.StandbyPaused
		if prioritize {
			timing.Standby = clientadapter.StandbyWithActive
		}
		timing.BackupFirstHopSpecs = androidBackupFirstHops(diagnostic, execution, byCandidate, current, required, previous, linksBody, now(), timing, clientadapter.ObserveMultipath)
	}
	var selected []string
	// A quiet interactive device can defer unused alternatives while checking
	// the selected and pending entrances at their active cadence.
	if prioritize || interactive {
		selected = required
	}
	// A confirmed, stable selection can use the scheduler's original
	// deadlines during continuous traffic as well. Recovery jobs, due
	// work and expired observations still bound the next check.
	if observer != nil && (!prioritize || allowBackupBackoff) {
		diagnostic = clientadapter.WithMeasurementNextCheck(diagnostic, func(next time.Time) {
			observer.NextCheck(next.UnixMilli())
		})
	}
	var progress func([]control.Observation) error
	if observer != nil {
		progress = func(batch []control.Observation) error {
			body, err := clientadapter.EncodeResourceObservationCache(identity, clientadapter.MergeNodeMeasurements(nil, batch))
			if err != nil {
				return err
			}
			return observer.Completed(body)
		}
	}
	values, err := clientadapter.ObserveFirstHopsWithTiming(diagnostic, execution, probes, selected, previous, generation, now, timing, progress, recovery)
	if err != nil {
		return nil, err
	}
	// The scheduler returns only current probes and matching original samples.
	return clientadapter.EncodeResourceObservationCache(identity, values)
}
