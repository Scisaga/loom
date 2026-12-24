package loomcore

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/protocol"
)

type runtimeApplication struct {
	Schema                    int                                    `json:"schema"`
	PolicyID                  string                                 `json:"policy_id,omitempty"`
	ServiceID                 string                                 `json:"service_id,omitempty"`
	Selections                []runtimeSelection                     `json:"selections"`
	BlockedScopes             []string                               `json:"blocked_scopes"`
	Memory                    map[string]clientmodel.SelectionMemory `json:"memory"`
	LANPolicyIDs              map[string]string                      `json:"lan_policy_ids,omitempty"`
	ServicePolicyIDs          *map[string]string                     `json:"service_policy_ids,omitempty"`
	EnabledInternetServiceIDs *[]string                              `json:"enabled_internet_service_ids,omitempty"`
	BlockedPolicies           map[string]string                      `json:"blocked_policies"`
	NativeObservations        []clientmodel.Observation              `json:"native_observations"`
	NativeFixedExit           bool                                   `json:"native_fixed_exit"`
	RecheckWallMS             int64                                  `json:"recheck_wall_ms"`
	RecheckElapsedMS          int64                                  `json:"recheck_elapsed_ms"`
}

type runtimeSelection struct {
	PolicyID          string                          `json:"policy_id"`
	Choices           map[string]protocol.RouteChoice `json:"choices"`
	ExpectedPolicyID  string                          `json:"expected_policy_id"`
	ExpectedChoices   map[string]protocol.RouteChoice `json:"expected_choices"`
	ExpectedRevision  string                          `json:"expected_revision"`
	Selector          string                          `json:"selector"`
	Candidate         string                          `json:"candidate"`
	FinalExit         string                          `json:"final_exit"`
	Chain             []string                        `json:"chain,omitempty"`
	State             string                          `json:"state"`
	Targets           map[string]string               `json:"targets"`
	ExpectedCandidate string                          `json:"expected_candidate"`
	ExpectedTargets   map[string]string               `json:"expected_targets"`
	ForceCAS          bool                            `json:"force_cas"`
}

// AndroidRouteInputs holds only immutable topology and the saved preference.
// Every decision supplies its own actual selection, observations and clocks.
type AndroidRouteInputs struct {
	preference    clientmodel.Preference
	routes        []clientmodel.RouteCandidate
	graphs        []clientmodel.PolicyGraph
	scopes        []string
	byScope       map[string][]clientmodel.RouteCandidate
	graphsByScope map[string][]clientmodel.PolicyGraph
	nativeSpec    string
	serviceID     string
	fixedExit     bool
	targets       []string
}

func PrepareAndroidRoutes(stateBody []byte) (*AndroidRouteInputs, error) {
	_, projection, err := androidStateReads.routing(stateBody)
	if err != nil {
		return nil, err
	}
	return projection.inputs()
}

// Only the last authenticated View and preference can retain their expensive
// derived graph. Report reservations change neither. No samples, current
// choices, network generation, timers or native readbacks live here.
type androidRouteProjection struct {
	viewDigest string
	preference clientmodel.Preference
	execution  func() (control.DeviceExecution, error)
	inputs     func() (*AndroidRouteInputs, error)
	firstHops  func() (androidFirstHops, error)
}

type androidFirstHops struct {
	probes      []control.ResourceProbe
	byCandidate map[string]control.ResourceProbe
}

func (p *androidRouteProjection) matches(state deviceclient.State) bool {
	return state.LKG != nil && p.viewDigest == state.LKG.ViewDigest && p.preference.Equal(androidPreference(state))
}

// The caller must still supply the complete protected identity on every use.
// Only a cache-owned immutable copy may back the lazy calculations.
func (cache *androidStateReadCache) routing(body []byte) (deviceclient.State, *androidRouteProjection, error) {
	state, err := cache.decode(body, decodeAndroidIdentity)
	if err != nil {
		return deviceclient.State{}, nil, err
	}
	if state.LKG == nil {
		return deviceclient.State{}, nil, errors.New("no accepted Android authorization")
	}
	if len(body) <= androidStateReadLimit {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if cache.routes != nil && cache.routes.matches(state) {
			return state, cache.routes, nil
		}
		// A concurrent replacement can evict this read before the lock.
		for i := range cache.count {
			owned := cache.states[i]
			if owned.LKG != nil && owned.LKG.ViewDigest == state.LKG.ViewDigest && androidPreference(owned).Equal(androidPreference(state)) {
				cache.routes = newAndroidRouteProjection(owned)
				return state, cache.routes, nil
			}
		}
	}
	return state, newAndroidRouteProjection(state), nil
}

func newAndroidRouteProjection(state deviceclient.State) *androidRouteProjection {
	view, preference := state.LKG.View, androidPreference(state)
	execution := sync.OnceValues(func() (control.DeviceExecution, error) {
		return control.ProjectDeviceCandidates(view, clientmodel.MeasurementPolicies(preference, view))
	})
	return &androidRouteProjection{
		viewDigest: state.LKG.ViewDigest, preference: preference, execution: execution,
		inputs: sync.OnceValues(func() (*AndroidRouteInputs, error) {
			current, err := execution()
			if err != nil {
				return nil, err
			}
			return prepareAndroidRouteInputs(current, preference)
		}),
		firstHops: sync.OnceValues(func() (androidFirstHops, error) {
			current, err := execution()
			if err != nil {
				return androidFirstHops{}, err
			}
			probes, byCandidate, err := control.ProjectFirstHopProbes(current)
			return androidFirstHops{probes, byCandidate}, err
		}),
	}
}

func prepareAndroidRouteInputs(current control.DeviceExecution, preference clientmodel.Preference) (*AndroidRouteInputs, error) {
	view := current.DeviceView
	routes, graphs, err := clientadapter.AccessRoutingInputsFromExecution(current, current.SelectedPolicyIDs)
	if err != nil {
		return nil, err
	}
	spec, err := clientadapter.NativeExecutionSpec(view, routes, graphs, preference.PolicyID)
	if err != nil {
		return nil, err
	}
	targets := map[string][]string{}
	for _, policy := range view.Policies {
		if policy.ID != preference.PolicyID {
			continue
		}
		for _, service := range view.Services {
			if service.ID == policy.ServiceID {
				targets[service.Scope()] = service.ProbeURLs
				break
			}
		}
		break
	}
	return newAndroidRouteInputs(preference, routes, graphs, clientmodel.SelectorScopes(view), targets, spec)
}

func newAndroidRouteInputs(preference clientmodel.Preference, routes []clientmodel.RouteCandidate, graphs []clientmodel.PolicyGraph, scopes []string, targets map[string][]string, spec string) (*AndroidRouteInputs, error) {
	scopes, byScope, err := clientadapter.Scopes(routes, scopes...)
	if err != nil {
		return nil, err
	}
	p := &AndroidRouteInputs{preference: preference, routes: routes, graphs: graphs, scopes: scopes, byScope: byScope,
		graphsByScope: make(map[string][]clientmodel.PolicyGraph), nativeSpec: spec}
	policyScopes := make(map[string]string)
	primaryFound := false
	for _, route := range routes {
		policyScopes[route.PolicyID] = clientmodel.CandidateSelectorScope(route)
		if !primaryFound && route.PolicyID == preference.PolicyID {
			primaryFound = true
			_, p.serviceID, _ = strings.Cut(route.Scope, ":")
			p.fixedExit, p.targets = route.FixedExit, targets[route.Scope]
		}
	}
	for _, graph := range graphs {
		if scope, ok := policyScopes[graph.PolicyID]; ok {
			p.graphsByScope[scope] = append(p.graphsByScope[scope], graph)
		}
	}
	return p, nil
}

// EvaluateAndroidRoutes also serves single, full-view evaluations.
func EvaluateAndroidRoutes(stateBody, observationsBody, currentBody []byte,
	generation string, nowMS int64, resourcesBody, linksBody, memoryBody []byte, monotonicMS int64, nativeBody, nativeEventsBody []byte) ([]byte, error) {
	p, err := PrepareAndroidRoutes(stateBody)
	if err != nil {
		return nil, err
	}
	return p.Evaluate("", observationsBody, currentBody, generation, nowMS, resourcesBody, linksBody, memoryBody, monotonicMS, nativeBody, nativeEventsBody)
}

func (p *AndroidRouteInputs) Evaluate(scope string, observationsBody, currentBody []byte, generation string, nowMS int64,
	resourcesBody, linksBody, memoryBody []byte, monotonicMS int64, nativeBody, nativeEventsBody []byte) ([]byte, error) {
	state, current, err := decodeAndroidRoutingSamples(observationsBody, currentBody, resourcesBody, linksBody, memoryBody, generation)
	if err != nil {
		return nil, err
	}
	state.Preference, state.NativeExecutionSpec = p.preference, p.nativeSpec
	if len(nativeBody) > 0 {
		if err := decodeStrictJSON(nativeBody, clientadapter.NativeObservationReadbackLimit, &state.NativeObservations); err != nil {
			return nil, err
		}
	}
	if len(nativeEventsBody) == 0 || !clientadapter.NativeBindingMatches(state.SelectionMemory[control.AccessSelectorScope], current[control.AccessSelectorScope], generation, state.NativeExecutionSpec) {
		nativeEventsBody = []byte(`{"observations":[]}`)
	}
	state.NativeObservations, err = clientadapter.ConsumeNativeObservations(nativeEventsBody, state, p.routes, time.UnixMilli(nowMS))
	if err != nil {
		return nil, err
	}
	return p.evaluate(scope, state, current, nowMS, monotonicMS)
}

func decodeAndroidRoutingSamples(observationsBody, currentBody, resourcesBody, linksBody, memoryBody []byte, generation string) (clientadapter.State, map[string]clientmodel.Selection, error) {
	state := clientadapter.State{NetworkGeneration: generation}
	current := map[string]clientmodel.Selection{}
	if len(linksBody) > 0 {
		if err := decodeStrictJSON(linksBody, androidMeasurementSnapshotLimit, &state.LinkObservations); err != nil {
			return state, nil, err
		}
	}
	if len(resourcesBody) > 0 {
		if err := decodeStrictJSON(resourcesBody, clientadapter.ResourceObservationCacheLimit, &state.ResourceObservations); err != nil {
			return state, nil, err
		}
	}
	if len(observationsBody) == 0 {
		observationsBody = []byte("[]")
	}
	var measured []androidObservation
	if err := decodeStrictJSON(observationsBody, 1<<20, &measured); err != nil {
		return state, nil, err
	}
	for _, item := range measured {
		metric := int64(0)
		if item.MetricMillis != nil {
			metric = *item.MetricMillis
		}
		state.Observations = append(state.Observations, clientmodel.Observation{CandidateID: item.CandidateID, Target: item.Target, NetworkGeneration: item.NetworkGeneration, Scope: item.Scope, Result: item.Result, Action: item.Action, ObservedAt: item.ObservedAt, ValidUntil: item.ValidUntil, MetricMillis: metric})
	}
	if len(currentBody) > 0 {
		if err := decodeStrictJSON(currentBody, 1<<20, &current); err != nil {
			return state, nil, err
		}
	}
	if len(memoryBody) > 0 {
		if err := decodeStrictJSON(memoryBody, 1<<20, &state.SelectionMemory); err != nil {
			return state, nil, err
		}
	}
	return state, current, nil
}

func (p *AndroidRouteInputs) evaluate(scope string, state clientadapter.State, current map[string]clientmodel.Selection, nowMS, monotonicMS int64) ([]byte, error) {
	routes, graphs, explicitScopes := p.routes, p.graphs, p.scopes
	if scope != "" {
		var granted bool
		routes, granted = p.byScope[scope]
		if !granted {
			return nil, errors.New("scope is outside the authenticated Android route inputs")
		}
		graphs, explicitScopes = p.graphsByScope[scope], []string{scope}
	}
	now := time.UnixMilli(nowMS)
	if nowMS <= 0 || now.Year() > 9999 {
		return nil, errors.New("invalid selection time")
	}
	measurements, err := clientmodel.IndexRoutingMeasurements(state.ResourceObservations, state.LinkObservations, state.NetworkGeneration)
	if err != nil {
		return nil, err
	}
	routes, err = measurements.EstimateRoutePaths(routes, graphs, now.UTC())
	if err != nil {
		return nil, err
	}
	scopes, byScope, err := clientadapter.Scopes(routes, explicitScopes...)
	if err != nil {
		return nil, err
	}
	application := runtimeApplication{Schema: 3, PolicyID: state.Preference.PolicyID, LANPolicyIDs: state.Preference.LANPolicyIDs,
		ServicePolicyIDs: state.Preference.ServicePolicyIDs, EnabledInternetServiceIDs: state.Preference.EnabledInternetServiceIDs,
		Selections: []runtimeSelection{}, BlockedScopes: []string{}, BlockedPolicies: map[string]string{},
		Memory: map[string]clientmodel.SelectionMemory{}, NativeObservations: state.NativeObservations}
	application.ServiceID, application.NativeFixedExit = p.serviceID, p.fixedExit
	for _, scope := range scopes {
		actual := current[scope]
		actual.Scope = scope
		if actual.Choices == nil {
			actual.Choices = map[string]protocol.RouteChoice{}
		}
		if actual.Targets == nil {
			actual.Targets = map[string]string{}
		}
		scopeTargets := p.targets
		if scope != control.AccessSelectorScope {
			scopeTargets = nil
		}
		selection, nextMemory, err := measurements.ChooseWithNativeStability(byScope[scope], state.Observations, state.NativeObservations, clientmodel.PolicyForSelector(state.Preference, scope), actual, state.SelectionMemory[scope], now.UTC(), monotonicMS, clientmodel.DefaultPerformanceRule, scopeTargets...)
		if errors.Is(err, clientmodel.ErrNoUsableCandidate) {
			application.BlockedScopes = append(application.BlockedScopes, scope)
			if strings.HasPrefix(scope, "internet:") {
				application.BlockedPolicies[scope] = state.Preference.PolicyForScope(scope)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		forceCAS := scope == control.AccessSelectorScope && state.NativeExecutionSpec != "" && !clientadapter.NativeBindingMatches(state.SelectionMemory[scope], actual, state.NetworkGeneration, state.NativeExecutionSpec)
		if scope == control.AccessSelectorScope && state.NativeExecutionSpec != "" {
			nextMemory.NativeBinding = &clientmodel.NativeBinding{NetworkGeneration: state.NetworkGeneration, ExecutionSpec: state.NativeExecutionSpec}
			nextMemory, _ = clientadapter.RefreshNativeHealth(nextMemory, state.NativeObservations, now)
		}
		application.Memory[scope] = nextMemory
		var chain []string
		var finalExit string
		observationState := "unknown"
		for _, route := range byScope[scope] {
			if route.ID == selection.CandidateID {
				chain = append([]string(nil), route.Chain...)
				finalExit = route.FinalExit
				break
			}
		}
		observationState, err = clientmodel.ObservationState(state.Observations, selection.CandidateID, scope, state.NetworkGeneration, scopeTargets, now)
		if err != nil {
			return nil, err
		}
		application.Selections = append(application.Selections, runtimeSelection{Selector: scope, PolicyID: selection.PolicyID, Choices: selection.Choices, ExpectedPolicyID: actual.PolicyID, ExpectedChoices: actual.Choices,
			Candidate: selection.CandidateID, FinalExit: finalExit, Chain: chain, State: observationState, Targets: selection.Targets, ExpectedCandidate: actual.CandidateID, ExpectedTargets: actual.Targets, ExpectedRevision: actual.Revision, ForceCAS: forceCAS})
	}
	application.RecheckWallMS, application.RecheckElapsedMS = nextAndroidRouteCheck(state, application.Memory, nowMS, monotonicMS)
	return json.Marshal(application)
}

// A time boundary can invalidate a previous evaluation even if its inputs are
// unchanged. These hints describe that evaluation and never extend a sample.
func nextAndroidRouteCheck(state clientadapter.State, memories map[string]clientmodel.SelectionMemory, nowMS, elapsedMS int64) (wall, elapsed int64) {
	next := func(current, evaluated, candidate int64) int64 {
		if candidate > evaluated && (current == 0 || candidate < current) {
			return candidate
		}
		return current
	}
	addWall := func(at int64) { wall = next(wall, nowMS, at) }
	for _, sample := range state.ResourceObservations {
		addWall(sample.ObservedAt)
		addWall(sample.ValidUntil)
	}
	for _, sample := range state.LinkObservations {
		addWall(sample.Observation.ObservedAt)
		addWall(sample.Observation.ValidUntil)
		addWall(sample.CurrentUntil)
	}
	addTime := func(at time.Time) {
		if !at.IsZero() {
			millis := at.UnixMilli()
			addWall(millis)
			// Routing facts use milliseconds. The local observation status can
			// also compare the exact time to the millisecond runtime clock.
			if !at.Equal(time.UnixMilli(millis)) {
				addWall(millis + 1)
			}
		}
	}
	addLocal := func(sample clientmodel.Observation) time.Time {
		at, _ := time.Parse(time.RFC3339Nano, sample.ObservedAt)
		until, _ := time.Parse(time.RFC3339Nano, sample.ValidUntil)
		addTime(at)
		addTime(until)
		return at
	}
	for _, sample := range state.Observations {
		addLocal(sample)
	}
	for _, sample := range state.NativeObservations {
		at := addLocal(sample)
		if sample.Action == "tcp_connect" && !at.IsZero() {
			addTime(at.Add(clientadapter.DefaultMeasurementTiming.SuccessValidity))
		}
	}
	rule := clientmodel.DefaultPerformanceRule
	for _, memory := range memories {
		for _, decision := range memory.Decisions {
			if decision.Pending != "" && decision.Confirmations >= rule.Confirmations {
				due := decision.AppliedMS + rule.MinimumInterval.Milliseconds()
				elapsed = next(elapsed, elapsedMS, due)
			}
		}
	}
	return wall, elapsed
}

// AndroidCachedResourceObservations decodes a disposable cache using the owner
// binding in the accepted profile projection. Selection still matches each
// sample to the current candidate's exact first-hop execution reference.
func AndroidCachedResourceObservations(body []byte, identity, generation string) ([]byte, error) {
	if len(body) == 0 {
		return []byte("[]"), nil
	}
	values, err := clientadapter.ReadResourceObservationCache(body, identity, generation)
	if err != nil {
		return nil, err
	}
	return json.Marshal(values)
}

// MergeAndroidResourceObservations consumes a completion delta using the public
// cache binding. Actual selection still checks the current execution specs.
func MergeAndroidResourceObservations(previous, completed []byte, identity, generation string) ([]byte, error) {
	values := []control.Observation{}
	var err error
	if len(previous) != 0 {
		values, err = clientadapter.ReadResourceObservationCache(previous, identity, generation)
		if err != nil {
			return nil, err
		}
	}
	updates, err := clientadapter.ReadResourceObservationCache(completed, identity, generation)
	if err != nil {
		return nil, err
	}
	return clientadapter.EncodeResourceObservationCache(identity, clientadapter.MergeNodeMeasurements(values, updates))
}

// AndroidPreference is a read-only projection of the sole identity record.
func AndroidPreference(stateBody []byte) ([]byte, error) {
	state, err := decodeState(stateBody)
	if err != nil {
		return nil, err
	}
	if state.LKG == nil || state.Preference == nil {
		return nil, errors.New("no authenticated Android configuration")
	}
	return control.CanonicalEncode(*state.Preference)
}

// ChooseAndroidPolicy updates the one identity value; callers persist and read
// back these bytes through the normal identity store before applying selectors.
func ChooseAndroidPolicy(stateBody []byte, policyID string) ([]byte, error) {
	state, err := decodeState(stateBody)
	if err != nil {
		return nil, err
	}
	if state.LKG == nil || state.Preference == nil {
		return nil, errors.New("no authenticated Android configuration")
	}
	next, err := clientmodel.ChoosePolicy(*state.Preference, state.LKG.View, policyID)
	if err != nil {
		return nil, err
	}
	state.Preference = &next
	return deviceclient.EncodeIdentityState(state)
}

func DisableAndroidService(stateBody []byte, serviceID string) ([]byte, error) {
	state, err := decodeState(stateBody)
	if err != nil {
		return nil, err
	}
	if state.LKG == nil || state.Preference == nil {
		return nil, errors.New("no authenticated Android configuration")
	}
	next, err := clientmodel.DisableService(*state.Preference, state.LKG.View, serviceID)
	if err != nil {
		return nil, err
	}
	state.Preference = &next
	return deviceclient.EncodeIdentityState(state)
}

// ConfirmAndroidSelectionMemory is called only after complete native readback.
// This disposable value is never committed to the protected identity record.
func ConfirmAndroidSelectionMemory(memoryBody, selectionBody []byte, monotonicMS int64) ([]byte, error) {
	var memory map[string]clientmodel.SelectionMemory
	var actual clientmodel.Selection
	if err := decodeStrictJSON(memoryBody, 1<<20, &memory); err != nil {
		return nil, err
	}
	if err := decodeStrictJSON(selectionBody, 1<<20, &actual); err != nil {
		return nil, err
	}
	scopeMemory, exists := memory[actual.Scope]
	if !exists || !clientmodel.ValidSelectorScope(actual.Scope) {
		return nil, errors.New("selection has no proposed scope memory")
	}
	next, err := clientmodel.ConfirmSelection(scopeMemory, actual, monotonicMS)
	if err != nil {
		return nil, err
	}
	if scopeMemory.NativeBinding != nil {
		next = clientadapter.BindNativeSelection(next, actual, scopeMemory.NativeBinding.NetworkGeneration, scopeMemory.NativeBinding.ExecutionSpec)
	}
	memory[actual.Scope] = next
	return json.Marshal(memory)
}

// AndroidSelectedRoutes derives choices from the current saved intent without
// serializing a new native configuration or changing authorization progress.
func AndroidSelectedRoutes(stateBody []byte) ([]byte, error) {
	state, err := decodeState(stateBody)
	if err != nil {
		return nil, err
	}
	if state.LKG == nil {
		return nil, errors.New("no accepted Android authorization")
	}
	routes, err := clientadapter.AccessCandidates(state.LKG.View, clientmodel.MeasurementPolicies(androidPreference(state), state.LKG.View))
	if err != nil {
		return nil, err
	}
	return json.Marshal(routes)
}

// ServiceConnectionIDs projects the native snapshot's pinned Service ownership.
// It performs no I/O, changes no preference and grants no network permission.
func ServiceConnectionIDs(body []byte, serviceID, scope string) ([]byte, error) {
	ids, err := clientadapter.ServiceConnectionIDs(body, serviceID, scope)
	if err != nil {
		return nil, err
	}
	return json.Marshal(ids)
}
