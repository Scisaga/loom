package clientadapter

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

const backupMultipathTimeout = 250 * time.Millisecond

// First-hop admission is per policy even when several services dial the
// same listener. This key only identifies which probes need priority.
type firstHopBinding struct {
	policy, resource string
}

// BackupFirstHops derives a disposable due-time hint from the current
// selector readback. Both the signed health samples and the native paths still
// have their original meaning and lifetime.
func BackupFirstHops(ctx context.Context, view control.DeviceExecution, probes map[string]control.ResourceProbe, current map[string]clientmodel.Selection,
	required []string, previous []control.Observation, readLinks func() ([]control.DeviceLinkObservation, error), now time.Time, timing MeasurementTiming,
	readMultipath func(context.Context) (*protocol.MultipathReadback, error)) map[string]bool {
	at := now.UnixMilli()
	// A proof that could expire during the native readback cannot defer work.
	through := now.Add(backupMultipathTimeout).UnixMilli()
	if len(current) == 0 {
		return nil
	}
	bySpec := make(map[string]control.Observation, len(previous))
	for _, sample := range previous {
		if sample.Level == "resource" && sample.ObservedAt > bySpec[sample.SpecDigest].ObservedAt {
			bySpec[sample.SpecDigest] = sample
		}
	}
	optional := make(map[string]firstHopBinding)
	for _, probe := range probes {
		// A staggered standby must not arm the next wake just because
		// its nominal repeat time is a few milliseconds in the future.
		// Periodic schedulers only need the proof for a failed entrance.
		if timing.Standby == StandbyPeriodic {
			sample, found := bySpec[probe.SpecDigest]
			age := at - sample.ObservedAt
			if !found || sample.Result != "unavailable" || age < timing.RecoveryPeriod().Milliseconds() || age >= (4*timing.IdlePeriod).Milliseconds() {
				continue
			}
		}
		optional[probe.SpecDigest] = firstHopBinding{probe.PolicyID, probe.Resource.ID}
	}
	if len(optional) == 0 {
		return nil
	}
	for _, id := range required {
		if probe, ok := probes[id]; ok {
			delete(optional, probe.SpecDigest)
		}
	}
	if len(optional) == 0 {
		return nil
	}
	routes := make(map[string]control.RouteCandidate, len(view.Routes))
	mayCarryMultipath := map[string]bool{}
	for _, route := range view.Routes {
		routes[route.ID] = route
		if strings.HasPrefix(route.Scope, "service:") {
			mayCarryMultipath[route.PolicyID] = true
		}
	}
	// A single-hop selection has no relay evidence to read. Share one
	// validated projection between all suffixes checked in this round.
	var readyLinks map[string]bool
	routeReady := func(id, policy string) bool {
		probe, found := probes[id]
		sample := bySpec[probe.SpecDigest]
		if !found || probe.PolicyID != policy || sample.Result != "available" || sample.ObservedAt > at || sample.ValidUntil <= through {
			return false
		}
		route, ok := routes[id]
		if !ok || route.PolicyID != policy || route.FirstResourceID != probe.Resource.ID {
			return false
		}
		if route.EntryNodeID == route.FinalExit {
			return true
		}
		_, suffix, err := control.CandidateTopologyEstimate(view, route)
		if err != nil || len(suffix) == 0 {
			return false
		}
		if readyLinks == nil {
			readyLinks = confirmedRelayLinks(view, readLinks, at, through)
		}
		for _, link := range suffix {
			if !readyLinks[link] {
				return false
			}
		}
		return true
	}
	readyPolicies := map[string]bool{}
	for _, selected := range current {
		ready := routeReady(selected.CandidateID, selected.PolicyID)
		for _, id := range selected.Targets {
			ready = ready && routeReady(id, selected.PolicyID)
		}
		if prior, repeated := readyPolicies[selected.PolicyID]; repeated {
			ready = ready && prior
		}
		readyPolicies[selected.PolicyID] = ready
	}

	// A missing selection or unconfirmed suffix affects only its own policy.
	needsNativeReadback := false
	for spec, binding := range optional {
		if !readyPolicies[binding.policy] {
			delete(optional, spec)
			continue
		}
		needsNativeReadback = needsNativeReadback || mayCarryMultipath[binding.policy]
	}
	if needsNativeReadback {
		attempt, cancel := context.WithTimeout(ctx, backupMultipathTimeout)
		usage, err := readMultipath(attempt)
		expired := attempt.Err() != nil
		cancel()
		unconfirmed := expired || err != nil || usage == nil || usage.Validate() != nil || len(usage.Paths) >= protocol.MaxMultipathPathsReported
		active := map[firstHopBinding]bool{}
		if !unconfirmed {
			for _, path := range usage.Paths {
				if path.State == "active" {
					unconfirmed = unconfirmed || path.FirstResource == ""
					active[firstHopBinding{path.PolicyID, path.FirstResource}] = true
				}
			}
		}
		for spec, binding := range optional {
			if active[binding] || (unconfirmed && mayCarryMultipath[binding.policy]) {
				delete(optional, spec)
			}
		}
	}
	backup := make(map[string]bool, len(optional))
	for spec := range optional {
		backup[spec] = true
	}
	return backup
}

func confirmedRelayLinks(view control.DeviceExecution, readLinks func() ([]control.DeviceLinkObservation, error), at, through int64) map[string]bool {
	ready := map[string]bool{}
	shared, err := readLinks()
	if err != nil {
		return ready
	}
	links := map[string]control.NetworkLink{}
	for _, link := range view.Links {
		links[link.ID] = link
	}
	linkSpecs, err := control.LinkSpecifications(view.DeviceView)
	if err != nil {
		return ready
	}
	linkSamples := map[string]control.DeviceLinkObservation{}
	ambiguousLink := map[string]bool{}
	for _, original := range shared {
		sample := original.Observation
		link, found := links[sample.LinkID]
		if found && original.Validate() == nil && original.DeviceID == link.FromNodeID && sample.Level == "link" &&
			sample.ResourceID == link.ResourceID && sample.SpecDigest == linkSpecs[link.ID] &&
			sample.Target == net.JoinHostPort(link.ProbeTarget.Host, strconv.Itoa(link.ProbeTarget.Port)) &&
			sample.Action == link.ProbeTarget.Action {
			previous, exists := linkSamples[link.ID]
			if exists && (previous.Observation.NetworkGeneration != sample.NetworkGeneration ||
				previous.Observation.ObservedAt == sample.ObservedAt && previous.Observation.Result != sample.Result) {
				ambiguousLink[link.ID] = true
			}
			if !exists || sample.ObservedAt > previous.Observation.ObservedAt {
				linkSamples[link.ID] = original
			}
		}
	}
	for id, original := range linkSamples {
		ready[id] = !ambiguousLink[id] && original.Observation.Result == "available" && original.Observation.ObservedAt <= at && original.CurrentUntil > through
	}
	return ready
}

// DesktopMeasurementTiming only asks the local runtime for carrier use when
// there is an actual failed backup to defer. The same projection also feeds
// the scheduler, including its full set of forward and egress jobs on Linux.
func DesktopMeasurementTiming(ctx context.Context, view control.DeviceExecution, activation Activation, required []string, previous []control.Observation, links []control.DeviceLinkObservation, generation string, now time.Time) MeasurementTiming {
	timing := DefaultMeasurementTiming
	if len(activation.Selections) == 0 || len(activation.BlockedScopes) != 0 || activation.State.NetworkGeneration != generation {
		return timing
	}
	for _, sample := range previous {
		if sample.NetworkGeneration != generation || sample.Level != "resource" || sample.Result != "unavailable" || now.Sub(time.UnixMilli(sample.ObservedAt)) < timing.RecoveryPeriod() {
			continue
		}
		probes, byCandidate, err := control.ProjectFirstHopProbes(view)
		if err != nil {
			return timing
		}
		current := make(map[string]clientmodel.Selection)
		for _, v := range activation.Selections {
			current[v.Scope] = clientmodel.Selection{Scope: v.Scope, PolicyID: v.PolicyID, CandidateID: v.CandidateID, Targets: v.Targets}
		}
		timing.BackupFirstHopSpecs = BackupFirstHops(ctx, view, byCandidate, current, required, RetainResourceObservations(probes, previous, generation), func() ([]control.DeviceLinkObservation, error) { return links, nil }, now, timing, ObserveMultipath)
		break
	}
	return timing
}
