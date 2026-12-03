package control

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"loom/internal/localconfig"
)

const wgPeerPortPrefix = "wg-peer-port-"
const hy2PeerPortPrefix = "hy2-peer-port-"

func peerPortPrefix(resource TransportResource) string {
	if resource.Kind == "hysteria2" {
		return hy2PeerPortPrefix
	}
	return wgPeerPortPrefix
}

type peerPortAttempt struct {
	id      string
	before  int
	port    int
	at      time.Time
	restore bool
}

func managedUDPPair(p Projection, link NetworkLink) bool {
	source, sourceOK := identityFor(p, link.FromNodeID)
	owner, ownerOK := identityFor(p, link.ToNodeID)
	return sourceOK && ownerOK && source.Platform == "linux" && owner.Platform == "linux"
}

func (authority *Authority) peerPortAttempts(resource TransportResource, source string, now time.Time) ([]peerPortAttempt, error) {
	_, facts, err := authority.wgPortRecoveryResourceFacts(resource.ID, now)
	if err != nil {
		return nil, err
	}
	var result []peerPortAttempt
	prefix := peerPortPrefix(resource)
	for id, material := range facts {
		if material.Operation != "resource.put" || !strings.HasPrefix(material.RequestID, prefix) {
			continue
		}
		current, _ := wgPortRecoveryResourceValue(material, resource.ID)
		for _, dependency := range material.Dependencies {
			parent, found := facts[dependency]
			if !found {
				continue
			}
			prior, _ := wgPortRecoveryResourceValue(parent, resource.ID)
			before, port := prior.PeerDialPort(source), current.PeerDialPort(source)
			if before == port || prior.DialPort != current.DialPort {
				break
			}
			received, err := authority.wgPortRecoveryReceipt(id, material, now)
			if err != nil {
				return nil, err
			}
			result = append(result, peerPortAttempt{id: id, before: before, port: port, at: received,
				restore: strings.HasPrefix(material.RequestID, prefix+"restore-")})
			break
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].at.Equal(result[j].at) {
			return result[i].id < result[j].id
		}
		return result[i].at.Before(result[j].at)
	})
	return result, nil
}

func peerPortAllowed(attempts []peerPortAttempt, now time.Time) bool {
	count := 0
	for _, attempt := range attempts {
		if now.Sub(attempt.at) < wgPortRecoveryCooldown {
			return false
		}
		if !attempt.restore && now.Sub(attempt.at) < wgPortRecoveryAttemptWindow {
			count++
		}
	}
	return count < 3
}

func peerPortCandidates(ingress []localconfig.IngressMapping, p Projection, resource TransportResource, source string,
	attempts []peerPortAttempt, now time.Time) []int {
	active := resource.PeerDialPort(source)
	triedMain := false
	var avoided []int
	for _, attempt := range attempts {
		if now.Sub(attempt.at) >= 7*24*time.Hour {
			continue
		}
		if !attempt.restore && attempt.port == active {
			triedMain = false
		}
		if !attempt.restore && attempt.before == active && attempt.port == resource.DialPort {
			triedMain = true
		}
		// Both a replaced failed backup and a failed trial that was withdrawn
		// are recorded as the previous port of the corresponding fact.
		if attempt.before != resource.DialPort {
			avoided = append(avoided, attempt.before)
		}
	}
	order := resource
	order.DialPort = active
	ports := wgPortRecoveryPorts(ingress, p, order, avoided)
	ports = slices.DeleteFunc(ports, func(port int) bool { return port == resource.DialPort })
	if active != resource.DialPort && !triedMain {
		ports = append([]int{resource.DialPort}, ports...)
	}
	return ports
}

func peerPortCurrentReport(p Projection, history WGPortRecoveryReports, at time.Time, viewFor func(string) (DeviceView, error)) ([]wgPortRecoveryReport, DeviceReport, bool) {
	reports, err := wgPortRecoveryReportHistory(p, history, at, viewFor)
	if err != nil || history.Forked || len(reports) == 0 {
		return nil, DeviceReport{}, false
	}
	last := reports[len(reports)-1]
	_, until := webReportTime(last.report, at)
	return reports, last.report, last.valid && last.report.ReportSequence == history.Highest && until != 0
}

func (server *Server) peerPortFailures(ctx context.Context, p Projection, links []NetworkLink, now time.Time) (map[string]bool, error) {
	var nodes []string
	for _, link := range links {
		nodes = append(nodes, link.FromNodeID, link.ToNodeID)
	}
	sort.Strings(nodes)
	histories, err := server.wgPortRecoveryReports(ctx, p, now, slices.Compact(nodes))
	if err != nil {
		return nil, err
	}
	return peerPortFailuresFromReports(p, links, histories, now, func(id string) (DeviceView, error) {
		return ProjectDeviceView(p, id, server.expectedReleaseSets(p)...)
	})
}

func peerPortFailuresFromReports(p Projection, links []NetworkLink, histories []WGPortRecoveryReports, now time.Time, viewFor func(string) (DeviceView, error)) (map[string]bool, error) {
	specs, err := projectionLinkSpecs(p)
	if err != nil {
		return nil, err
	}
	byNode := map[string][]wgPortRecoveryReport{}
	latest := map[string]DeviceReport{}
	for _, history := range histories {
		if reports, current, ok := peerPortCurrentReport(p, history, now, viewFor); ok {
			byNode[history.DeviceID], latest[history.DeviceID] = reports, current
		}
	}
	result := map[string]bool{}
	for _, link := range links {
		resource := wgPortRecoveryResource(p, link.ResourceID)
		receiver, ready := latest[link.ToNodeID]
		source, sampled := latest[link.FromNodeID]
		if ready && sampled && peerPortListener(receiver, resource) != nil &&
			wgPortRecoveryFailure(byNode[link.FromNodeID], source, link, specs[link.ID], now) != 0 {
			result[link.ID] = true
		}
	}
	return result, nil
}

func (server *Server) reconcilePeerPorts(ctx context.Context) error {
	executor := server.wgRecoveryExecutor()
	if executor == nil {
		return nil
	}
	p := server.Runtime.Authority.Snapshot()
	links, err := DerivedNetworkLinks(p)
	if err != nil {
		return err
	}
	links = slices.DeleteFunc(links, func(link NetworkLink) bool {
		resource := wgPortRecoveryResource(p, link.ResourceID)
		return resource.Kind != "wireguard" && resource.Kind != "hysteria2" || !managedUDPPair(p, link)
	})
	now := server.now()
	failures, err := server.peerPortFailures(ctx, p, links, now)
	if err != nil {
		return err
	}
	var unverified error
	for _, link := range links {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		resource := wgPortRecoveryResource(p, link.ResourceID)
		target, found := p.CurrentTarget("resource", resource.ID)
		if !found || target.Conflicted || target.Deleted || len(target.MaterialIDs) != 1 {
			continue
		}
		head, err := server.wgPortRecoveryHead(p, resource.ID)
		if err != nil {
			unverified = errors.Join(unverified, err)
			continue
		}
		prefix := peerPortPrefix(resource)
		peerChange := strings.HasPrefix(head.RequestID, prefix)
		if peerChange && !strings.HasPrefix(head.RequestID, prefix+"restore-") && head.IssuerControlID != server.Config.ControlID {
			// Leave the receiver's current trial to its signer. Concurrent successors
			// from different controls conflict even when they restore the same value.
			at, err := server.Runtime.Authority.wgPortRecoveryReceipt(target.MaterialIDs[0], head, now)
			if err != nil {
				unverified = errors.Join(unverified, err)
				continue
			}
			if now.Sub(at) < wgPortRecoveryVerification {
				continue
			}
		}
		// A restart is only interested in a still-current new peer attempt.
		// Old node-wide attempts contribute neither a prerequisite nor a rollback.
		if !failures[link.ID] && !peerChange {
			continue
		}
		attempts, err := server.Runtime.Authority.peerPortAttempts(resource, link.FromNodeID, now)
		if err != nil {
			unverified = errors.Join(unverified, err)
			continue
		}
		if len(attempts) != 0 {
			last := attempts[len(attempts)-1]
			if !last.restore && last.id == target.MaterialIDs[0] && now.Sub(last.at) < wgPortRecoveryVerification {
				if ok, _ := server.peerPortReadback(ctx, p, link, last, false); ok {
					continue
				}
				return errors.Join(unverified, server.finishPeerPortRecovery(ctx, executor, p, link, last))
			}
		}
		if !failures[link.ID] || !peerPortAllowed(attempts, now) {
			continue
		}
		port, err := server.peerPortCandidate(ctx, executor, p, resource, link, attempts, now)
		if err != nil {
			unverified = errors.Join(unverified, err)
			continue
		}
		if port == 0 {
			continue
		}
		fresh, err := server.peerPortFailures(ctx, p, []NetworkLink{link}, server.now())
		if err != nil || !fresh[link.ID] {
			unverified = errors.Join(unverified, err)
			continue
		}
		saved, err := server.peerPortPut(ctx, p, resource, link.FromNodeID, port, false)
		if err != nil {
			unverified = errors.Join(unverified, err)
			continue
		}
		head, err = server.wgPortRecoveryHead(saved.Projection, resource.ID)
		if err != nil {
			return errors.Join(unverified, err)
		}
		receipt, err := server.Runtime.Authority.wgPortRecoveryReceipt(saved.MaterialID, head, server.now())
		if err != nil {
			return errors.Join(unverified, err)
		}
		log.Print("control: UDP peer alternate port submitted")
		return errors.Join(unverified, server.finishPeerPortRecovery(ctx, executor, saved.Projection, link,
			peerPortAttempt{id: saved.MaterialID, before: resource.PeerDialPort(link.FromNodeID), port: port, at: receipt}))
	}
	return unverified
}

func (server *Server) peerPortViews(p Projection, link NetworkLink) ([]DeviceView, error) {
	views := make([]DeviceView, 0, 2)
	for _, id := range []string{link.ToNodeID, link.FromNodeID} {
		view, err := ProjectDeviceView(p, id, server.expectedReleaseSets(p)...)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

func (server *Server) peerPortCandidate(ctx context.Context, executor WGPortRecoveryExecutor, p Projection, resource TransportResource,
	link NetworkLink, attempts []peerPortAttempt, now time.Time) (int, error) {
	if resource.Kind == "wireguard" {
		return server.wgPeerCandidate(ctx, executor, p, resource, link, attempts, now)
	}
	return server.hy2PeerCandidate(ctx, executor, p, resource, link, attempts, now)
}

func (server *Server) wgPeerCandidate(ctx context.Context, executor WGPortRecoveryExecutor, p Projection, resource TransportResource,
	link NetworkLink, attempts []peerPortAttempt, now time.Time) (int, error) {
	readback, err := server.manageWireGuardIngress(ctx, link.ToNodeID, nil)
	if err != nil || readback.ListenPort == 0 || readback.ListenPort != readback.ConfiguredPort {
		return 0, errors.Join(err, errors.New("receiver WG listener is not confirmed"))
	}
	if err := (NodeSetup{Ingress: readback.Ingress}).Validate(); err != nil {
		return 0, err
	}
	main, err := localconfig.ResolveIngress(readback.Ingress, "udp", resource.DialHost, resource.DialPort)
	if err != nil || int(main.Port()) != readback.ListenPort {
		return 0, errors.Join(err, errors.New("current WG mapping does not match its local listener"))
	}
	ports := peerPortCandidates(readback.Ingress, p, resource, link.FromNodeID, attempts, now)
	if len(ports) == 0 {
		return 0, nil
	}
	views, err := server.peerPortViews(p, link)
	if err != nil {
		return 0, err
	}
	if err := wgPortRecoveryParallel(ctx, views, func(ctx context.Context, view DeviceView) error {
		return executor.WGPortCheck(ctx, view.DeviceID, view)
	}); err != nil {
		return 0, err
	}
	var receiverResource TransportResource
	for _, value := range views[0].Resources {
		if value.ID == resource.ID {
			receiverResource = value
		}
	}
	occupied, err := readWGPortOccupancy(ctx, executor, receiverResource, main)
	if err != nil {
		return 0, err
	}
	for _, candidate := range ports {
		mapped, err := localconfig.ResolveIngress(readback.Ingress, "udp", resource.DialHost, candidate)
		if err == nil && !slices.Contains(readback.ReservedUDP, int(mapped.Port())) &&
			(candidate == resource.DialPort || !slices.Contains(occupied, int(mapped.Port())) || slices.Contains(readback.ReadyPorts, candidate)) {
			return candidate, nil
		}
	}
	return 0, nil
}

func withPeerPort(resource TransportResource, source string, port int) TransportResource {
	values := slices.DeleteFunc(slices.Clone(resource.PeerPorts()), func(value TransportPeerPort) bool {
		return value.SourceNodeID == source
	})
	if port != resource.DialPort {
		values = append(values, TransportPeerPort{SourceNodeID: source, Port: port})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].SourceNodeID < values[j].SourceNodeID })
	resource.setPeerPorts(values)
	return resource
}

func (server *Server) peerPortPut(ctx context.Context, p Projection, resource TransportResource, source string, port int, restore bool) (Submission, error) {
	next := withPeerPort(resource, source, port)
	if next.Validate() != nil || reflect.DeepEqual(next, resource) {
		return Submission{}, errors.New("UDP recovery requires a different valid peer port")
	}
	var dependencies []string
	for _, target := range [][2]string{{"resource", resource.ID}, {"device", source}, {"device", resource.OwnerNodeID}} {
		value, found := p.CurrentTarget(target[0], target[1])
		if !found || value.Conflicted || value.Deleted || len(value.MaterialIDs) != 1 {
			return Submission{}, errors.New("managed UDP pair was superseded")
		}
		dependencies = append(dependencies, value.MaterialIDs[0])
	}
	dependencies = sortedUniqueDependencies(dependencies)
	prefix := peerPortPrefix(resource)
	digest, err := digestContractValue("loom-"+prefix+"v3\x00", map[string]any{"resource": next, "source": source, "dependencies": dependencies})
	if err != nil {
		return Submission{}, err
	}
	if restore {
		prefix += "restore-"
	}
	body, err := EncodeOperation(Operation{Schema: 3, RequestID: prefix + strings.TrimPrefix(digest, "sha256:"),
		Operation: "resource.put", TargetKind: "resource", TargetID: resource.ID, Dependencies: dependencies, Payload: next})
	if err != nil {
		return Submission{}, err
	}
	return server.Runtime.submitChecked(ctx, body, func(actual Projection) error {
		if !reflect.DeepEqual(p, actual) {
			return errors.New("UDP peer recovery review changed before signing")
		}
		return nil
	})
}

func (server *Server) peerPortReadback(ctx context.Context, p Projection, link NetworkLink, attempt peerPortAttempt, receiverOnly bool) (bool, error) {
	nodes := []string{link.ToNodeID}
	if !receiverOnly {
		nodes = append(nodes, link.FromNodeID)
	}
	now := server.now()
	histories, err := server.wgPortRecoveryReports(ctx, p, now, nodes)
	if err != nil {
		return false, err
	}
	byNode := map[string]WGPortRecoveryReports{}
	current := map[string]DeviceReport{}
	for _, history := range histories {
		if _, latest, ok := peerPortCurrentReport(p, history, now, func(id string) (DeviceView, error) {
			return ProjectDeviceView(p, id, server.expectedReleaseSets(p)...)
		}); ok && latest.ReportedAt >= attempt.at.UnixMilli() {
			byNode[history.DeviceID], current[history.DeviceID] = history, latest
		}
	}
	resource := wgPortRecoveryResource(p, link.ResourceID)
	listener := peerPortListener(current[link.ToNodeID], resource)
	if listener == nil || attempt.port != resource.DialPort && !slices.Contains(listener.AlternateUDPPorts(), attempt.port) {
		return false, nil
	}
	if receiverOnly {
		return true, nil
	}
	if wgPortRecoveryObservedSample(p, byNode[link.FromNodeID].Reports, current[link.FromNodeID], link, now, attempt.at) != "available" {
		return false, nil
	}
	if resource.Kind == "hysteria2" {
		// A new authenticated QUIC echo on the exact alias covers the reply.
		// The independently configured reverse Hy2 direction is unaffected.
		return true, nil
	}
	links, err := DerivedNetworkLinks(p)
	if err != nil {
		return false, err
	}
	for _, reverse := range links {
		if reverse.ResourceID == link.FromResourceID && reverse.FromNodeID == link.ToNodeID && reverse.ToNodeID == link.FromNodeID {
			return wgPortRecoveryObservedSample(p, byNode[reverse.FromNodeID].Reports, current[reverse.FromNodeID], reverse, now, attempt.at) == "available", nil
		}
	}
	// A WG DNS request and response prove a round trip for a one-way grant.
	return true, nil
}

func (server *Server) finishPeerPortRecovery(ctx context.Context, executor WGPortRecoveryExecutor, p Projection, link NetworkLink, attempt peerPortAttempt) error {
	if link.ProbeTarget.Action == "hysteria2_echo" {
		link.ProbeTarget.Port = attempt.port
	}
	head, err := server.wgPortRecoveryHead(p, link.ResourceID)
	if err != nil {
		return err
	}
	if head.IssuerControlID != server.Config.ControlID {
		return errors.New("UDP peer trial belongs to another control")
	}
	for _, node := range []string{link.ToNodeID, link.FromNodeID} {
		target, found := p.CurrentTarget("device", node)
		if !found || len(target.MaterialIDs) != 1 || !slices.Contains(head.Dependencies, target.MaterialIDs[0]) {
			return errors.New("UDP peer recovery authorization was superseded")
		}
	}
	matches := func(p Projection) bool {
		target, found := p.CurrentTarget("resource", link.ResourceID)
		return found && !target.Conflicted && !target.Deleted && slices.Equal(target.MaterialIDs, []string{attempt.id})
	}
	deliver := func(ctx context.Context, node string, port int) error {
		envelope, err := server.deviceEnvelope(node)
		if err != nil {
			return err
		}
		for _, resource := range envelope.View.Resources {
			if resource.ID == link.ResourceID && resource.PeerDialPort(link.FromNodeID) == port {
				return executor.WGPortDeliver(ctx, node, envelope)
			}
		}
		return errors.New("UDP peer operation changed before delivery")
	}
	wait := func(ctx context.Context, receiverOnly bool) error {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			current := server.Runtime.Authority.Snapshot()
			if !matches(current) {
				return errors.New("UDP peer recovery was superseded")
			}
			ok, err := server.peerPortReadback(ctx, current, link, attempt, receiverOnly)
			if ok || err != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	}
	attemptCtx, cancel := context.WithTimeout(ctx, attempt.at.Add(wgPortRecoveryVerification).Sub(server.now()))
	defer cancel()
	err = deliver(attemptCtx, link.ToNodeID, attempt.port)
	if err == nil {
		err = wait(attemptCtx, true)
	}
	if err == nil {
		err = deliver(attemptCtx, link.FromNodeID, attempt.port)
	}
	if err == nil {
		err = wait(attemptCtx, false)
	}
	if err == nil {
		log.Print("control: UDP peer alternate port verified by current native probes")
		return nil
	}
	current := server.Runtime.Authority.Snapshot()
	if ctx.Err() != nil || !matches(current) {
		return err
	}
	for _, node := range []string{link.ToNodeID, link.FromNodeID} {
		before, first := p.CurrentTarget("device", node)
		after, second := current.CurrentTarget("device", node)
		if !first || !second || !reflect.DeepEqual(before, after) {
			return err
		}
	}
	restored, restoreErr := server.peerPortPut(ctx, current, wgPortRecoveryResource(current, link.ResourceID), link.FromNodeID, attempt.before, true)
	if restoreErr != nil || restored.MaterialID == "" {
		return errors.Join(err, restoreErr)
	}
	for _, node := range []string{link.ToNodeID, link.FromNodeID} {
		if restoreErr := deliver(ctx, node, attempt.before); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("UDP peer port restoration delivery unverified: %w", restoreErr))
		}
	}
	return err
}

func readWGPortOccupancy(ctx context.Context, executor WGPortRecoveryExecutor, resource TransportResource, main netip.AddrPort) ([]int, error) {
	script, err := WGRecoveryOccupiedScript(resource, main)
	if err != nil {
		return nil, err
	}
	body, err := executor.Run(ctx, resource.OwnerNodeID, WGRecoveryPythonCommand(script))
	if err != nil {
		return nil, err
	}
	var ports []int
	err = DecodeCanonical([]byte(strings.TrimSuffix(string(body), "\n")), &ports, ContractDecodeLimits{MaxBytes: 1 << 20, MaxDepth: 2, MaxItems: 65536})
	if err != nil || !slices.Contains(ports, int(main.Port())) {
		return nil, errors.New("current local WG socket ownership is unverified")
	}
	return ports, nil
}
