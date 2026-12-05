package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

var ErrReportEquivocation = errors.New("device signed different reports at one sequence")
var ErrReportReplay = errors.New("device report sequence is below the durable high-water mark")

func reportBefore(left DeviceReport, leftBody []byte, right DeviceReport, rightBody []byte) bool {
	if left.NetworkID != right.NetworkID {
		return left.NetworkID < right.NetworkID
	}
	if left.DeviceID != right.DeviceID {
		return left.DeviceID < right.DeviceID
	}
	if left.ReportSequence != right.ReportSequence {
		return left.ReportSequence < right.ReportSequence
	}
	return bytes.Compare(leftBody, rightBody) < 0
}

type ObservationStore struct {
	path     string
	entry    os.FileInfo
	db       *bolt.DB
	lifetime sync.RWMutex
	write    chan struct{}
	cache    reportCache
	now      func() time.Time
	maxBytes int64
}

type reportOwner struct{ network, device string }
type reportPosition struct {
	owner    reportOwner
	sequence U64
}

func OpenObservationStore(root string) (*ObservationStore, error) {
	return openObservationStore(root, func() (map[reportOwner]string, error) {
		return loadReportVerificationKeys(context.Background(), root)
	})
}

func openObservationStore(root string, historicalKeys func() (map[reportOwner]string, error)) (*ObservationStore, error) {
	return openObservationStoreWithLimit(root, historicalKeys, reportDatabaseLimit)
}

func openObservationStoreWithLimit(root string, historicalKeys func() (map[reportOwner]string, error), limit int64) (*ObservationStore, error) {
	if err := validateControlRoot(root); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(root, ".observations.lock")
	_, priorLock := os.Lstat(lockPath)
	_, nodeErr := os.Lstat(filepath.Join(root, "node.json"))
	lock, err := lockProtectedControlPath(context.Background(), lockPath)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := rejectObservationJSON(root); err != nil {
		return nil, err
	}
	path := filepath.Join(root, "observations.db")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if !errors.Is(priorLock, os.ErrNotExist) || !errors.Is(nodeErr, os.ErrNotExist) {
			return nil, errors.New("existing observation history is missing; report high-water marks cannot be reinitialized")
		}
		if err := initializeObservationDB(path); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	db, entry, err := openReportDatabaseWithLimit(context.Background(), path, false, limit)
	if err != nil {
		return nil, err
	}
	store := &ObservationStore{path: path, entry: entry, db: db, write: make(chan struct{}, 1), maxBytes: limit}
	indexed := false
	err = db.View(func(tx *bolt.Tx) error { indexed = tx.Bucket(reportIndexBucket) != nil; return nil })
	if err == nil && !indexed {
		err = store.withDatabase(context.Background(), true, ensureReportIndexes)
	}
	if err == nil {
		ready, empty := false, false
		err = store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
			child := tx.Bucket(reportIndexBucket).Bucket(reportCountersBucket)
			ready = child != nil
			if ready {
				if err := reportCountersReady(child); err != nil {
					return err
				}
			}
			first, _ := tx.Bucket(observationBucket).Cursor().First()
			empty = first == nil
			return nil
		})
		if err == nil && !ready {
			var keys map[reportOwner]string
			if !empty {
				keys, err = historicalKeys()
			}
			if err == nil {
				err = store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error {
					return rebuildReportCounters(context.Background(), tx, keys)
				})
			}
		}
	}
	if err == nil {
		ready := false
		err = store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
			bucket := tx.Bucket(reportReceptionBucket)
			if bucket == nil {
				return nil
			}
			if _, err := receptionTime(bucket.Get(receptionSinceKey)); err != nil {
				return err
			}
			ready = tx.Bucket(reportIndexBucket).Get(receptionIndexedKey) != nil
			return nil
		})
		if err == nil && !ready {
			err = store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error { return ensureReportReceptions(tx, time.Now()) })
		}
	}
	if err == nil {
		ready := false
		err = store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
			child := tx.Bucket(reportIndexBucket).Bucket(reportEventIndexBucket)
			ready = child != nil
			if ready && child.Sequence() != 0 {
				return errors.New("event candidate locations have an independent sequence")
			}
			return nil
		})
		if err == nil && !ready {
			err = store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error {
				return ensureReportEventIndex(context.Background(), tx)
			})
		}
	}
	if err == nil {
		ready := false
		err = store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
			index := tx.Bucket(reportIndexBucket)
			tree := index.Bucket(reportTreeBucket)
			if tree != nil && tree.Sequence() != 0 {
				return errors.New("report tree has an independent sequence")
			}
			keys, err := retiredReportRangeKeys(index)
			if err != nil {
				return err
			}
			ready = tree != nil && len(keys) == 0
			return nil
		})
		if err == nil && !ready {
			err = store.withDatabase(context.Background(), true, ensureReportTreeIndex)
		}
	}
	if err == nil {
		ready := false
		err = store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
			child := tx.Bucket(reportIndexBucket).Bucket(reportMeasurementBucket)
			ready = child != nil
			if ready && child.Sequence() != 0 {
				return errors.New("measurement locations have an independent sequence")
			}
			return nil
		})
		if err == nil && !ready {
			err = ensureReportMeasurementIndexBounded(context.Background(), db)
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}
func (store *ObservationStore) Put(report DeviceReport, publicKey string) error {
	return store.mergeReports(context.Background(), []DeviceReport{report}, map[reportOwner]string{{report.NetworkID, report.DeviceID}: publicKey}, false)
}
func (store *ObservationStore) mergeReportHistory(ctx context.Context, reports []DeviceReport, projection Projection) error {
	keys := map[reportOwner]string{}
	for _, report := range reports {
		authorization, ok := identityFor(projection, report.DeviceID)
		if !ok || report.NetworkID != projection.NetworkID {
			return errors.New("peer report is outside current device authorization")
		}
		keys[reportOwner{report.NetworkID, report.DeviceID}] = authorization.DevicePublicKey
	}
	return store.mergeReports(ctx, reports, keys, true)
}
func (store *ObservationStore) mergeReports(ctx context.Context, reports []DeviceReport, keys map[reportOwner]string, historical bool) error {
	if len(reports) == 0 {
		return errors.New("empty report merge")
	}
	bodies := make([][]byte, len(reports))
	positions := map[reportPosition]bool{}
	owners := []reportOwner{}
	seenOwners := map[reportOwner]bool{}
	for i, report := range reports {
		if err := ctx.Err(); err != nil {
			return err
		}
		owner := reportOwner{report.NetworkID, report.DeviceID}
		if err := report.Verify(keys[owner]); err != nil {
			return err
		}
		body, err := CanonicalEncode(report)
		if err != nil || len(body) > controlHTTPBodyLimit {
			return errors.New("report exceeds its input boundary")
		}
		bodies[i] = body
		positions[reportPosition{owner, report.ReportSequence}] = true
		if !seenOwners[owner] {
			owners = append(owners, owner)
			seenOwners[owner] = true
		}
	}
	sort.Slice(owners, func(i, j int) bool {
		return owners[i].network < owners[j].network || owners[i].network == owners[j].network && owners[i].device < owners[j].device
	})
	fork := false
	err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error {
		fork = false
		if index := tx.Bucket(reportIndexBucket); index == nil || index.Bucket(reportEventIndexBucket) == nil {
			return errors.New("event candidate locations unavailable")
		}
		touched := map[storedReportRange]bool{}
		changed := map[reportPosition]bool{}
		changedOwners := map[reportOwner]bool{}
		bucket := tx.Bucket(observationBucket)
		high := map[reportOwner]U64{}
		low := map[reportOwner]U64{}
		known := map[reportPosition]map[string]bool{}
		// Only the durable highest position and incoming positions determine
		// replay, idempotence and equivocation. Read every fork at those positions.
		for _, owner := range owners {
			earliest, err := lowestReportPosition(bucket, owner)
			if err != nil {
				return err
			}
			low[owner] = earliest
			highest, err := highestReportPosition(bucket, owner)
			if err != nil {
				return err
			}
			high[owner] = highest
			needed := map[U64]bool{}
			if highest != 0 {
				needed[highest] = true
			}
			for position := range positions {
				if position.owner == owner {
					needed[position.sequence] = true
				}
			}
			sequences := make([]U64, 0, len(needed))
			for sequence := range needed {
				sequences = append(sequences, sequence)
			}
			sort.Slice(sequences, func(i, j int) bool { return sequences[i] < sequences[j] })
			for _, sequence := range sequences {
				err := readReportPosition(ctx, bucket, owner, sequence, func(id string, ref reportReference, prior DeviceReport) error {
					if prior.Verify(keys[owner]) != nil {
						return errors.New("stored report position does not verify against the immutable device key")
					}
					position := reportPosition{owner, ref.ReportSequence}
					if positions[position] {
						if known[position] == nil {
							known[position] = map[string]bool{}
						}
						known[position][id] = true
					}
					return ctx.Err()
				})
				if err != nil {
					return err
				}
			}
		}
		for i, report := range reports {
			if err := ctx.Err(); err != nil {
				return err
			}
			owner := reportOwner{report.NetworkID, report.DeviceID}
			through, err := reportPrunedThrough(tx, owner)
			if err != nil {
				return err
			}
			if report.ReportSequence <= through {
				if historical {
					continue
				}
				return ErrReportReplay
			}
			position := reportPosition{owner, report.ReportSequence}
			id := ReleaseDigest(bodies[i])
			ids := known[position]
			if ids[id] {
				fork = fork || len(ids) > 1
				continue
			}
			if !historical && report.ReportSequence < high[owner] && len(ids) == 0 {
				return ErrReportReplay
			}
			fork = fork || len(ids) > 0
			if ids == nil {
				ids = map[string]bool{}
				known[position] = ids
			}
			ids[id] = true
			key := referenceOf(report).key(id)
			if err := bucket.Put(key, bodies[i]); err != nil {
				return err
			}
			if err := indexReport(tx, key, report); err != nil {
				return err
			}
			if err := indexReportMeasurements(tx, key, report); err != nil {
				return err
			}
			if err := indexReportCounters(tx, key, report, keys[owner]); err != nil {
				return err
			}
			at := time.Now()
			if store.now != nil {
				at = store.now()
			}
			if err := receiveReport(tx, key, at); err != nil {
				return err
			}
			changed[position], changedOwners[owner] = true, true
			if position.sequence != ^U64(0) {
				changed[reportPosition{owner, position.sequence + 1}] = true
			}
			touched[storedReportRange{report.NetworkID, reportScope{report.DeviceID, reportRangeStart(report.ReportSequence), reportLeafHeight}}] = true
		}
		for owner := range changedOwners {
			earliest, err := lowestReportPosition(bucket, owner)
			if err != nil {
				return err
			}
			changed[reportPosition{owner, low[owner]}] = true
			changed[reportPosition{owner, earliest}] = true
		}
		if err := updateReportEventPositions(ctx, tx, changed); err != nil {
			return err
		}
		for group := range touched {
			if err := updateReportRange(tx, group); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return err
	}
	if fork {
		return ErrReportEquivocation
	}
	return nil
}

// Latest returns original highest reports. A highest-sequence fork has no winner.
// Read failures are explicit so the UI cannot silently serve a cached success.
func (store *ObservationStore) Latest(ctx context.Context) ([]DeviceReport, error) {
	result := []DeviceReport{}
	err := store.withDatabase(ctx, false, func(tx *bolt.Tx) error {
		bucket := tx.Bucket(observationBucket)
		cursor := bucket.Cursor()
		for key, _ := cursor.First(); key != nil; {
			if err := ctx.Err(); err != nil {
				return err
			}
			_, location, err := locateReportKey(key)
			if err != nil {
				return err
			}
			owner := reportOwner{location.NetworkID, location.DeviceID}
			highest, err := highestReportPosition(bucket, owner)
			if err != nil {
				return err
			}
			var original DeviceReport
			count := 0
			err = readReportPosition(ctx, bucket, owner, highest, func(_ string, _ reportReference, report DeviceReport) error {
				count++
				original = report
				return nil
			})
			if err != nil {
				return err
			}
			if count == 1 {
				result = append(result, original)
			}
			key, _ = cursor.Seek(reportOwnerEnd(owner))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(result, func(i, j int) bool { return reportBefore(result[i], nil, result[j], nil) })
	return result, nil
}
func verifyCurrentReport(report DeviceReport, projection Projection, releases ...ReleaseSet) error {
	return verifyCurrentReportUsing(report, projection, func(id string) (DeviceView, error) {
		return ProjectDeviceView(projection, id, releases...)
	})
}

func verifyCurrentReportUsing(report DeviceReport, projection Projection, viewFor func(string) (DeviceView, error)) error {
	return verifyCurrentReportUsingDigest(report, projection, func(id string) (DeviceView, string, error) {
		view, err := viewFor(id)
		if err != nil {
			return DeviceView{}, "", err
		}
		digest, err := DeviceViewDigest(view)
		if err != nil {
			return DeviceView{}, "", errors.New("device report view is stale")
		}
		return view, digest, nil
	})
}

// The callback supplies a View and its digest from the same immutable request
// inputs. Report signatures, scope and execution fields are still checked here.
func verifyCurrentReportUsingDigest(report DeviceReport, projection Projection, viewFor func(string) (DeviceView, string, error)) error {
	if report.NetworkID != projection.NetworkID {
		return errors.New("device report belongs to another network")
	}
	authorization, found := identityFor(projection, report.DeviceID)
	if !found || report.Verify(authorization.DevicePublicKey) != nil {
		return errors.New("device report signature or authorization rejected")
	}
	view, digest, err := viewFor(report.DeviceID)
	if err != nil {
		return err
	}
	if view.NetworkID != projection.NetworkID || view.DeviceID != report.DeviceID || report.ViewDigest != digest {
		return errors.New("device report view is stale")
	}
	return verifyReportViewFields(report, view)
}
func verifyReportViewFields(report DeviceReport, view DeviceView) error {
	if err := verifyWireGuardCounters(report.WireGuardCounters, view); err != nil {
		return err
	}
	if report.Multipath != nil && len(MultipathPathsForView(view, report.Multipath.Paths)) != len(report.Multipath.Paths) {
		return errors.New("multipath observation is outside the authenticated view")
	}
	if report.Runtime.NodeServiceChannels != nil {
		for _, channel := range *report.Runtime.NodeServiceChannels {
			route, exists := view.NodeServiceRoute(channel.NodeID)
			if !exists || route.GatewayNodeID != view.DeviceID || route.NodeID == view.DeviceID ||
				!slices.ContainsFunc(view.Resources, func(resource TransportResource) bool {
					return resource.Kind == channel.Transport && nodeMayAttach(view, channel.NodeID, resource)
				}) {
				return errors.New("reported node Service attachment is outside the authenticated gateway assignment")
			}
		}
	}
	if report.Preference != nil || report.PolicyChoices != nil {
		return errors.New("historical routing preferences cannot enter current reports")
	}
	if (view.InternetRanges != nil) != (report.ServicePolicyIDs != nil) {
		return errors.New("report preference does not match its authenticated View")
	}
	if report.ServicePolicyIDs != nil {
		if err := verifyReportedServiceChoices(report, view); err != nil {
			return err
		}
	}
	if report.PolicyID != "" {
		if !containsString(view.Responsibilities, "access") || !containsString(view.PolicyIDs, report.PolicyID) {
			return errors.New("reported policy is outside the device's access grants")
		}
		allowed := false
		for _, policy := range view.Policies {
			allowed = allowed || policy.ID == report.PolicyID && policy.Action == "allow"
		}
		if !allowed {
			return errors.New("reported policy is not an allowed current Policy")
		}
	}
	servicesByID := map[string]Service{}
	for _, service := range view.Services {
		servicesByID[service.ID] = service
	}
	for serviceID, policyID := range report.LANPolicyIDs {
		service := servicesByID[serviceID]
		allowed := containsString(view.Responsibilities, "access") && containsString(view.PolicyIDs, policyID) && (service.Kind == "local_network" || service.NodeService != nil)
		matched := false
		for _, policy := range view.Policies {
			matched = matched || policy.ID == policyID && policy.ServiceID == serviceID && policy.Action == "allow"
		}
		if !allowed || !matched {
			return errors.New("reported LAN choice is outside independent access grants")
		}
	}
	if report.PolicyID != "" {
		for _, policy := range view.Policies {
			if policy.ID == report.PolicyID && servicesByID[policy.ServiceID].Kind != "internet" {
				return errors.New("current Internet Policy names a LAN permission")
			}
		}
	}
	if len(report.Selections) > 0 && report.PolicyID == "" && len(report.LANPolicyIDs) == 0 && report.ServicePolicyIDs == nil {
		return errors.New("selected routes require the current Policy")
	}
	owned := map[string]TransportResource{}
	for _, resource := range view.Resources {
		if resource.OwnerNodeID == view.DeviceID && (resource.Kind == "hysteria2" || resource.Kind == "wireguard") {
			owned[resource.ID] = resource
		}
	}
	if report.Runtime.Resources != nil {
		if report.Runtime.AppliedViewDigest != report.ViewDigest || len(*report.Runtime.Resources) != len(owned) {
			return errors.New("resource readback is not for the complete applied view")
		}
		for _, value := range *report.Runtime.Resources {
			resource, exists := owned[value.ResourceID]
			digest, err := InboundACLDigest(view, value.ResourceID)
			if !exists || resource.ListenerID != value.ListenerID || err != nil || value.ACLDigest != digest {
				return errors.New("resource readback does not match its current listener and ACL")
			}
			if resource.Kind == "wireguard" && (value.PublicKey != *resource.Authentication.PublicKey || value.CertificateDigest != "") || resource.Kind == "hysteria2" && (value.PublicKey != "" || ValidateDigest(value.CertificateDigest) != nil) {
				return errors.New("resource readback identity does not match its transport")
			}
			for _, port := range value.AlternateUDPPorts() {
				if !slices.ContainsFunc(resource.PeerPorts(), func(candidate TransportPeerPort) bool {
					return candidate.Port == port
				}) {
					return errors.New("alternate UDP readback is outside the current peer configuration")
				}
			}
		}
	} else if len(owned) != 0 && report.Runtime.State == "running" && report.Runtime.AppliedViewDigest == report.ViewDigest {
		return errors.New("running resource execution has no listener and ACL readback")
	}
	execution, err := ProjectDeviceCandidates(view, report.SelectedPolicyIDs(view))
	if err != nil {
		return err
	}
	routes := map[string]RouteCandidate{}
	for _, route := range execution.Routes {
		routes[route.ID] = route
	}
	for _, selection := range report.Selections {
		route, found := routes[selection.CandidateID]
		if !found || route.ServiceID != selection.ServiceID || route.PolicyID != selection.PolicyID || route.PolicyID != report.SelectedPolicy(route.ServiceID) {
			return errors.New("report selection is outside the current view")
		}
	}
	egressProbes, err := EgressProbes(view)
	if err != nil {
		return err
	}
	egressSpecs := map[string]bool{}
	for _, probe := range egressProbes {
		egressSpecs[probe.SpecDigest+"\x00"+probe.Target] = true
	}
	linkSpecs, err := LinkSpecifications(view)
	if err != nil {
		return err
	}
	links := map[string]NetworkLink{}
	for _, link := range execution.Links {
		links[link.ID] = link
	}
	var resourceProbes []ResourceProbe
	for _, observation := range report.Observations {
		if observation.Level == "egress" {
			allowed := egressSpecs[observation.SpecDigest+"\x00"+observation.Target]
			if !allowed {
				return errors.New("egress observation is outside the source's current responsibility and Service permission")
			}
			continue
		}
		if observation.Level == "resource" {
			if resourceProbes == nil {
				var err error
				resourceProbes, err = FirstHopProbes(execution)
				if err != nil {
					return err
				}
			}
			if err := verifyResourceObservation(observation, resourceProbes); err != nil {
				return err
			}
			continue
		}
		if observation.Level == "link" {
			link, found := links[observation.LinkID]
			if !found || link.FromNodeID != view.DeviceID || !matchesNativeLinkObservation(observation, link, linkSpecs[link.ID]) {
				return errors.New("Link observation is outside the current source specification")
			}
			continue
		}
		route, found := routes[observation.CandidateID]
		if !found || observation.Level != "service" || route.ServiceID != observation.ServiceID || route.SpecDigest != observation.SpecDigest {
			return errors.New("report observation specification is outside the current view")
		}
		allowed := false
		for _, set := range execution.BusinessProbeTargets {
			if set.ServiceID == observation.ServiceID {
				for _, target := range set.Targets {
					allowed = allowed || target == observation.Target
				}
			}
		}
		if !allowed {
			return errors.New("report observation target is outside the current view")
		}
	}
	return nil
}

// SelectedPolicyIDs is a disposable ordered inventory of explicit selections.
func (report DeviceReport) SelectedPolicyIDs(views ...DeviceView) []string {
	values := map[string]bool{}
	if report.ServicePolicyIDs != nil && len(views) != 0 {
		for _, service := range views[0].Services {
			if service.Kind == "local_network" || service.NodeService != nil || containsString(*report.EnabledInternetServiceIDs, service.ID) {
				if id := (*report.ServicePolicyIDs)[service.ID]; id != "" {
					values[id] = true
				}
			}
		}
	}
	if report.PolicyID != "" {
		values[report.PolicyID] = true
	}
	for _, id := range report.LANPolicyIDs {
		values[id] = true
	}
	result := make([]string, 0, len(values))
	for id := range values {
		result = append(result, id)
	}
	sort.Strings(result)
	return result
}

func verifyReportedServiceChoices(report DeviceReport, view DeviceView) error {
	if report.EnabledInternetServiceIDs == nil {
		return errors.New("report lacks enabled Internet Services")
	}
	grants := make(map[string]string, len(view.PolicyIDs))
	for _, policy := range view.Policies {
		if policy.Action == "allow" && containsString(view.PolicyIDs, policy.ID) {
			grants[policy.ID] = policy.ServiceID
		}
	}
	for service, policy := range *report.ServicePolicyIDs {
		if grants[policy] != service {
			return errors.New("reported Service choice is outside its current grants")
		}
	}
	var fallback bool
	for _, id := range *report.EnabledInternetServiceIDs {
		ref, present := view.InternetRangeFor(id)
		if !present || (*report.ServicePolicyIDs)[id] == "" || fallback && ref.IsDefault() {
			return errors.New("reported Internet enablement is outside its grants or repeats the default")
		}
		fallback = fallback || ref.IsDefault()
	}
	return nil
}
