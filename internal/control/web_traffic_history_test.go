package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"loom/protocol"

	bolt "go.etcd.io/bbolt"
)

func TestTrafficHistoryPartialPeersPreserveComparableIntervals(t *testing.T) {
	key := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	identity := projectedDeviceIdentity{ID: "demo-device", DevicePublicKey: public}
	digest := "sha256:" + strings.Repeat("0", 64)
	now := time.Date(2030, 1, 2, 12, 30, 0, 0, time.UTC)
	peer := func(name byte, rx, tx U64) WireGuardPeerCounter {
		return WireGuardPeerCounter{PublicKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{name}, 32)), RXBytes: rx, TXBytes: tx, Links: []WireGuardCounterLink{{LinkID: "demo-link-" + string(name), SpecDigest: digest}}}
	}
	sets := [][]WireGuardPeerCounter{
		{peer('a', 100, 200), peer('b', 1000, 2000)},
		{peer('a', 200, 400), peer('b', 1200, 2400)},
		{peer('a', 300, 600), peer('c', 50, 100)},
	}
	reports := make([]DeviceReport, len(sets))
	for i, peers := range sets {
		sort.Slice(peers, func(i, j int) bool { return peers[i].PublicKey < peers[j].PublicKey })
		at := now.Add(time.Duration(i-2) * time.Minute).UnixMilli()
		var err error
		reports[i], err = SignDeviceReport(DeviceReport{Schema: 3, NetworkID: "demo-network", DeviceID: identity.ID, ReportSequence: U64(i + 1), ViewDigest: digest, NetworkGeneration: "demo-underlay", ReportedAt: at, Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: digest}, WireGuardCounters: &WireGuardCounters{Interface: "wg-shared", Epoch: strings.Repeat("a", 32), ObservedAt: at, Peers: peers}}, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	testSetObservationReports(t, root, reports, public)
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	original := testObservationBytes(t, store)
	device, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, nil, now)
	if err != nil || device.Recent == nil || device.Recent.RXBytes != 400 || device.Recent.TXBytes != 800 || device.Recent.CoveredMS != 120000 {
		t.Fatal("peer membership change erased the remaining adjacent peer deltas", device.Recent, err)
	}
	for _, name := range []byte{'a', 'b', 'c'} {
		value := peer(name, 0, 0)
		scope := &trafficLinkScope{id: value.Links[0].LinkID, spec: digest, endpoint: "wg-shared", peer: value.PublicKey}
		got, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, scope, now)
		if err != nil {
			t.Fatal(err)
		}
		if name == 'a' {
			if got.Recent == nil || got.Recent.RXBytes != 200 || got.Recent.TXBytes != 400 || got.Recent.CoveredMS != 120000 {
				t.Fatal("the continuously observed Link lost its current rate", got.Recent)
			}
			continue
		}
		if got.Recent != nil {
			t.Fatal("missing or newly observed peer invented a current Link rate", string(name))
		}
		var historic *WebTrafficDelta
		for _, bucket := range got.Buckets {
			if bucket.Delta != nil {
				historic = bucket.Delta
			}
		}
		if name == 'b' && (historic == nil || historic.RXBytes != 200 || historic.TXBytes != 400 || historic.CoveredMS != 60000) {
			t.Fatal("a peer missing now erased its original valid history", historic)
		}
		if name == 'c' && historic != nil {
			t.Fatal("a new peer with no adjacent sample became measured zero")
		}
	}
	if !bytes.Equal(original, testObservationBytes(t, store)) {
		t.Fatal("partial queries changed the original signed reports")
	}
}

func TestTrafficCounterDifferenceIsPerAdjacentObservedPeer(t *testing.T) {
	peer := func(name byte, count U64) WireGuardPeerCounter {
		return WireGuardPeerCounter{PublicKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{name}, 32)), RXBytes: count, TXBytes: 2 * count, Links: []WireGuardCounterLink{}}
	}
	projection := func(seq U64, peers ...WireGuardPeerCounter) reportCounterProjection {
		if peers == nil {
			peers = []WireGuardPeerCounter{}
		}
		sort.Slice(peers, func(i, j int) bool { return peers[i].PublicKey < peers[j].PublicKey })
		return reportCounterProjection{ReportSequence: seq, NetworkGeneration: "demo-underlay", WireGuardCounters: &WireGuardCounters{Interface: "wg-shared", Epoch: strings.Repeat("a", 32), ObservedAt: int64(seq) * 60000, Peers: peers}}
	}
	for _, tc := range []struct {
		name      string
		old, next reportCounterProjection
		rx, tx    U64
		valid     bool
	}{
		{"membership change", projection(1, peer('a', 10), peer('b', 100)), projection(2, peer('a', 20), peer('c', 1000)), 10, 20, true},
		{"one peer reset", projection(1, peer('a', 10), peer('b', 100)), projection(2, peer('a', 20), peer('b', 0)), 10, 20, true},
		{"disjoint", projection(1, peer('a', 10)), projection(2, peer('b', 100)), 0, 0, false},
		{"none observed", projection(1), projection(2), 0, 0, false},
		{"observed zero", projection(1, peer('a', 10)), projection(2, peer('a', 10)), 0, 0, true},
		{"absence interrupts peer", projection(2, peer('c', 10)), projection(3, peer('a', 30)), 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rx, tx, valid := counterDifference(tc.old, tc.next, nil)
			if rx != tc.rx || tx != tc.tx || valid != tc.valid {
				t.Fatal("adjacent peer intersection was miscounted", rx, tx, valid)
			}
		})
	}
}

func TestTrafficHistoryCounterProjectionPreservesOriginalResultsAndProofScope(t *testing.T) {
	key := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	identity := projectedDeviceIdentity{ID: "demo-device", DevicePublicKey: public}
	peer := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	digest := "sha256:" + strings.Repeat("0", 64)
	now := time.Date(2030, 1, 2, 12, 30, 0, 0, time.UTC)
	networks := []LocalNetworkPrefix{{Prefix: "192.0.2.0/24", LAN: true}}
	reports := make([]DeviceReport, 3)
	for i := range reports {
		at := now.Add(time.Duration(i-2) * time.Minute).UnixMilli()
		report := DeviceReport{Schema: 3, NetworkID: "demo-network", DeviceID: identity.ID, ReportSequence: U64(i + 1), ViewDigest: digest,
			NetworkGeneration: "demo-underlay", ReportedAt: at, PolicyID: "demo-policy", Selections: []ReportSelection{{ServiceID: "demo-service", PolicyID: "demo-policy", CandidateID: digest}},
			LocalNetworks: &networks,
			Observations:  []Observation{},
			Components:    []ComponentReadback{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: digest},
			WireGuardCounters: &WireGuardCounters{Interface: "resource:demo-wg", Epoch: strings.Repeat("a", 32), ObservedAt: at,
				Peers: []WireGuardPeerCounter{{PublicKey: peer, RXBytes: U64(math.MaxUint64 - 900 + uint64(i)*100), TXBytes: U64(math.MaxUint64 - 1500 + uint64(i)*500), Links: []WireGuardCounterLink{}}}}}
		for j := 0; j < 128; j++ {
			report.Observations = append(report.Observations, Observation{Level: "service", ServiceID: "demo-service", CandidateID: digest, SpecDigest: digest,
				Target: fmt.Sprintf("https://demo-%03d.example/probe", j), Action: "https_request", NetworkGeneration: "demo-underlay", Result: "available", ObservedAt: at, ValidUntil: at + 30000})
		}
		var err error
		reports[i], err = SignDeviceReport(report, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	testSetObservationReports(t, root, reports, public)
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	before := testObservationBytes(t, store)
	var first WebDeviceTraffic
	for _, state := range []string{"cold", "hot", "cleared"} {
		if state == "cleared" {
			store.cache.clear()
		}
		got, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, nil, now)
		if err != nil || got.Recent == nil || got.Recent.RXBytes != 200 || got.Recent.TXBytes != 1000 || got.Recent.CoveredMS != 120000 {
			t.Fatal("projection changed original large-integer deltas or coverage", state, got.Recent, err)
		}
		if state == "cold" {
			first = got
		} else if !reflect.DeepEqual(first, got) {
			t.Fatal("proof cache changed the actual history result", state)
		}
	}
	aged, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, nil, now.Add(4*time.Minute))
	if err != nil || aged.Recent != nil || !reflect.DeepEqual(first.Buckets, aged.Buckets) {
		t.Fatal("unchanged originals froze the current rate or changed historical buckets", err)
	}
	raw, err := CanonicalEncode(reports[2])
	if err != nil {
		t.Fatal(err)
	}
	other := testKey(t)
	wrong := base64.RawURLEncoding.EncodeToString(other.Public().(ed25519.PublicKey))
	for _, rejected := range []string{wrong, ""} {
		changed := identity
		changed.DevicePublicKey = rejected
		if _, err := store.deviceTrafficHistory(context.Background(), "demo-network", changed, nil, now); err == nil {
			t.Fatal("counter projection supplied a different or missing verification key")
		}
	}
	oldRaw, err := CanonicalEncode(reports[0])
	if err != nil {
		t.Fatal(err)
	}
	oldPosition := referenceOf(reports[0]).key(ReleaseDigest(oldRaw))
	changed := bytes.Replace(oldRaw, []byte(`"result":"available"`), []byte(`"result":"unavailable"`), 1)
	if err := store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error {
		return tx.Bucket(observationBucket).Put(oldPosition, changed)
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, nil, now)
	if err != nil || !reflect.DeepEqual(first, got) {
		t.Fatal("historical body corruption changed the transactionally derived read boundary", err)
	}
	keys := map[reportOwner]string{{"demo-network", identity.ID}: public}
	if err := store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
		return verifyReportCounters(context.Background(), tx, keys)
	}); err == nil {
		t.Fatal("explicit verification did not detect a changed historical original")
	}
	if err := store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error {
		return tx.Bucket(observationBucket).Put(oldPosition, oldRaw)
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, testObservationBytes(t, store)) {
		t.Fatal("counter projection rewrote signed originals")
	}
	position := referenceOf(reports[2]).key(ReleaseDigest(raw))
	prior, err := CanonicalEncode(reports[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.verifiedReport(prior, public); err != nil {
		t.Fatal(err)
	}
	if err := store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error { return tx.Bucket(observationBucket).Put(position, prior) }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, nil, now); err == nil {
		t.Fatal("a verified counter projection hid a changed highest physical position")
	}
}

func TestTrafficHistoryUsesOnlyOriginalAdjacentScopedCounters(t *testing.T) {
	key := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	identity := projectedDeviceIdentity{ID: "demo-device", DevicePublicKey: public}
	peer := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	digest := "sha256:" + strings.Repeat("0", 64)
	now := time.Date(2030, 1, 2, 12, 30, 0, 0, time.UTC)
	makeReport := func(seq U64, at time.Time, rx, tx U64) DeviceReport {
		return DeviceReport{Schema: 3, NetworkID: "demo-network", DeviceID: identity.ID, ReportSequence: seq, ViewDigest: digest, NetworkGeneration: "demo-underlay", ReportedAt: at.UnixMilli(), Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: digest}, WireGuardCounters: &WireGuardCounters{Interface: "resource:demo-wg", Epoch: strings.Repeat("a", 32), ObservedAt: at.UnixMilli(), Peers: []WireGuardPeerCounter{{PublicKey: peer, RXBytes: rx, TXBytes: tx, Links: []WireGuardCounterLink{{LinkID: "demo-link", SpecDigest: digest}}}}}}
	}
	base := func() []DeviceReport {
		return []DeviceReport{makeReport(1, now.Add(-2*time.Minute), 100, 200), makeReport(2, now.Add(-time.Minute), 1100, 2200), makeReport(3, now, 3100, 5200)}
	}
	for _, tc := range []struct {
		name     string
		change   func([]DeviceReport) []DeviceReport
		rx, tx   U64
		coverage int64
	}{
		{"normal", func(v []DeviceReport) []DeviceReport { return v }, 3000, 5000, 120000},
		{"actual zero", func(v []DeviceReport) []DeviceReport {
			for i := range v {
				v[i].WireGuardCounters.Peers[0].RXBytes = 0
				v[i].WireGuardCounters.Peers[0].TXBytes = 0
			}
			return v
		}, 0, 0, 120000},
		{"latest fork", func(v []DeviceReport) []DeviceReport {
			other := makeReport(3, now, 4000, 6000)
			return append(v, other)
		}, 1000, 2000, 60000},
		{"future report", func(v []DeviceReport) []DeviceReport { v[2].ReportedAt = now.Add(time.Second).UnixMilli(); return v }, 1000, 2000, 60000},
		{"counter ahead of report", func(v []DeviceReport) []DeviceReport {
			v[2].ReportedAt = now.Add(-10 * time.Second).UnixMilli()
			return v
		}, 3000, 5000, 120000},
		{"latest missing", func(v []DeviceReport) []DeviceReport { v[2].WireGuardCounters = nil; return v }, 1000, 2000, 60000},
		{"missing sample", func(v []DeviceReport) []DeviceReport { v[1].WireGuardCounters = nil; return v }, 0, 0, 0},
		{"counter reset", func(v []DeviceReport) []DeviceReport { v[2].WireGuardCounters.Peers[0].RXBytes = 0; return v }, 1000, 2000, 60000},
		{"new owner", func(v []DeviceReport) []DeviceReport {
			v[2].WireGuardCounters.Epoch = strings.Repeat("b", 32)
			return v
		}, 1000, 2000, 60000},
		{"new network", func(v []DeviceReport) []DeviceReport { v[2].NetworkGeneration = "demo-other-underlay"; return v }, 1000, 2000, 60000},
		{"sequence gap", func(v []DeviceReport) []DeviceReport { return []DeviceReport{v[0], v[2]} }, 0, 0, 0},
		{"time rollback", func(v []DeviceReport) []DeviceReport {
			v[2].WireGuardCounters.ObservedAt = now.Add(-90 * time.Second).UnixMilli()
			return v
		}, 1000, 2000, 60000},
		{"same sample time contradiction", func(v []DeviceReport) []DeviceReport {
			v[2].WireGuardCounters.ObservedAt = v[1].WireGuardCounters.ObservedAt
			return v
		}, 0, 0, 0},
		{"large gap", func(v []DeviceReport) []DeviceReport {
			v[0].WireGuardCounters.ObservedAt = now.Add(-5 * time.Minute).UnixMilli()
			return v
		}, 2000, 3000, 60000},
		{"hour boundary", func(v []DeviceReport) []DeviceReport {
			v = v[:2]
			v[0].WireGuardCounters.ObservedAt = now.Truncate(time.Hour).Add(-time.Minute).UnixMilli()
			v[1].WireGuardCounters.ObservedAt = now.Truncate(time.Hour).Add(time.Minute).UnixMilli()
			return v
		}, 0, 0, 0},
		{"same sequence fork", func(v []DeviceReport) []DeviceReport {
			other := makeReport(2, now.Add(-time.Minute), 1200, 2300)
			return append(v, other)
		}, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reports := tc.change(base())
			for i := range reports {
				var err error
				reports[i], err = SignDeviceReport(reports[i], key)
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			testSetObservationReports(t, root, reports, public)
			original := testObservationBytes(t, root)
			var first WebDeviceTraffic
			for i := 0; i < 2; i++ {
				store, err := testOpenObservationStore(t, root)
				if err != nil {
					t.Fatal(err)
				}
				got, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, nil, now)
				if err != nil {
					t.Fatal(err)
				}
				var rx, tx U64
				var coverage int64
				for _, bucket := range got.Buckets {
					if bucket.Delta != nil {
						rx += bucket.Delta.RXBytes
						tx += bucket.Delta.TXBytes
						coverage += bucket.Delta.CoveredMS
					}
				}
				if rx != tc.rx || tx != tc.tx || coverage != tc.coverage {
					t.Fatalf("got rx=%d tx=%d ms=%d", rx, tx, coverage)
				}
				if i == 0 {
					first = got
				} else if !reflect.DeepEqual(first, got) {
					t.Fatal("restart changed derived history")
				}
				if !bytes.Equal(original, testObservationBytes(t, store)) {
					t.Fatal("query rewrote signed samples")
				}
				if tc.coverage == 0 {
					for _, bucket := range got.Buckets {
						if bucket.Delta != nil {
							t.Fatal("unknown became zero")
						}
					}
				}
				if tc.name == "future report" || tc.name == "counter ahead of report" || tc.name == "new owner" || tc.name == "new network" || tc.name == "time rollback" || tc.name == "latest fork" || tc.name == "latest missing" {
					if got.Recent != nil {
						t.Fatal("prior owner or clock range became a current rate")
					}
				}
				if tc.name == "normal" {
					if got.Recent == nil || got.Recent.TXBytes != 5000 || got.Recent.CoveredMS != 120000 {
						t.Fatal("recent rate lost actual coverage")
					}
					wrong := &trafficLinkScope{id: "demo-link", spec: "sha256:" + strings.Repeat("1", 64), endpoint: "resource:demo-wg", peer: peer}
					hidden, err := store.deviceTrafficHistory(context.Background(), "demo-network", identity, wrong, now)
					if err != nil || hidden.Recent != nil {
						t.Fatal("old link scope leaked into new one", err)
					}
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestTrafficHistoryFormalScopesAndAuthentication(t *testing.T) {
	p := relayProjectionFixture(t)
	root, config, genesis := authorityFixture(t)
	authority, err := InitializeAuthority(root, config, genesis)
	if err != nil {
		t.Fatal(err)
	}
	p.Config = authority.Snapshot().Config
	p.NetworkIntent.Services[0].RestrictToProbeTargets = nil
	definition := InternetRangeDefinition{
		Additions: []protocol.InternetRule{"demo-service.example:443"},
		Removals:  []protocol.InternetRule{},
	}
	manifest, err := CompileInternetRange(definition, nil)
	if err != nil {
		t.Fatal(err)
	}
	rangeDigest, err := InternetRangeDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	ref := InternetRangeReference{ServiceID: p.NetworkIntent.Services[0].ID, Digest: rangeDigest}
	p.InternetRanges = &[]InternetRangeReference{ref}
	p.InternetRangeSummaries = []InternetRangeSummary{summarizeInternetRange(ref, manifest, definition)}
	release, component := expectedReleaseFixture()
	component.NodeID = "demo-entry"
	component.ID, err = ExpectedComponentID(component.NodeID, component.ComponentID, component.Platform)
	if err != nil {
		t.Fatal(err)
	}
	p.NetworkIntent.ExpectedComponents = []ExpectedComponent{component}
	if _, err = ProjectDeviceView(p, component.NodeID); err != errExpectedRelease {
		t.Fatalf("fixture must require an independent component release to build a full View: %v", err)
	}

	link := testDerivedLink(t, p, "demo-entry", "demo-exit")
	reverse := testDerivedLink(t, p, "demo-exit", "demo-entry")
	now := time.Date(2030, 1, 2, 12, 30, 0, 0, time.UTC)
	var reports []DeviceReport
	for index, node := range []string{link.FromNodeID, link.ToNodeID} {
		key := testKey(t)
		public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		for i := range p.DeviceAuthorizations {
			if p.DeviceAuthorizations[i].ID == node {
				p.DeviceAuthorizations[i].DevicePublicKey = public
			}
		}
		view, err := ProjectDeviceView(p, node, release.original)
		if err != nil || len(view.SortedInternetRangeDigests()) != 1 {
			t.Fatal("fixture needs a certified Internet range", err)
		}
		tag, peers, err := WireGuardCounterBindings(view)
		if err != nil || tag != WireGuardEndpointTag || len(peers) == 0 {
			t.Fatal("signed View could not bind WG counters without range contents", err)
		}
		digest, err := DeviceViewDigest(view)
		if err != nil {
			t.Fatal(err)
		}
		resources := []ResourceReadback{}
		for _, resource := range view.Resources {
			if resource.OwnerNodeID != node {
				continue
			}
			acl, err := InboundACLDigest(view, resource.ID)
			if err != nil {
				t.Fatal(err)
			}
			value := ResourceReadback{ResourceID: resource.ID, ListenerID: resource.ListenerID,
				Listen: net.JoinHostPort(resource.DialHost, strconv.Itoa(resource.DialPort)), ACLDigest: acl}
			if resource.Kind == "wireguard" {
				value.PublicKey = *resource.Authentication.PublicKey
			} else {
				value.CertificateDigest = ReleaseDigest([]byte("demo-certificate"))
			}
			resources = append(resources, value)
		}
		for step := range 2 {
			at := now.Add(time.Duration(step-1) * time.Minute).UnixMilli()
			values := append([]WireGuardPeerCounter{}, peers...)
			for i := range values {
				values[i].TXBytes = U64((index+1)*step) * 1000
			}
			report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: p.NetworkID, DeviceID: node,
				ReportSequence: U64(step + 1), ViewDigest: digest, NetworkGeneration: "demo-underlay", ReportedAt: at,
				ServicePolicyIDs: new(map[string]string{}), EnabledInternetServiceIDs: new([]string{}),
				Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{},
				Runtime:           RuntimeReadback{State: "running", AppliedViewDigest: digest, Resources: &resources},
				WireGuardCounters: &WireGuardCounters{Interface: tag, Epoch: strings.Repeat("a", 32), ObservedAt: at, Peers: values}}, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyCurrentReport(report, p, release.original); err != nil {
				t.Fatal("authenticated report with current counter binding was rejected", err)
			}
			reports = append(reports, report)
		}
	}

	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	authority.projection = p
	server := &Server{Runtime: &Runtime{Config: config, Authority: authority, Reports: store}, Now: func() time.Time { return now }}
	for _, report := range reports {
		identity := tunnelIdentity{Mode: "device", DeviceID: report.DeviceID}
		response := enrollmentHTTP(t, server, "/device/report", report, identity)
		if response.Code != http.StatusOK {
			t.Fatalf("signed counter report did not persist: %d %s", response.Code, response.Body.String())
		}
	}
	original := testObservationBytes(t, store)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if !bytes.Equal(original, testObservationBytes(t, store)) {
		t.Fatal("reopening the store changed signed report originals")
	}
	server.Runtime.Reports = store
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"device=demo-entry", 200}, {"link=" + link.ID, 200}, {"link=" + reverse.ID, 200}, {"network=" + p.NetworkID, 200},
		{"device=demo-absent", 404}, {"link=demo-absent", 404}, {"network=demo-absent", 404},
		{"", 400}, {"device=demo-entry&link=demo-link", 400}, {"device=demo-entry&device=demo-entry", 400}, {"peer=demo-entry", 400},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/control/ui/traffic-history?"+tc.query, nil)
		response := httptest.NewRecorder()
		server.AdminHandler().ServeHTTP(response, req)
		if response.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.query, response.Code, response.Body.String())
		}
		if tc.query == "link="+link.ID || tc.query == "link="+reverse.ID {
			var result WebTrafficHistory
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Devices) != 2 {
				t.Fatalf("both authorized endpoints must be present: %s: %v", response.Body.String(), err)
			}
			for i, id := range []string{link.FromNodeID, link.ToNodeID} {
				device := result.Devices[i]
				if device.DeviceID != id || device.Recent == nil || device.Recent.TXBytes != U64(i+1)*1000 {
					t.Fatalf("direction %s counted the wrong peer or lost its signed delta: %+v", tc.query, device.Recent)
				}
			}
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/control/ui/traffic-history?device=demo-entry", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("untrusted request accepted: %d", response.Code)
	}
	for i := range p.DeviceAuthorizations {
		if p.DeviceAuthorizations[i].ID == "demo-entry" {
			p.DeviceAuthorizations = append(p.DeviceAuthorizations[:i], p.DeviceAuthorizations[i+1:]...)
			break
		}
	}
	server.Runtime.Authority.projection = p
	for _, query := range []string{"device=demo-entry", "link=" + link.ID} {
		response := httptest.NewRecorder()
		server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/control/ui/traffic-history?"+query, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("revoked scope retained: %s %d", query, response.Code)
		}
	}
}
