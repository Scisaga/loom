package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestReportRetainedCopyMatchesAllRebuiltIndexesAcrossOwners(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	private := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	keys := map[reportOwner]string{}
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{"demo-copy-a", "demo-copy-b", "demo-copy-c"} {
		keys[reportOwner{"demo-network", device}] = public
		for sequence := U64(1); sequence <= 512; sequence++ {
			value := eventIndexReport(t, private, eventIndexSample{sequence: sequence, variant: int64(sequence)})
			value.DeviceID = device
			value.Runtime = RuntimeReadback{State: "running", AppliedViewDigest: value.ViewDigest}
			value.Observations = []Observation{{Level: "link", LinkID: "demo-link", ResourceID: "demo-wg", Target: "demo.example:443", Action: "hysteria2_echo", SpecDigest: ReleaseDigest([]byte("demo-spec")), NetworkGeneration: value.NetworkGeneration, Result: "available", ObservedAt: 1, ValidUntil: 100000, DurationMS: new(int64(10))}}
			value.WireGuardCounters = &WireGuardCounters{Interface: "resource:demo-wg", Epoch: strings.Repeat("a", 32), ObservedAt: int64(sequence), Peers: []WireGuardPeerCounter{}}
			if sequence < 128 {
				value.WireGuardCounters.Epoch = strings.Repeat("b", 32)
			}
			value.Signature = ""
			value, err = SignDeviceReport(value, private)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Put(value, public); err != nil {
				t.Fatal(err)
			}
		}
	}
	beforeCount := testReportCount(t, store)
	// A real migrated history can have a long unannotated prefix followed by
	// receptions, with gaps. Preserve that input while comparing every index.
	if err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error {
		if err := tx.Bucket(observationBucket).ForEach(func(key, _ []byte) error {
			_, ref, err := locateReportKey(key)
			if err != nil {
				return err
			}
			if ref.ReportSequence > 256 && ref.ReportSequence%3 != 0 {
				return nil
			}
			if at := tx.Bucket(reportReceptionBucket).Get(key); at != nil {
				location := append(receptionIndexPrefix(ref.NetworkID), at...)
				if err := tx.Bucket(reportIndexBucket).Delete(append(location, key...)); err != nil {
					return err
				}
			}
			return tx.Bucket(reportReceptionBucket).Delete(key)
		}); err != nil {
			return err
		}
		return rebuildReportEventIndex(ctx, tx)
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	const limit int64 = 2 << 20
	stats, err := pruneReportsWithLimit(ctx, root, filepath.Join(root, "admin.sock"), limit, func() (map[reportOwner]string, error) { return keys, nil })
	if err != nil {
		t.Fatal(err)
	}
	if stats.RemovedOriginals == 0 || stats.AfterBytes > limit {
		t.Fatal("retained copy did not prune to its physical quota", stats)
	}
	store, err = testOpenObservationStore(t, root, keys)
	if err != nil {
		t.Fatal(err)
	}
	if testReportCount(t, store)+stats.RemovedOriginals != beforeCount {
		t.Fatal("copy lost unaccounted originals")
	}
	if err := store.withDatabase(ctx, false, func(tx *bolt.Tx) error {
		if err := verifyReportCounters(ctx, tx, keys); err != nil {
			return err
		}
		return verifyReportMeasurements(ctx, tx, keys)
	}); err != nil {
		t.Fatal(err)
	}
	before := reportIndexDigestForTest(t, store)
	if err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket(reportIndexBucket); err != nil {
			return err
		}
		if err := ensureReportIndexes(tx); err != nil {
			return err
		}
		if err := ensureReportReceptions(tx, time.Now()); err != nil {
			return err
		}
		if err := rebuildReportCounters(ctx, tx, keys); err != nil {
			return err
		}
		if err := rebuildReportMeasurements(ctx, tx, keys); err != nil {
			return err
		}
		return ensureReportEventIndex(ctx, tx)
	}); err != nil {
		t.Fatal(err)
	}
	if before != reportIndexDigestForTest(t, store) {
		t.Fatal("retained copy left indexes different from a verified rebuild")
	}
}

func TestReportRetentionMultipleOwnersAcrossDeletedBTreePages(t *testing.T) {
	ctx := context.Background()
	private := testKey(t)
	public := base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	keys := map[reportOwner]string{}
	var reports []DeviceReport
	for _, device := range []string{"demo-device-a", "demo-device-b", "demo-device-c"} {
		keys[reportOwner{"demo-network", device}] = public
		for sequence := U64(1); sequence <= 96; sequence++ {
			value := eventIndexReport(t, private, eventIndexSample{sequence: sequence})
			value.DeviceID, value.Signature = device, ""
			value, err := SignDeviceReport(value, private)
			if err != nil {
				t.Fatal(err)
			}
			reports = append(reports, value)
		}
	}
	store, err := testOpenObservationStore(t, root, keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.mergeReports(ctx, reports, keys, true); err != nil {
		t.Fatal(err)
	}
	if err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error {
		removed, err := pruneReportLeaves(ctx, tx, 32)
		if err == nil && removed != 240 {
			return errors.New("did not retain exactly the three highest leaves")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	latest, err := store.Latest(ctx)
	if err != nil || len(latest) != 3 {
		t.Fatal("multiple-owner pruning lost a highest report", err)
	}
	for _, value := range latest {
		if value.ReportSequence != 96 {
			t.Fatal("report progress changed")
		}
	}
}

func reportIndexDigestForTest(t *testing.T, store *ObservationStore) string {
	t.Helper()
	var digest string
	if err := store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
		var err error
		digest, err = reportDatabaseDigest(context.Background(), tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestReportRetentionPreservesSharedSamplesForksIndexesAndRestart(t *testing.T) {
	ctx := context.Background()
	store, root, _, sample, query, sign := sharedMeasurementFixture(t)
	owner := reportOwner{"demo-network", query.source}
	keys := map[reportOwner]string{owner: query.publicKey}
	var original DeviceReport
	for sequence := U64(1); sequence <= 80; sequence++ {
		value := sign(sequence, sample.NetworkGeneration, "running", []Observation{sample})
		if sequence == 1 {
			original = value
		}
		if err := store.Put(value, query.publicKey); err != nil {
			t.Fatal(err)
		}
	}
	fork := sign(80, sample.NetworkGeneration, "stopped", []Observation{sample})
	if err := store.Put(fork, query.publicKey); !errors.Is(err, ErrReportEquivocation) {
		t.Fatal(err)
	}
	if err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error {
		removed, err := pruneReportLeaves(ctx, tx, 3)
		if err == nil && removed != 48 {
			return errors.New("pruning did not remove exactly the three oldest leaves")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	verify := func() {
		t.Helper()
		if err := store.withDatabase(ctx, false, func(tx *bolt.Tx) error {
			through, err := reportPrunedThrough(tx, owner)
			if err != nil || through != 48 {
				return errors.New("retention boundary was lost")
			}
			if err := verifyReportCounters(ctx, tx, keys); err != nil {
				return err
			}
			return verifyReportMeasurements(ctx, tx, keys)
		}); err != nil {
			t.Fatal(err)
		}
		before := reportIndexDigestForTest(t, store)
		if err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error {
			// All derived indexes must equal a complete rebuild over retained originals.
			if err := tx.DeleteBucket(reportIndexBucket); err != nil {
				return err
			}
			if err := ensureReportIndexes(tx); err != nil {
				return err
			}
			if err := ensureReportReceptions(tx, time.Now()); err != nil {
				return err
			}
			if err := rebuildReportCounters(ctx, tx, keys); err != nil {
				return err
			}
			if err := rebuildReportMeasurements(ctx, tx, keys); err != nil {
				return err
			}
			return ensureReportEventIndex(ctx, tx)
		}); err != nil {
			t.Fatal(err)
		}
		if before != reportIndexDigestForTest(t, store) {
			t.Fatal("pruning left indexes different from a rebuild")
		}
	}
	verify()
	if latest, err := store.Latest(ctx); err != nil || len(latest) != 0 {
		t.Fatal("pruning chose a winner at the highest fork", err)
	}
	before := reportIndexDigestForTest(t, store)
	if err := store.mergeReports(ctx, []DeviceReport{original}, keys, true); err != nil {
		t.Fatal(err)
	}
	if before != reportIndexDigestForTest(t, store) {
		t.Fatal("peer history refilled an evicted prefix")
	}
	if err := store.Put(original, query.publicKey); !errors.Is(err, ErrReportReplay) {
		t.Fatal("direct replay crossed retained boundary", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	store, err = testOpenObservationStore(t, root, keys)
	if err != nil {
		t.Fatal(err)
	}
	verify()
	if err := store.mergeReports(ctx, []DeviceReport{original}, keys, true); err != nil {
		t.Fatal(err)
	}
	if testReportCount(t, store) != 33 {
		t.Fatal("restart refilled removed originals")
	}
}

func TestReportRetentionPhysicalQuotaAndStoppedCompaction(t *testing.T) {
	ctx := context.Background()
	store, root, _, sample, query, sign := sharedMeasurementFixture(t)
	owner := reportOwner{"demo-network", query.source}
	keys := map[reportOwner]string{owner: query.publicKey}
	// Real small quota exercises collection repeatedly without a multi-GB fixture.
	const limit int64 = 2 << 20
	store.maxBytes, store.db.MaxSize, store.db.AllocSize = limit, int(limit), 64<<10
	for sequence := U64(1); sequence <= 1100; sequence++ {
		value := sample
		value.ObservedAt += int64(sequence)
		value.ValidUntil += int64(sequence)
		if err := store.Put(sign(sequence, sample.NetworkGeneration, "running", []Observation{value}), query.publicKey); err != nil {
			t.Fatalf("sequence %d: %v", sequence, err)
		}
		info, err := os.Stat(store.path)
		if err != nil || info.Size() > limit {
			t.Fatal("physical report quota exceeded", err)
		}
	}
	if testReportCount(t, store) >= 1100 {
		t.Fatal("quota did not collect history")
	}
	var heads map[string]string
	if err := store.db.View(func(tx *bolt.Tx) error { var err error; heads, err = protectedReportHeads(ctx, tx, keys); return err }); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	stats, err := pruneReportsWithLimit(ctx, root, filepath.Join(root, "admin.sock"), limit, func() (map[reportOwner]string, error) { return keys, nil })
	if err != nil {
		t.Fatal(err)
	}
	if stats.AfterBytes > limit || stats.AfterBytes >= stats.BeforeBytes || stats.ProtectedHeadsDigest != reportHeadDigest(heads) {
		t.Fatal("compaction exceeded quota or changed protected reports", stats)
	}
	store, err = openObservationStoreWithLimit(root, func() (map[reportOwner]string, error) { return keys, nil }, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Put(sign(1101, sample.NetworkGeneration, "running", nil), query.publicKey); err != nil {
		t.Fatal("compacted database could not continue reporting", err)
	}
	if latest, err := store.Latest(ctx); err != nil || len(latest) != 1 || latest[0].ReportSequence != 1101 {
		t.Fatal("highest report did not advance", err)
	}
}

func TestReportPruningCancellationAndInvalidBoundAreAtomic(t *testing.T) {
	store, _, _, sample, query, sign := sharedMeasurementFixture(t)
	for sequence := U64(1); sequence <= 40; sequence++ {
		if err := store.Put(sign(sequence, sample.NetworkGeneration, "stopped", nil), query.publicKey); err != nil {
			t.Fatal(err)
		}
	}
	before := reportIndexDigestForTest(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.withDatabase(ctx, true, func(tx *bolt.Tx) error { _, err := pruneReportLeaves(ctx, tx, 1); return err }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if before != reportIndexDigestForTest(t, store) {
		t.Fatal("cancelled cleanup changed reports")
	}
	for _, raw := range [][]byte{{}, {1}, bytes.Repeat([]byte{0xff}, 8)} {
		if err := store.db.Update(func(tx *bolt.Tx) error {
			bucket, err := tx.CreateBucketIfNotExists(reportRetentionBucket)
			if err != nil {
				return err
			}
			if err := bucket.Put(reportOwnerPrefix(reportOwner{"demo-network", query.source}), raw); err != nil {
				return err
			}
			if validateReportRetention(tx) == nil {
				t.Error("invalid retention boundary accepted")
			}
			return errors.New("rollback fixture")
		}); err == nil {
			t.Fatal("fixture committed")
		}
	}
	if before != reportIndexDigestForTest(t, store) {
		t.Fatal("invalid boundary attempt changed store")
	}
}

func TestReportRangePruningCanonicalAndDifferenceSkipsDiscardedLeaves(t *testing.T) {
	digest := ReleaseDigest([]byte("demo-value"))
	value := reportRanges{Schema: 3, NetworkID: "demo-network", Ranges: []reportRangeSummary{summaryOf(reportScope{"demo-device", 1, 64}, digest)}, Heads: []reportRangeSummary{summaryOf(reportScope{"demo-device", 33, 4}, digest)}, Pruned: []reportPruneBound{{"demo-device", 16}}}
	raw, err := CanonicalEncode(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded reportRanges
	if err := DecodeCanonical(raw, &decoded, ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 16, MaxItems: 128}); err != nil || !reflect.DeepEqual(value, decoded) {
		t.Fatal("pruned ranges did not round trip", err)
	}
	for _, invalid := range [][]reportPruneBound{{}, {{"demo-device", 0}}, {{"demo-device", 17}}, {{"demo-device", 48}}, {{"demo-unknown", 16}}, {{"demo-device", 16}, {"demo-device", 16}}} {
		bad := value
		bad.Pruned = invalid
		if bad.Validate() == nil {
			t.Fatal("noncanonical pruning advertisement accepted", invalid)
		}
	}
	projection := Projection{NetworkID: "demo-network", DeviceAuthorizations: []DeviceAuthorization{{ID: "demo-device"}}}
	unreachable := reportRangeExpander(func(context.Context, []reportScope) (reportIDs, error) {
		t.Fatal("discarded leaf triggered peer expansion")
		return reportIDs{}, nil
	})
	wanted, err := missingReportIDs(context.Background(), projection, []reportRangeSummary{summaryOf(reportScope{"demo-device", 1, reportLeafHeight}, digest)}, 64, unreachable, unreachable, &reportDifferenceBudget{}, map[string]U64{"demo-device": 16})
	if err != nil || len(wanted) != 0 {
		t.Fatal("discarded leaf was requested", err)
	}
}
