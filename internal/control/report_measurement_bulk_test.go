package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func bulkMeasurementReports(t testing.TB, count int) ([]DeviceReport, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("demo-bulk-measurement-index"))
	key := ed25519.NewKeyFromSeed(seed[:])
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	view := ReleaseDigest([]byte("demo-bulk-view"))
	reports := make([]DeviceReport, count)
	for i := range reports {
		samples := make([]Observation, 4)
		for j := range samples {
			samples[j] = Observation{Level: "egress", Target: fmt.Sprintf("https://demo-site-%d.example/health", j), Action: "https_request", SpecDigest: ReleaseDigest([]byte(fmt.Sprintf("demo-spec-%d", j))), NetworkGeneration: "demo-underlay", Result: "available", ObservedAt: at.Add(time.Duration(i/2) * time.Second).UnixMilli(), ValidUntil: at.Add(time.Duration(i/2)*time.Second + time.Minute).UnixMilli(), DurationMS: new(int64(j + 1))}
		}
		sort.Slice(samples, func(i, j int) bool { return compareObservationOrder(samples[i], samples[j]) < 0 })
		var err error
		reports[i], err = SignDeviceReport(DeviceReport{Schema: 3, NetworkID: "demo-network", DeviceID: "demo-egress", ReportSequence: U64(i + 1), ViewDigest: view, NetworkGeneration: "demo-underlay", ReportedAt: at.Add(time.Duration(i+1) * time.Second).UnixMilli(), Runtime: RuntimeReadback{State: "running", AppliedViewDigest: view}, Selections: []ReportSelection{}, Observations: samples, Components: []ComponentReadback{}}, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	return reports, key
}

func TestBulkMeasurementBuildMatchesIncrementalOriginalReferences(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	reports, key := bulkMeasurementReports(t, 128)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if err := store.mergeReports(context.Background(), reports, map[reportOwner]string{{"demo-network", "demo-egress"}: public}, true); err != nil {
		t.Fatal(err)
	}
	read := func() map[string][]byte {
		t.Helper()
		rows := map[string][]byte{}
		if err := store.withDatabase(context.Background(), false, func(tx *bolt.Tx) error {
			return tx.Bucket(reportIndexBucket).Bucket(reportMeasurementBucket).ForEach(func(k, v []byte) error { rows[string(k)] = bytes.Clone(v); return nil })
		}); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	expected, originals := read(), testObservationBytes(t, store)
	if len(expected) != len(reports)*2 {
		t.Fatal("duplicate measurements did not retain one original reference", len(expected))
	}
	for _, verify := range []bool{false, true} {
		err := store.withDatabase(context.Background(), true, func(tx *bolt.Tx) error {
			if verify {
				return rebuildReportMeasurements(context.Background(), tx, map[reportOwner]string{{"demo-network", "demo-egress"}: public})
			}
			if err := tx.Bucket(reportIndexBucket).DeleteBucket(reportMeasurementBucket); err != nil {
				return err
			}
			return ensureSmallFixtureMeasurementIndex(context.Background(), tx)
		})
		if err != nil || !reflect.DeepEqual(expected, read()) || !bytes.Equal(originals, testObservationBytes(t, store)) {
			t.Fatal("bulk construction changed original bytes or deterministic duplicate references", verify, err)
		}
	}
	if err := store.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(reportIndexBucket).DeleteBucket(reportMeasurementBucket)
	}); err != nil {
		t.Fatal(err)
	}
	if err := ensureReportMeasurementIndexBounded(context.Background(), store.db); err != nil || !reflect.DeepEqual(expected, read()) || !bytes.Equal(originals, testObservationBytes(t, store)) {
		t.Fatal("bounded initialization changed originals or duplicate references", err)
	}
}

type measurementBuildCancelContext struct {
	context.Context
	check func()
}

func (ctx measurementBuildCancelContext) Err() error {
	ctx.check()
	return ctx.Context.Err()
}

func TestMeasurementInitializationNeverExposesPartialBuildAndRetries(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	reports, key := bulkMeasurementReports(t, 128)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if err := store.mergeReports(context.Background(), reports, map[reportOwner]string{{"demo-network", "demo-egress"}: public}, true); err != nil {
		t.Fatal(err)
	}
	originals := testObservationBytes(t, store)
	expected := map[string][]byte{}
	if err := store.db.Update(func(tx *bolt.Tx) error {
		parent := tx.Bucket(reportIndexBucket)
		if err := parent.Bucket(reportMeasurementBucket).ForEach(func(k, v []byte) error { expected[string(k)] = bytes.Clone(v); return nil }); err != nil {
			return err
		}
		return parent.DeleteBucket(reportMeasurementBucket)
	}); err != nil {
		t.Fatal(err)
	}
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	observedPartial := false
	ctx := measurementBuildCancelContext{Context: base, check: func() {
		if base.Err() != nil {
			return
		}
		if err := store.db.View(func(tx *bolt.Tx) error {
			parent := tx.Bucket(reportIndexBucket)
			stage := parent.Bucket(reportMeasurementBuildBucket)
			if stage != nil && stage.Bucket(reportMeasurementBucket).Stats().KeyN > 0 {
				if parent.Bucket(reportMeasurementBucket) != nil {
					t.Error("partial index became readable")
				}
				observedPartial = true
				cancel()
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	}}
	if err := ensureReportMeasurementIndexBounded(ctx, store.db); !errors.Is(err, context.Canceled) || !observedPartial {
		t.Fatal("did not cancel after an actual committed partial batch", observedPartial, err)
	}
	if err := store.db.Update(func(tx *bolt.Tx) error {
		parent := tx.Bucket(reportIndexBucket)
		if parent.Bucket(reportMeasurementBucket) != nil || parent.Bucket(reportMeasurementBuildBucket) != nil {
			return errors.New("cancelled build left a readable or unowned partial index")
		}
		// A process crash can leave this disposable child. Startup must discard
		// it, including references that were never part of the original store.
		stage, err := parent.CreateBucket(reportMeasurementBuildBucket)
		if err != nil {
			return err
		}
		child, err := stage.CreateBucket(reportMeasurementBucket)
		if err != nil {
			return err
		}
		return child.Put([]byte("demo-partial-key"), []byte("demo-partial-reference"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string][]byte{}
	if err := store.db.View(func(tx *bolt.Tx) error {
		parent := tx.Bucket(reportIndexBucket)
		if parent.Bucket(reportMeasurementBuildBucket) != nil || parent.Bucket(reportMeasurementBucket).Sequence() != 0 {
			return errors.New("completed initialization retained independent progress")
		}
		return parent.Bucket(reportMeasurementBucket).ForEach(func(k, v []byte) error { actual[string(k)] = bytes.Clone(v); return nil })
	}); err != nil || !reflect.DeepEqual(expected, actual) || !bytes.Equal(originals, testObservationBytes(t, store)) {
		t.Fatal("retry changed originals, retained partial references or changed duplicate choice", err)
	}
}

func BenchmarkMeasurementIndexInitialBuild(b *testing.B) {
	for _, count := range []int{1024, 4096} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			reports, _ := bulkMeasurementReports(b, count)
			db, err := bolt.Open(filepath.Join(b.TempDir(), "demo-reports.db"), 0600, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			err = db.Update(func(tx *bolt.Tx) error {
				originals, err := tx.CreateBucket(observationBucket)
				if err != nil {
					return err
				}
				if _, err = tx.CreateBucket(reportIndexBucket); err != nil {
					return err
				}
				for _, report := range reports {
					raw, err := CanonicalEncode(report)
					if err != nil {
						return err
					}
					if err = originals.Put(referenceOf(report).key(ReleaseDigest(raw)), raw); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				err = db.Update(func(tx *bolt.Tx) error {
					parent := tx.Bucket(reportIndexBucket)
					if parent.Bucket(reportMeasurementBucket) != nil {
						if err := parent.DeleteBucket(reportMeasurementBucket); err != nil {
							return err
						}
					}
					return nil
				})
				if err == nil {
					err = ensureReportMeasurementIndexBounded(context.Background(), db)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
