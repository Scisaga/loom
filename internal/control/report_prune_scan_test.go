package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestReportPhysicalScanMatchesFragmentedTreesAndOverflow(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "observations.db")
	db, err := bolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Long binary keys force several branch levels; sparse replacements leave
	// live pages out of key order, including large overflow values and inline
	// empty/small children. The independent oracle uses bbolt's public cursor.
	for pass := 0; pass < 3; pass++ {
		err = db.Update(func(tx *bolt.Tx) error {
			for _, name := range [][]byte{observationBucket, reportReceptionBucket, reportIndexBucket, reportRetentionBucket} {
				b, err := tx.CreateBucketIfNotExists(name)
				if err != nil {
					return err
				}
				if bytes.Equal(name, reportIndexBucket) {
					for _, child := range [][]byte{reportCountersBucket, reportEventIndexBucket, reportMeasurementBucket, reportTreeBucket} {
						c, err := b.CreateBucketIfNotExists(child)
						if err != nil {
							return err
						}
						if err := c.Put([]byte("small"), []byte("value")); err != nil {
							return err
						}
					}
				}
				for n := 0; n < 2000; n++ {
					if pass > 0 && n%3 != pass-1 {
						continue
					}
					key := binary.BigEndian.AppendUint64(nil, uint64((n*997)%2000))
					key = append(key, bytes.Repeat([]byte{byte(n)}, 600)...)
					value := bytes.Repeat([]byte{byte(pass + 1)}, 100+n%200)
					if n%501 == 0 {
						value = bytes.Repeat([]byte{byte(n)}, 40<<10)
					}
					if err := b.Put(key, value); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	expected, actual := map[string]string{}, map[string]string{}
	identity := func(path [][]byte, key []byte) string {
		var out []byte
		for _, name := range path {
			out = binary.BigEndian.AppendUint32(out, uint32(len(name)))
			out = append(out, name...)
		}
		return string(append(out, key...))
	}
	err = db.View(func(tx *bolt.Tx) error {
		buckets, err := reportScanBuckets(tx, false)
		if err != nil {
			return err
		}
		for _, bucket := range buckets {
			if err := bucket.bucket.ForEach(func(key, raw []byte) error {
				if raw != nil {
					expected[identity(bucket.path, key)] = ReleaseDigest(raw)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = scanReportValues(context.Background(), db, nil, func(_ int, b reportScanBucket, key, raw []byte) error {
		id := identity(b.path, key)
		if _, ok := actual[id]; ok {
			t.Fatal("physical scan duplicated a value")
		}
		actual[id] = ReleaseDigest(raw)
		return nil
	})
	if err != nil || !reflect.DeepEqual(expected, actual) {
		t.Fatal("physical scan differs from bbolt cursor", err, len(expected), len(actual))
	}
}

func TestReportSortMergesManyRunsAndPreservesOpaqueOriginals(t *testing.T) {
	root := t.TempDir()
	source, err := bolt.Open(filepath.Join(root, "source.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	err = source.Update(func(tx *bolt.Tx) error {
		reports, err := tx.CreateBucket(observationBucket)
		if err != nil {
			return err
		}
		index, err := tx.CreateBucket(reportIndexBucket)
		if err != nil {
			return err
		}
		for n := 0; n < 1500; n++ {
			sequence := U64((n*997)%1500 + 1)
			raw := binary.BigEndian.AppendUint64(bytes.Repeat([]byte{byte(n)}, 100+n%500), uint64(sequence))
			if n%701 == 0 {
				raw = append(raw, make([]byte, 80<<10)...)
			}
			id := ReleaseDigest(raw)
			key := (reportReference{NetworkID: "demo-network", DeviceID: "demo-device", ReportSequence: sequence}).key(id)
			if err := reports.Put(key, raw); err != nil {
				return err
			}
			if err := index.Put(append([]byte{'i'}, key[len(key)-32:]...), key); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	destination, err := bolt.Open(filepath.Join(root, "destination.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	var expected string
	if err := copyRetainedReportRuns(context.Background(), destination, source, nil, &expected, 16<<10); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*bolt.DB{source, destination} {
		if err := db.View(func(tx *bolt.Tx) error {
			digest, err := reportDatabaseDigest(context.Background(), tx)
			if digest != expected {
				t.Fatal("sort changed an opaque value or key")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(root, ".report-sort-*"))
	if err != nil || len(files) != 0 {
		t.Fatal("sort buffers survived successful maintenance", files, err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
}
