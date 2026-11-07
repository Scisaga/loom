package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"

	bolt "go.etcd.io/bbolt"
)

// A partial build is only a disposable child of the existing report index.
// Readers never use it. Initialization discards it rather than treating it as
// authenticated progress; only the final bucket move exposes the complete index.
var reportMeasurementBuildBucket = []byte("measurement-build")

const reportMeasurementBatchBytes = 4 << 20
const reportMeasurementBatchReports = 64

func ensureReportMeasurementIndexBounded(ctx context.Context, db *bolt.DB) (retErr error) {
	ready := false
	err := db.View(func(tx *bolt.Tx) error {
		parent := tx.Bucket(reportIndexBucket)
		if parent == nil {
			return errors.New("report index is missing")
		}
		if child := parent.Bucket(reportMeasurementBucket); child != nil {
			if child.Sequence() != 0 {
				return errors.New("measurement locations have an independent sequence")
			}
			ready = true
		}
		return ctx.Err()
	})
	if err != nil || ready {
		return err
	}
	cleanup := func() error {
		return db.Update(func(tx *bolt.Tx) error {
			parent := tx.Bucket(reportIndexBucket)
			if child := parent.Bucket(reportMeasurementBuildBucket); child != nil {
				if child.Sequence() != 0 {
					return errors.New("measurement build has an independent sequence")
				}
				return parent.DeleteBucket(reportMeasurementBuildBucket)
			}
			return nil
		})
	}
	if err := cleanup(); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, cleanup())
		}
	}()
	if err := db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		stage, err := tx.Bucket(reportIndexBucket).CreateBucket(reportMeasurementBuildBucket)
		if err != nil {
			return err
		}
		_, err = stage.CreateBucket(reportMeasurementBucket)
		return err
	}); err != nil {
		return err
	}
	codec := newContractCodec()
	var after []byte
	for {
		locations, last, done, err := reportMeasurementInitialBatch(ctx, db, after, codec)
		if err != nil {
			return err
		}
		if err := db.Update(func(tx *bolt.Tx) error {
			parent := tx.Bucket(reportIndexBucket)
			if parent.Bucket(reportMeasurementBucket) != nil {
				return errors.New("measurement index changed during initialization")
			}
			index := parent.Bucket(reportMeasurementBuildBucket).Bucket(reportMeasurementBucket)
			return putReportMeasurementLocations(ctx, index, locations)
		}); err != nil {
			return err
		}
		if done {
			break
		}
		after = last
	}
	return db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		parent := tx.Bucket(reportIndexBucket)
		if parent.Bucket(reportMeasurementBucket) != nil {
			return errors.New("measurement index changed before installation")
		}
		stage := parent.Bucket(reportMeasurementBuildBucket)
		if err := stage.MoveBucket(reportMeasurementBucket, parent); err != nil {
			return err
		}
		return parent.DeleteBucket(reportMeasurementBuildBucket)
	})
}

func reportMeasurementInitialBatch(ctx context.Context, db *bolt.DB, after []byte, codec *contractCodec) (locations map[string][]byte, last []byte, done bool, retErr error) {
	locations, done = map[string][]byte{}, true
	retErr = db.View(func(tx *bolt.Tx) error {
		cursor := tx.Bucket(observationBucket).Cursor()
		key, raw := cursor.First()
		if len(after) > 0 {
			key, raw = cursor.Seek(after)
			if !bytes.Equal(key, after) {
				return errors.New("report original changed during index initialization")
			}
			key, raw = cursor.Next()
		}
		used, count := 0, 0
		for ; key != nil; key, raw = cursor.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if count > 0 && (count >= reportMeasurementBatchReports || used+len(raw) > reportMeasurementBatchBytes) {
				done = false
				break
			}
			var report DeviceReport
			if err := decodeStoredReportWithCodec(raw, &report, codec); err != nil {
				return err
			}
			if !bytes.Equal(referenceOf(report).key(ReleaseDigest(raw)), key) {
				return errors.New("measurement index original differs from its storage key")
			}
			for offset, sample := range report.Observations {
				location, err := measurementIndexLocation(report, sample)
				if err != nil {
					return err
				}
				value := binary.BigEndian.AppendUint32(bytes.Clone(key), uint32(offset))
				if previous := locations[string(location)]; previous == nil || bytes.Compare(value, previous) < 0 {
					locations[string(location)] = value
				}
			}
			last = append(last[:0], key...)
			used += len(raw)
			count++
		}
		return nil
	})
	return
}
