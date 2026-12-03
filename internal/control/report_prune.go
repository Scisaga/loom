package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"log"
	"os"
	"path/filepath"

	bolt "go.etcd.io/bbolt"
)

type ReportPruneStats struct {
	LimitBytes           int64  `json:"limit_bytes"`
	BeforeBytes          int64  `json:"before_bytes"`
	AfterBytes           int64  `json:"after_bytes"`
	RemovedOriginals     int    `json:"removed_originals"`
	RetainedDigest       string `json:"retained_digest"`
	ProtectedHeadsDigest string `json:"protected_heads_digest"`
}

// PruneReports is an explicit stopped-owner maintenance operation. The source
// remains read-only until a verified retained copy atomically replaces it. An
// interruption never requires restoring a backup or lowering report progress.
func PruneReports(ctx context.Context, root, adminSocket string) (ReportPruneStats, error) {
	return pruneReportsWithLimit(ctx, root, adminSocket, reportDatabaseLimit, func() (map[reportOwner]string, error) {
		return loadReportVerificationKeys(ctx, root)
	})
}

func pruneReportsWithLimit(ctx context.Context, root, adminSocket string, limit int64, verificationKeys func() (map[reportOwner]string, error)) (stats ReportPruneStats, retErr error) {
	stats.LimitBytes = limit
	if limit <= 0 || validateControlRoot(root) != nil || !absoluteControlPath(adminSocket) {
		return stats, errors.New("report pruning requires a protected state directory and actual admin socket")
	}
	listener, err := lockProtectedControlPath(ctx, adminSocket+".listen.lock")
	if err != nil {
		return stats, err
	}
	defer listener.Close()
	lock, err := lockProtectedControlPath(ctx, filepath.Join(root, ".observations.lock"))
	if err != nil {
		return stats, err
	}
	defer lock.Close()
	if err := rejectObservationJSON(root); err != nil {
		return stats, err
	}
	path := filepath.Join(root, "observations.db")
	// Only this explicit maintenance path may open an existing oversized file.
	db, original, err := openReportDatabaseWithLimit(ctx, path, true, 0)
	if err != nil {
		return stats, err
	}
	defer func() {
		if db != nil {
			retErr = errors.Join(retErr, db.Close())
		}
	}()
	stats.BeforeBytes = original.Size()
	adviseReportScan(db, original.Size())
	keys, err := verificationKeys()
	if err != nil {
		return stats, err
	}
	var heads map[string]string
	err = db.View(func(tx *bolt.Tx) error {
		var err error
		heads, err = protectedReportHeads(ctx, tx, keys)
		return err
	})
	if err != nil {
		return stats, err
	}
	stats.ProtectedHeadsDigest = reportHeadDigest(heads)
	log.Print("report maintenance: planning retained history")
	var floors map[reportOwner]U64
	floors, stats.RemovedOriginals, err = planReportCopy(ctx, db, limit*7/10)
	if err != nil {
		return stats, err
	}
	log.Printf("report maintenance: retention plan ready, removing %d originals", stats.RemovedOriginals)
	var beforeDigest string
	temporary, err := os.CreateTemp(root, ".observations-retained-*")
	if err != nil {
		return stats, err
	}
	temporaryPath := temporary.Name()
	temporaryInfo, err := temporary.Stat()
	closeErr := temporary.Close()
	if err != nil || closeErr != nil {
		os.Remove(temporaryPath)
		return stats, errors.Join(err, closeErr)
	}
	defer os.Remove(temporaryPath)
	destination, err := bolt.Open(temporaryPath, 0600, &bolt.Options{MaxSize: int(limit)})
	if err != nil {
		return stats, err
	}
	defer func() {
		if destination != nil {
			retErr = errors.Join(retErr, destination.Close())
		}
	}()
	destination.AllocSize = reportAllocationSize(limit)
	if err := compactReportDatabase(ctx, destination, db, floors, &beforeDigest); err != nil {
		return stats, err
	}
	log.Print("report maintenance: retained copy complete, checking its source digest")
	if info, err := os.Stat(temporaryPath); err == nil {
		adviseReportScan(destination, info.Size())
	}
	err = destination.View(func(tx *bolt.Tx) error {
		digest, err := reportDatabaseDigest(ctx, tx)
		if err != nil {
			return err
		}
		if digest != beforeDigest {
			return errors.New("retained copy differs from its filtered source values")
		}
		return nil
	})
	if err != nil {
		return stats, err
	}
	if err := finishReportCopy(ctx, db, destination, floors); err != nil {
		return stats, err
	}
	log.Print("report maintenance: repaired derived indexes, checking protected heads and database pages")
	if info, err := os.Stat(temporaryPath); err == nil {
		adviseReportScan(destination, info.Size())
	}
	err = destination.View(func(tx *bolt.Tx) error {
		if err := observationStructure(tx); err != nil {
			return err
		}
		if err := sameProtectedReportHeads(ctx, tx, keys, heads); err != nil {
			return err
		}
		digest, err := reportDatabaseDigest(ctx, tx)
		if err != nil {
			return err
		}
		beforeDigest = digest
		var consistencyErr error
		for checkErr := range tx.Check() {
			consistencyErr = errors.Join(consistencyErr, checkErr)
		}
		return errors.Join(consistencyErr, ctx.Err())
	})
	if err != nil {
		return stats, err
	}
	if err := destination.Sync(); err != nil {
		return stats, err
	}
	if err := destination.Close(); err != nil {
		destination = nil
		return stats, err
	}
	destination = nil
	if err := db.Close(); err != nil {
		db = nil
		return stats, err
	}
	db = nil
	current, a := os.Lstat(path)
	prepared, b := os.Lstat(temporaryPath)
	if a != nil || b != nil || !controlPrivateRegular(current) || !controlPrivateRegular(prepared) || !os.SameFile(original, current) || !os.SameFile(temporaryInfo, prepared) || prepared.Size() > limit {
		return stats, errors.New("report files changed before the verified atomic replacement")
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return stats, err
	}
	log.Print("report maintenance: verified copy published, checking durable readback")
	if err := syncControlDirectory(root); err != nil {
		return stats, err
	}
	db, current, err = openReportDatabaseWithLimit(ctx, path, true, limit)
	if err != nil {
		return stats, err
	}
	stats.AfterBytes = current.Size()
	adviseReportScan(db, current.Size())
	err = db.View(func(tx *bolt.Tx) error {
		if err := sameProtectedReportHeads(ctx, tx, keys, heads); err != nil {
			return err
		}
		digest, err := reportDatabaseDigest(ctx, tx)
		if err != nil {
			return err
		}
		if digest != beforeDigest {
			return errors.New("durable retained report digest differs after replacement")
		}
		stats.RetainedDigest = digest
		return nil
	})
	return stats, err
}

func protectedReportHeads(ctx context.Context, tx *bolt.Tx, keys map[reportOwner]string) (map[string]string, error) {
	result := map[string]string{}
	bucket, codec := tx.Bucket(observationBucket), newContractCodec()
	cursor := bucket.Cursor()
	for key, _ := cursor.First(); key != nil; {
		_, ref, err := locateReportKey(key)
		if err != nil {
			return nil, err
		}
		owner := reportOwner{ref.NetworkID, ref.DeviceID}
		highest, err := highestReportPosition(bucket, owner)
		if err != nil {
			return nil, err
		}
		prefix := reportOwnerPrefix(owner)
		start := binary.BigEndian.AppendUint64(bytes.Clone(prefix), uint64(reportRangeStart(highest)))
		for headKey, raw := cursor.Seek(start); bytes.HasPrefix(headKey, prefix); headKey, raw = cursor.Next() {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if _, _, err := verifyStoredReportOriginal(raw, headKey, keys, codec); err != nil {
				return nil, err
			}
			result[string(headKey)] = ReleaseDigest(raw)
		}
		key, _ = cursor.Seek(reportOwnerEnd(owner))
	}
	return result, nil
}

func reportHeadDigest(heads map[string]string) string {
	// Canonical encoding sorts map keys; binary key bytes must remain lossless.
	encoded := map[string]string{}
	for key, value := range heads {
		encoded[hex.EncodeToString([]byte(key))] = value
	}
	raw, _ := CanonicalEncode(encoded)
	return ReleaseDigest(raw)
}

func sameProtectedReportHeads(ctx context.Context, tx *bolt.Tx, keys map[reportOwner]string, expected map[string]string) error {
	actual, err := protectedReportHeads(ctx, tx, keys)
	if err != nil {
		return err
	}
	if reportHeadDigest(actual) != reportHeadDigest(expected) {
		return errors.New("report maintenance changed a protected highest leaf or its forks")
	}
	return nil
}

// A maintenance-only flat digest orders buckets by path and values by key.
// It is not an authority object or signed wire value.
func reportDatabaseDigest(ctx context.Context, tx *bolt.Tx) (string, error) {
	digest := sha256.New()
	buckets, err := reportScanBuckets(tx, true)
	if err != nil {
		return "", err
	}
	for _, bucket := range buckets {
		hashReportScanBucket(digest, bucket)
		err = bucket.bucket.ForEach(func(key, raw []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if raw == nil {
				if reportBucketChild(bucket.path, key) {
					return nil
				}
				return errors.New("unknown report digest child")
			}
			hashReportScanValue(digest, key, raw)
			return nil
		})
		if err != nil {
			return "", err
		}
		digest.Write([]byte{'e'})
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

func hashReportScanBucket(digest hash.Hash, bucket reportScanBucket) {
	digest.Write([]byte{'b'})
	digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(bucket.path))))
	for _, name := range bucket.path {
		digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(name))))
		digest.Write(name)
	}
	digest.Write(binary.BigEndian.AppendUint64(nil, bucket.sequence))
}
func hashReportScanValue(digest hash.Hash, key, raw []byte) {
	digest.Write([]byte{'v'})
	digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(key))))
	digest.Write(key)
	digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(raw))))
	digest.Write(raw)
}
