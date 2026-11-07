package control

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// PrepareReportIndex builds the same disposable locations used at startup, with
// the formal owner stopped. It never initializes a missing original database.
type ReportIndexOptions struct {
	Verify  bool
	Rebuild bool
	Stats   *ReportIndexStats
}

type ReportIndexStats struct {
	Originals     int   `json:"originals"`
	WGRows        int   `json:"wg_rows"`
	OriginalBytes int64 `json:"original_bytes"`
	WGBytes       int64 `json:"wg_bytes"`
}

func PrepareReportIndex(ctx context.Context, root, adminSocket string, options ...ReportIndexOptions) error {
	if len(options) > 1 || len(options) == 1 && options[0].Verify && options[0].Rebuild {
		return errors.New("report index verify and rebuild are mutually exclusive")
	}
	mode := ReportIndexOptions{}
	if len(options) == 1 {
		mode = options[0]
	}
	if err := validateControlRoot(root); err != nil {
		return err
	}
	if !absoluteControlPath(adminSocket) {
		return errors.New("report index preparation requires the actual canonical admin socket path")
	}
	listener, err := lockProtectedControlPath(ctx, adminSocket+".listen.lock")
	if err != nil {
		return err
	}
	defer listener.Close()
	lock, err := lockProtectedControlPath(ctx, filepath.Join(root, ".observations.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	if !mode.Verify && !mode.Rebuild {
		return prepareReportIndexesBounded(ctx, root, mode.Stats)
	}
	var stats ReportIndexStats
	err = withObservationDB(ctx, filepath.Join(root, "observations.db"), !mode.Verify, func(tx *bolt.Tx) (operationErr error) {
		defer func() {
			if operationErr != nil || mode.Stats == nil {
				return
			}
			operationErr = tx.Bucket(observationBucket).ForEach(func(_, raw []byte) error {
				stats.Originals++
				stats.OriginalBytes += int64(len(raw))
				return ctx.Err()
			})
			if operationErr == nil {
				operationErr = tx.Bucket(reportIndexBucket).Bucket(reportCountersBucket).ForEach(func(key, raw []byte) error {
					if !isReportCounterLayoutKey(key) {
						stats.WGRows++
					}
					stats.WGBytes += int64(len(raw))
					return ctx.Err()
				})
			}
		}()
		var keys map[reportOwner]string
		first, _ := tx.Bucket(observationBucket).Cursor().First()
		if first != nil {
			var err error
			keys, err = loadReportVerificationKeys(ctx, root)
			if err != nil {
				return err
			}
		}
		if mode.Verify {
			if err := verifyReportCounters(ctx, tx, keys); err != nil {
				return err
			}
			return verifyReportMeasurements(ctx, tx, keys)
		}
		if err := rebuildReportCounters(ctx, tx, keys); err != nil {
			return err
		}
		return rebuildReportMeasurements(ctx, tx, keys)
	})
	if err == nil && mode.Stats != nil {
		*mode.Stats = stats
	}
	return err
}

// Initialization is exclusive and finishes before a store is handed to any
// producer or query. Only disposable locations are committed between batches.
func prepareReportIndexesBounded(ctx context.Context, root string, stats *ReportIndexStats) (retErr error) {
	if err := rejectObservationJSON(root); err != nil {
		return err
	}
	db, _, err := openReportDatabase(ctx, filepath.Join(root, "observations.db"), false)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, db.Close()) }()
	err = db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := ensureReportIndexes(tx); err != nil {
			return err
		}
		if err := ensureReportReceptions(tx, time.Now()); err != nil {
			return err
		}
		if err := ensureReportEventIndex(ctx, tx); err != nil {
			return err
		}
		if child := tx.Bucket(reportIndexBucket).Bucket(reportCountersBucket); child != nil {
			return reportCountersReady(child)
		}
		var keys map[reportOwner]string
		if first, _ := tx.Bucket(observationBucket).Cursor().First(); first != nil {
			var err error
			keys, err = loadReportVerificationKeys(ctx, root)
			if err != nil {
				return err
			}
		}
		return rebuildReportCounters(ctx, tx, keys)
	})
	if err != nil {
		return err
	}
	if err := ensureReportMeasurementIndexBounded(ctx, db); err != nil {
		return err
	}
	if stats == nil {
		return nil
	}
	var result ReportIndexStats
	if err := db.View(func(tx *bolt.Tx) error {
		if err := tx.Bucket(observationBucket).ForEach(func(_, raw []byte) error {
			result.Originals++
			result.OriginalBytes += int64(len(raw))
			return ctx.Err()
		}); err != nil {
			return err
		}
		return tx.Bucket(reportIndexBucket).Bucket(reportCountersBucket).ForEach(func(key, raw []byte) error {
			if !isReportCounterLayoutKey(key) {
				result.WGRows++
			}
			result.WGBytes += int64(len(raw))
			return ctx.Err()
		})
	}); err != nil {
		return err
	}
	*stats = result
	return nil
}
