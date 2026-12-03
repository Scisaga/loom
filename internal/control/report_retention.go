package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sort"

	bolt "go.etcd.io/bbolt"
)

// This includes originals, every derived index, and unused database pages.
const reportDatabaseLimit int64 = 5_000_000_000

func reportAllocationSize(limit int64) int {
	if limit <= 0 {
		return 1 << 20
	}
	return int(min(1<<20, max(32<<10, limit/32)))
}

var reportRetentionBucket = []byte("retention")

func reportLocationPruned(tx *bolt.Tx, key []byte) (bool, error) {
	_, ref, err := locateReportKey(key)
	if err != nil {
		return false, err
	}
	through, err := reportPrunedThrough(tx, reportOwner{ref.NetworkID, ref.DeviceID})
	return ref.ReportSequence <= through, err
}

func reportPrunedThrough(tx *bolt.Tx, owner reportOwner) (U64, error) {
	bucket := tx.Bucket(reportRetentionBucket)
	if bucket == nil {
		return 0, nil
	}
	raw := bucket.Get(reportOwnerPrefix(owner))
	if raw == nil {
		return 0, nil
	}
	if len(raw) != 8 || binary.BigEndian.Uint64(raw) == 0 || binary.BigEndian.Uint64(raw)%uint64(reportRangeSize) != 0 {
		return 0, errors.New("invalid report retention boundary")
	}
	return U64(binary.BigEndian.Uint64(raw)), nil
}

func validateReportRetention(tx *bolt.Tx) error {
	return validateReportRetentionHeads(tx, nil)
}

func validateReportRetentionHeads(tx *bolt.Tx, heads map[reportOwner]U64) error {
	bucket := tx.Bucket(reportRetentionBucket)
	if bucket == nil {
		return nil
	}
	return bucket.ForEach(func(key, raw []byte) error {
		if raw == nil || len(key) < 2 || key[len(key)-1] != 0 {
			return errors.New("invalid report retention owner")
		}
		parts := bytes.Split(key[:len(key)-1], []byte{0})
		if len(parts) != 2 || ValidateID(string(parts[0])) != nil || ValidateID(string(parts[1])) != nil {
			return errors.New("invalid report retention owner")
		}
		owner := reportOwner{string(parts[0]), string(parts[1])}
		through, err := reportPrunedThrough(tx, owner)
		if err != nil {
			return err
		}
		var highest U64
		if heads != nil {
			highest = heads[owner]
		} else {
			highest, err = highestReportPosition(tx.Bucket(observationBucket), owner)
		}
		if err != nil || through >= reportRangeStart(highest) {
			return errors.New("report retention boundary reaches the protected highest leaf")
		}
		first, err := lowestReportPosition(tx.Bucket(observationBucket), owner)
		if err != nil || first <= through {
			return errors.New("report retention boundary overlaps retained originals")
		}
		return nil
	})
}

func reportUsedBytes(db *bolt.DB) (int64, error) {
	var size int64
	err := db.View(func(tx *bolt.Tx) error { size = tx.Size(); return nil })
	return size - int64(db.Stats().FreePageN)*int64(db.Info().PageSize), err
}

// Called under the store's sole writer permit, before admitting another write.
// Readers can delay page reuse but can never bypass bbolt's physical MaxSize.
func (store *ObservationStore) maintainReportBudget(ctx context.Context) error {
	if store.maxBytes <= 0 {
		return nil
	}
	used, err := reportUsedBytes(store.db)
	if err != nil || used < store.maxBytes*4/5 {
		return err
	}
	for attempt := 0; attempt < 8 && used >= store.maxBytes*7/10; attempt++ {
		removed := 0
		err = store.db.Update(func(tx *bolt.Tx) error {
			// Initialization must finish before capacity collection can consume indexes.
			index := tx.Bucket(reportIndexBucket)
			if index == nil || index.Bucket(reportCountersBucket) == nil || index.Bucket(reportMeasurementBucket) == nil || index.Bucket(reportEventIndexBucket) == nil || tx.Bucket(reportReceptionBucket) == nil {
				return nil
			}
			var err error
			removed, err = pruneReportLeaves(ctx, tx, 32)
			return err
		})
		if err != nil || removed == 0 {
			return err
		}
		used, err = reportUsedBytes(store.db)
		if err != nil {
			return err
		}
	}
	return nil
}

type reportPruneLeaf struct {
	owner reportOwner
	first U64
	at    int64
}

// Only the earliest complete leaf of each owner is eligible. The highest leaf
// is never eligible, including every fork at and near the current high water.
func oldestReportLeaf(ctx context.Context, tx *bolt.Tx, codec *contractCodec, heads map[reportOwner]U64, candidates map[reportOwner]reportPruneLeaf) (*reportPruneLeaf, error) {
	var oldest *reportPruneLeaf
	reports := tx.Bucket(observationBucket)
	cursor := reports.Cursor()
	for key, _ := cursor.First(); key != nil; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, ref, err := locateReportKey(key)
		if err != nil {
			return nil, err
		}
		owner := reportOwner{ref.NetworkID, ref.DeviceID}
		highest := heads[owner]
		if highest == 0 {
			return nil, errors.New("report pruning owner lacks its transaction's protected head")
		}
		first := reportRangeStart(ref.ReportSequence)
		if first < reportRangeStart(highest) {
			if candidate, ok := candidates[owner]; ok && candidate.first == first {
				if oldest == nil || candidate.at < oldest.at {
					copy := candidate
					oldest = &copy
				}
				key, _ = cursor.Seek(reportOwnerEnd(owner))
				continue
			}
			at := int64(1<<63 - 1)
			prefix := reportOwnerPrefix(owner)
			leafCursor := reports.Cursor()
			for leafKey, leafRaw := leafCursor.Seek(binary.BigEndian.AppendUint64(bytes.Clone(prefix), uint64(first))); bytes.HasPrefix(leafKey, prefix); leafKey, leafRaw = leafCursor.Next() {
				_, item, err := locateReportKey(leafKey)
				if err != nil {
					return nil, err
				}
				if reportRangeStart(item.ReportSequence) != first {
					break
				}
				var receivedAt int64
				if received := tx.Bucket(reportReceptionBucket).Get(leafKey); received != nil {
					t, err := receptionTime(received)
					if err != nil {
						return nil, err
					}
					receivedAt = t.UnixMilli()
				} else {
					var report DeviceReport
					if err := decodeStoredReportWithCodec(leafRaw, &report, codec); err != nil {
						return nil, err
					}
					receivedAt = report.ReportedAt
				}
				at = min(at, receivedAt)
			}
			// Owner traversal supplies the deterministic tie break.
			candidates[owner] = reportPruneLeaf{owner, first, at}
			if oldest == nil || at < oldest.at {
				oldest = &reportPruneLeaf{owner, first, at}
			}
		}
		key, _ = cursor.Seek(reportOwnerEnd(owner))
	}
	return oldest, nil
}

type deletedMeasurement struct {
	owner  reportOwner
	sample Observation
}

func pruneReportLeaves(ctx context.Context, tx *bolt.Tx, count int) (int, error) {
	if err := validateReportRetention(tx); err != nil {
		return 0, err
	}
	codec := newContractCodec()
	reports, index := tx.Bucket(observationBucket), tx.Bucket(reportIndexBucket)
	// Capture before deleting any B-tree pages. bbolt Prev can land on an
	// emptied leaf of the next owner until commit rebalances those pages.
	// These are transaction-local protected positions, never another store.
	heads := map[reportOwner]U64{}
	cursor := reports.Cursor()
	for key, _ := cursor.First(); key != nil; {
		_, ref, err := locateReportKey(key)
		if err != nil {
			return 0, err
		}
		owner := reportOwner{ref.NetworkID, ref.DeviceID}
		highest, err := highestReportPosition(reports, owner)
		if err != nil {
			return 0, err
		}
		heads[owner] = highest
		key, _ = cursor.Seek(reportOwnerEnd(owner))
	}
	counters := index.Bucket(reportCountersBucket)
	measurements := index.Bucket(reportMeasurementBucket)
	events := index.Bucket(reportEventIndexBucket)
	if counters == nil || measurements == nil || events == nil || tx.Bucket(reportReceptionBucket) == nil {
		return 0, errors.New("report pruning requires complete derived indexes")
	}
	retention, err := tx.CreateBucketIfNotExists(reportRetentionBucket)
	if err != nil {
		return 0, err
	}
	repair := map[string]deletedMeasurement{}
	layouts := map[string]bool{}
	touched := map[reportOwner]bool{}
	removed := 0
	var originalBytes int64
	candidates := map[reportOwner]reportPruneLeaf{}
	for leafCount := 0; leafCount < count; leafCount++ {
		// Bound the offline batch's temporary measurement repair set too. A
		// complete leaf remains atomic even when that one leaf exceeds the bound.
		if originalBytes >= 32<<20 {
			break
		}
		leaf, err := oldestReportLeaf(ctx, tx, codec, heads, candidates)
		if err != nil || leaf == nil {
			if err != nil {
				return 0, err
			}
			break
		}
		prefix := reportOwnerPrefix(leaf.owner)
		first := binary.BigEndian.AppendUint64(bytes.Clone(prefix), uint64(leaf.first))
		cursor := reports.Cursor()
		var keys [][]byte
		for key, _ := cursor.Seek(first); bytes.HasPrefix(key, prefix); key, _ = cursor.Next() {
			_, ref, err := locateReportKey(key)
			if err != nil {
				return 0, err
			}
			if reportRangeStart(ref.ReportSequence) != leaf.first {
				break
			}
			keys = append(keys, bytes.Clone(key))
		}
		for _, key := range keys {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			raw := reports.Get(key)
			originalBytes += int64(len(raw))
			var report DeviceReport
			if err := decodeStoredReportWithCodec(raw, &report, codec); err != nil {
				return 0, err
			}
			if !bytes.Equal(referenceOf(report).key(ReleaseDigest(raw)), key) {
				return 0, errors.New("pruned report differs from its storage key")
			}
			for _, sample := range report.Observations {
				location, err := measurementIndexLocation(report, sample)
				if err != nil {
					return 0, err
				}
				value := measurements.Get(location)
				if value == nil {
					if _, pending := repair[string(location)]; pending {
						continue
					}
					return 0, errors.New("pruned measurement location is missing")
				}
				if len(value) < 4 {
					return 0, errors.New("pruned measurement location is truncated")
				}
				if bytes.Equal(value[:len(value)-4], key) {
					if err := measurements.Delete(location); err != nil {
						return 0, err
					}
					repair[string(location)] = deletedMeasurement{leaf.owner, sample}
				}
			}
			if err := reportIndexEntries(key, report, func(location, _ []byte) error { return index.Delete(location) }); err != nil {
				return 0, err
			}
			if at := tx.Bucket(reportReceptionBucket).Get(key); at != nil {
				if _, err := receptionTime(at); err != nil {
					return 0, err
				}
				location := append(receptionIndexPrefix(report.NetworkID), at...)
				if err := index.Delete(append(location, key...)); err != nil {
					return 0, err
				}
				if err := tx.Bucket(reportReceptionBucket).Delete(key); err != nil {
					return 0, err
				}
			}
			layout, err := reportCounterLayoutKey(counters.Get(key))
			if err != nil {
				return 0, err
			}
			layouts[string(layout)] = true
			if err := counters.Delete(key); err != nil {
				return 0, err
			}
			if err := replaceReportEventCandidate(events, reportPosition{leaf.owner, report.ReportSequence}, nil); err != nil {
				return 0, err
			}
			if err := reports.Delete(key); err != nil {
				return 0, err
			}
			removed++
		}
		through := leaf.first + reportRangeSize - 1
		if err := retention.Put(prefix, binary.BigEndian.AppendUint64(nil, uint64(through))); err != nil {
			return 0, err
		}
		if err := updateReportRange(tx, storedReportRange{leaf.owner.network, reportScope{leaf.owner.device, leaf.first, reportLeafHeight}}); err != nil {
			return 0, err
		}
		touched[leaf.owner] = true
	}
	// Repeated measurements retain the earliest remaining original reference.
	locations := make([]string, 0, len(repair))
	for location := range repair {
		locations = append(locations, location)
	}
	sort.Strings(locations)
	for _, location := range locations {
		value := repair[location]
		if err := repairPrunedMeasurement(ctx, tx, []byte(location), value, codec); err != nil {
			return 0, err
		}
	}
	if err := removeUnusedCounterLayouts(ctx, tx, layouts); err != nil {
		return 0, err
	}
	positions := map[reportPosition]bool{}
	for owner := range touched {
		first, err := lowestReportPosition(reports, owner)
		if err != nil {
			return 0, err
		}
		positions[reportPosition{owner, first}] = true
	}
	if err := updateReportEventPositions(ctx, tx, positions); err != nil {
		return 0, err
	}
	return removed, validateReportRetentionHeads(tx, heads)
}

func repairPrunedMeasurement(ctx context.Context, tx *bolt.Tx, location []byte, value deletedMeasurement, codec *contractCodec) error {
	owner := value.owner
	prefix := binary.BigEndian.AppendUint64(reportTimePrefix(owner, observationTime), uint64(value.sample.ObservedAt))
	cursor := tx.Bucket(reportIndexBucket).Cursor()
	for key, _ := cursor.Seek(prefix); bytes.HasPrefix(key, prefix); key, _ = cursor.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(key) != len(prefix)+40 {
			return errors.New("invalid measurement time location")
		}
		original := append(reportOwnerPrefix(owner), key[len(prefix):]...)
		raw := tx.Bucket(observationBucket).Get(original)
		var report DeviceReport
		if err := decodeStoredReportWithCodec(raw, &report, codec); err != nil {
			return err
		}
		if !bytes.Equal(referenceOf(report).key(ReleaseDigest(raw)), original) {
			return errors.New("retained measurement differs from its storage key")
		}
		for offset, sample := range report.Observations {
			candidate, err := measurementIndexLocation(report, sample)
			if err != nil {
				return err
			}
			if bytes.Equal(candidate, location) {
				return tx.Bucket(reportIndexBucket).Bucket(reportMeasurementBucket).Put(location, binary.BigEndian.AppendUint32(original, uint32(offset)))
			}
		}
	}
	return nil
}

func removeUnusedCounterLayouts(ctx context.Context, tx *bolt.Tx, candidates map[string]bool) error {
	index := tx.Bucket(reportIndexBucket).Bucket(reportCountersBucket)
	// Most deletions share a layout with the first retained row of that owner.
	cursor := tx.Bucket(observationBucket).Cursor()
	for key, _ := cursor.First(); key != nil && len(candidates) > 0; {
		_, ref, err := locateReportKey(key)
		if err != nil {
			return err
		}
		layout, err := reportCounterLayoutKey(index.Get(key))
		if err != nil {
			return err
		}
		delete(candidates, string(layout))
		key, _ = cursor.Seek(reportOwnerEnd(reportOwner{ref.NetworkID, ref.DeviceID}))
	}
	if len(candidates) == 0 {
		return nil
	}
	if err := index.ForEach(func(key, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if isReportCounterLayoutKey(key) {
			return nil
		}
		layout, err := reportCounterLayoutKey(raw)
		if err != nil {
			return err
		}
		delete(candidates, string(layout))
		return nil
	}); err != nil {
		return err
	}
	for key := range candidates {
		if err := index.Delete([]byte(key)); err != nil {
			return err
		}
	}
	return nil
}
