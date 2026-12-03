package control

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"sort"

	bolt "go.etcd.io/bbolt"
)

// All locations already commit with their originals. Maintenance uses those
// locations to select/copy a retained prefix complement without decoding the
// evicted payloads or repeatedly rewriting random historical index pages.
func reportCopyReference(path [][]byte, key, raw []byte) (reportReference, bool, error) {
	var original []byte
	if len(path) == 1 && (bytes.Equal(path[0], observationBucket) || bytes.Equal(path[0], reportReceptionBucket) && !bytes.Equal(key, receptionSinceKey)) {
		original = key
	} else if len(path) == 1 && bytes.Equal(path[0], reportIndexBucket) {
		switch {
		case len(key) == 33 && key[0] == 'i':
			original = raw
		case len(key) > 0 && key[0] == 't':
			prefix, err := reportCopyOwnerPrefix(key[1:])
			if err != nil {
				return reportReference{}, false, err
			}
			if len(key) < 1+len(prefix)+1+8+40 {
				return reportReference{}, false, errors.New("invalid retained time location")
			}
			original = append(bytes.Clone(prefix), key[len(key)-40:]...)
		case len(key) > 0 && key[0] == 'e':
			var err error
			original, err = reportCopyReceptionOriginal(key)
			if err != nil {
				return reportReference{}, false, err
			}
		}
	} else if len(path) == 2 && bytes.Equal(path[0], reportIndexBucket) {
		switch {
		case bytes.Equal(path[1], reportCountersBucket):
			if !isReportCounterLayoutKey(key) {
				original = key
			}
		case bytes.Equal(path[1], reportMeasurementBucket):
			if len(raw) < 4 {
				return reportReference{}, false, errors.New("truncated retained measurement reference")
			}
			original = raw[:len(raw)-4]
		case bytes.Equal(path[1], reportEventIndexBucket):
			var err error
			if len(key) > 0 && key[0] == 'p' {
				original, err = reportCopyReceptionOriginal(raw)
			} else {
				original, err = reportCopyReceptionOriginal(key)
			}
			if err != nil {
				return reportReference{}, false, err
			}
		default:
			return reportReference{}, false, errors.New("unknown report index child during retained copy")
		}
	}
	if original == nil {
		return reportReference{}, false, nil
	}
	_, ref, err := locateReportKey(original)
	return ref, true, err
}

func reportCopyOwnerPrefix(key []byte) ([]byte, error) {
	a := bytes.IndexByte(key, 0)
	if a < 1 {
		return nil, errors.New("invalid retained location network")
	}
	b := bytes.IndexByte(key[a+1:], 0)
	if b < 1 {
		return nil, errors.New("invalid retained location device")
	}
	prefix := key[:a+b+2]
	if ValidateID(string(key[:a])) != nil || ValidateID(string(key[a+1:a+b+1])) != nil {
		return nil, errors.New("invalid retained location owner")
	}
	return prefix, nil
}

func reportCopyReceptionOriginal(key []byte) ([]byte, error) {
	if len(key) == 0 || key[0] != 'e' {
		return nil, errors.New("invalid retained reception location")
	}
	end := bytes.IndexByte(key[1:], 0)
	if end < 1 || len(key) <= end+10 {
		return nil, errors.New("truncated retained reception location")
	}
	return key[end+10:], nil
}

type reportCopyLeaf struct {
	reportPruneLeaf
	bytes int64
	count int
}
type reportCopyHeap []*reportCopyLeaf

func (h reportCopyHeap) Len() int { return len(h) }
func (h reportCopyHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	return a.at < b.at || a.at == b.at && (a.owner.network < b.owner.network || a.owner.network == b.owner.network && (a.owner.device < b.owner.device || a.owner.device == b.owner.device && a.first < b.first))
}
func (h reportCopyHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *reportCopyHeap) Push(v any)   { *h = append(*h, v.(*reportCopyLeaf)) }
func (h *reportCopyHeap) Pop() any     { a := *h; v := a[len(a)-1]; *h = a[:len(a)-1]; return v }

type reportCopyTime struct {
	leaf                        *reportCopyLeaf
	at                          int64
	original, counter, received bool
}

func planReportCopy(ctx context.Context, db *bolt.DB, budget int64) (map[reportOwner]U64, int, error) {
	leaves := map[reportPosition]*reportCopyLeaf{}
	owners := map[reportOwner][]*reportCopyLeaf{}
	times := map[string]*reportCopyTime{}
	var total int64
	err := scanReportValues(ctx, db, nil, func(_ int, bucket reportScanBucket, key, raw []byte) error {
		size := int64(len(key) + len(raw) + 32)
		total += size
		ref, has, err := reportCopyReference(bucket.path, key, raw)
		if err != nil || !has {
			return err
		}
		owner := reportOwner{ref.NetworkID, ref.DeviceID}
		position := reportPosition{owner, reportRangeStart(ref.ReportSequence)}
		leaf := leaves[position]
		if leaf == nil {
			leaf = &reportCopyLeaf{reportPruneLeaf: reportPruneLeaf{owner, position.sequence, 1<<63 - 1}, bytes: 2048}
			leaves[position] = leaf
			owners[owner] = append(owners[owner], leaf)
			total += 2048
		}
		leaf.bytes += size
		original := len(bucket.path) == 1 && bytes.Equal(bucket.path[0], observationBucket)
		received := len(bucket.path) == 1 && bytes.Equal(bucket.path[0], reportReceptionBucket)
		counter := len(bucket.path) == 2 && bytes.Equal(bucket.path[1], reportCountersBucket)
		if !original && !received && !counter {
			return nil
		}
		if len(key) < 40 {
			return errors.New("truncated report copy time key")
		}
		id := string(key[len(key)-32:])
		row := times[id]
		if row == nil {
			row = &reportCopyTime{leaf: leaf}
			times[id] = row
		}
		if row.leaf != leaf {
			return errors.New("report copy time refers to different owners")
		}
		switch {
		case original:
			if row.original {
				return errors.New("duplicate report copy original")
			}
			row.original = true
			leaf.count++
		case received:
			at, err := receptionTime(raw)
			if err != nil {
				return err
			}
			row.at, row.received = at.UnixMilli(), true
		case counter:
			if len(raw) <= 32 {
				return errors.New("missing report time projection")
			}
			value, n := binary.Uvarint(raw[32:])
			if n <= 0 || value > uint64(253402300799999) || !bytes.Equal(binary.AppendUvarint(nil, value), raw[32:32+n]) {
				return errors.New("noncanonical report time projection")
			}
			row.counter = true
			if !row.received {
				row.at = int64(value)
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	for _, row := range times {
		if !row.original || !row.counter {
			return nil, 0, errors.New("report copy time has no original or counter")
		}
		row.leaf.at = min(row.leaf.at, row.at)
	}
	for _, leaf := range leaves {
		if leaf.count == 0 {
			return nil, 0, errors.New("report location has no original leaf")
		}
	}

	pending := &reportCopyHeap{}
	positions := map[reportOwner]int{}
	for _, list := range owners {
		sort.Slice(list, func(i, j int) bool { return list[i].first < list[j].first })
		if len(list) > 1 {
			heap.Push(pending, list[0])
		}
	}
	floors := map[reportOwner]U64{}
	removed := 0
	for total > budget && pending.Len() > 0 {
		leaf := heap.Pop(pending).(*reportCopyLeaf)
		total -= leaf.bytes
		removed += leaf.count
		floors[leaf.owner] = leaf.first + reportRangeSize - 1
		positions[leaf.owner]++
		next := positions[leaf.owner]
		list := owners[leaf.owner]
		if next < len(list)-1 {
			heap.Push(pending, list[next])
		}
	}
	if total > budget {
		return nil, 0, errors.New("protected report heads cannot fit the retained report budget")
	}
	return floors, removed, nil
}

func keepReportCopyValue(path [][]byte, key, raw []byte, floors map[reportOwner]U64) (bool, error) {
	ref, has, err := reportCopyReference(path, key, raw)
	if err != nil {
		return false, err
	}
	return !has || ref.ReportSequence > floors[reportOwner{ref.NetworkID, ref.DeviceID}], nil
}

func finishReportCopy(ctx context.Context, src, dst *bolt.DB, floors map[reportOwner]U64) error {
	return src.View(func(source *bolt.Tx) error {
		return dst.Update(func(target *bolt.Tx) error {
			index := target.Bucket(reportIndexBucket)
			if len(floors) > 0 {
				retention, err := target.CreateBucketIfNotExists(reportRetentionBucket)
				if err != nil {
					return err
				}
				keys := make([]reportOwner, 0, len(floors))
				for owner := range floors {
					keys = append(keys, owner)
				}
				sort.Slice(keys, func(i, j int) bool {
					return keys[i].network < keys[j].network || keys[i].network == keys[j].network && keys[i].device < keys[j].device
				})
				for _, owner := range keys {
					if err := retention.Put(reportOwnerPrefix(owner), binary.BigEndian.AppendUint64(nil, uint64(floors[owner]))); err != nil {
						return err
					}
				}
			}
			codec := newContractCodec()
			if source.Bucket(reportIndexBucket).Bucket(reportMeasurementBucket) == nil {
				return errors.New("source measurement locations are missing")
			}
			if err := scanReportValues(ctx, src, func(path [][]byte) bool { return len(path) == 2 && bytes.Equal(path[1], reportMeasurementBucket) }, func(_ int, _ reportScanBucket, location, raw []byte) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				keep, err := keepReportCopyValue([][]byte{reportIndexBucket, reportMeasurementBucket}, location, raw, floors)
				if err != nil || keep {
					return err
				}
				_, ref, err := locateReportKey(raw[:len(raw)-4])
				if err != nil {
					return err
				}
				if len(location) < 40 {
					return errors.New("truncated measurement time location")
				}
				at := ^binary.BigEndian.Uint64(location[len(location)-40 : len(location)-32])
				if at > uint64(253402300799999) {
					return errors.New("invalid measurement time location")
				}
				return repairPrunedMeasurement(ctx, target, location, deletedMeasurement{reportOwner{ref.NetworkID, ref.DeviceID}, Observation{ObservedAt: int64(at)}}, codec)
			}); err != nil {
				return err
			}
			layouts := map[string]bool{}
			if err := index.Bucket(reportCountersBucket).ForEach(func(key, _ []byte) error {
				if isReportCounterLayoutKey(key) {
					layouts[string(key)] = true
				}
				return ctx.Err()
			}); err != nil {
				return err
			}
			if err := removeUnusedCounterLayouts(ctx, target, layouts); err != nil {
				return err
			}
			if err := ensureReportTreeIndex(target); err != nil {
				return err
			}
			positions := map[reportPosition]bool{}
			for owner := range floors {
				first, err := lowestReportPosition(target.Bucket(observationBucket), owner)
				if err != nil {
					return err
				}
				positions[reportPosition{owner, first}] = true
			}
			if err := updateReportEventPositions(ctx, target, positions); err != nil {
				return err
			}
			return validateReportRetention(target)
		})
	})
}
