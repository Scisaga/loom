package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"os"
	"sort"

	bolt "go.etcd.io/bbolt"
)

// Maintenance reads the pinned bbolt v1 page format in physical order. A
// logical cursor interleaves fragmented trees and can repeatedly evict their
// pages on small hosts. Only public bucket roots come from bbolt; ordinary
// ReadAt calls copy bytes into bounded buffers. The original inode is read-only
// under the stopped-owner locks, and bbolt checks the completed replacement.
type reportScanBucket struct {
	path     [][]byte
	root     uint64
	sequence uint64
	bucket   *bolt.Bucket
}

func reportScanBuckets(tx *bolt.Tx, includeTree bool) ([]reportScanBucket, error) {
	var buckets []reportScanBucket
	err := tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
		buckets = append(buckets, reportScanBucket{[][]byte{bytes.Clone(name)}, uint64(bucket.Root()), bucket.Sequence(), bucket})
		if bytes.Equal(name, reportIndexBucket) {
			children := [][]byte{reportCountersBucket, reportEventIndexBucket, reportMeasurementBucket}
			if includeTree {
				children = append(children, reportTreeBucket)
			}
			for _, child := range children {
				if b := bucket.Bucket(child); b != nil {
					buckets = append(buckets, reportScanBucket{[][]byte{bytes.Clone(name), child}, uint64(b.Root()), b.Sequence(), b})
				}
			}
		}
		return nil
	})
	sort.Slice(buckets, func(i, j int) bool {
		a, b := buckets[i].path, buckets[j].path
		for k := 0; k < min(len(a), len(b)); k++ {
			if c := bytes.Compare(a[k], b[k]); c != 0 {
				return c < 0
			}
		}
		return len(a) < len(b)
	})
	return buckets, err
}

func reportBucketChild(path [][]byte, key []byte) bool {
	if len(path) != 1 || !bytes.Equal(path[0], reportIndexBucket) {
		return false
	}
	for _, name := range [][]byte{reportCountersBucket, reportEventIndexBucket, reportMeasurementBucket, reportTreeBucket} {
		if bytes.Equal(key, name) {
			return true
		}
	}
	return false
}

type reportScanPage struct {
	id     uint64
	bucket int
}

// selectBucket permits another bounded pass over measurement references alone.
func scanReportValues(ctx context.Context, db *bolt.DB, selectBucket func([][]byte) bool, visit func(int, reportScanBucket, []byte, []byte) error) error {
	file, err := os.Open(db.Path())
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	current, currentErr := os.Lstat(db.Path())
	if err != nil || currentErr != nil || !controlPrivateRegular(info) || !os.SameFile(info, current) {
		return errors.New("report scan source changed while opening")
	}
	pageSize := db.Info().PageSize
	if pageSize < 1024 || pageSize > 1<<20 || pageSize&(pageSize-1) != 0 {
		return errors.New("invalid report scan page size")
	}
	filePages := uint64(info.Size() / int64(pageSize))
	readPage := func(id uint64, full bool) ([]byte, error) {
		if id < 2 || id >= filePages {
			return nil, errors.New("report scan page is outside its source")
		}
		raw := make([]byte, pageSize)
		if _, err := file.ReadAt(raw, int64(id)*int64(pageSize)); err != nil {
			return nil, err
		}
		if binary.NativeEndian.Uint64(raw) != id {
			return nil, errors.New("report scan page identity differs")
		}
		pages := uint64(binary.NativeEndian.Uint32(raw[12:])) + 1
		if pages > filePages-id || pages*uint64(pageSize) > 64<<20 {
			return nil, errors.New("report scan page extent exceeds its bound")
		}
		if full && pages > 1 {
			body := make([]byte, int(pages)*pageSize)
			copy(body, raw)
			if _, err := file.ReadAt(body[pageSize:], int64(id+1)*int64(pageSize)); err != nil {
				return nil, err
			}
			raw = body
		}
		return raw, nil
	}
	return db.View(func(tx *bolt.Tx) error {
		buckets, err := reportScanBuckets(tx, false)
		if err != nil {
			return err
		}
		var pages []reportScanPage
		seen := map[uint64]bool{}
		for number, bucket := range buckets {
			if selectBucket != nil && !selectBucket(bucket.path) {
				continue
			}
			if bucket.root == 0 {
				if err := bucket.bucket.ForEach(func(key, raw []byte) error {
					if raw == nil {
						return errors.New("inline report scan has an unexpected child")
					}
					return visit(number, bucket, key, raw)
				}); err != nil {
					return err
				}
				continue
			}
			depth, id := 0, bucket.root
			for {
				if depth > 32 {
					return errors.New("report scan tree is too deep")
				}
				raw, err := readPage(id, true)
				if err != nil {
					return err
				}
				flag, count := binary.NativeEndian.Uint16(raw[8:]), int(binary.NativeEndian.Uint16(raw[10:]))
				if flag == 2 {
					break
				}
				if flag != 1 || count < 1 || 16+count*16 > len(raw) {
					return errors.New("invalid report scan branch")
				}
				id, depth = binary.NativeEndian.Uint64(raw[24:]), depth+1
			}
			var branches func(uint64, int) error
			branches = func(id uint64, level int) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if seen[id] || id < 2 || id >= filePages {
					return errors.New("duplicate or invalid report scan page")
				}
				seen[id] = true
				if level == 0 {
					pages = append(pages, reportScanPage{id, number})
					return nil
				}
				raw, err := readPage(id, true)
				if err != nil {
					return err
				}
				count := int(binary.NativeEndian.Uint16(raw[10:]))
				if binary.NativeEndian.Uint16(raw[8:]) != 1 || count < 1 || 16+count*16 > len(raw) {
					return errors.New("report scan tree has inconsistent depth")
				}
				for offset := 16; offset < 16+count*16; offset += 16 {
					if err := branches(binary.NativeEndian.Uint64(raw[offset+8:]), level-1); err != nil {
						return err
					}
				}
				return nil
			}
			if err := branches(bucket.root, depth); err != nil {
				return err
			}
		}
		sort.Slice(pages, func(i, j int) bool { return pages[i].id < pages[j].id })
		log.Printf("report maintenance: scanning %d live leaf pages in file order", len(pages))
		var buffer []byte
		var start, end uint64
		var scanned, announced uint64
		for i, page := range pages {
			if err := ctx.Err(); err != nil {
				return err
			}
			if page.id < start || page.id >= end {
				start, end = page.id, page.id+1
				// Coalesce adjacent live pages, including small gaps, into at most
				// 8 MiB. This is actual file order, not a hint on a random mapping.
				for j := i + 1; j < len(pages) && pages[j].id-end <= 16 && (pages[j].id-start+1)*uint64(pageSize) <= 8<<20; j++ {
					end = pages[j].id + 1
				}
				buffer = make([]byte, int(end-start)*pageSize)
				if _, err := file.ReadAt(buffer, int64(start)*int64(pageSize)); err != nil {
					return err
				}
				scanned += uint64(len(buffer))
				if scanned-announced >= 256<<20 {
					log.Printf("report maintenance: scanned %d bytes, leaf %d/%d", scanned, i, len(pages))
					announced = scanned
				}
			}
			raw := buffer[int(page.id-start)*pageSize:]
			if binary.NativeEndian.Uint64(raw) != page.id || binary.NativeEndian.Uint16(raw[8:]) != 2 {
				return errors.New("report scan expected a leaf page")
			}
			extent := (uint64(binary.NativeEndian.Uint32(raw[12:])) + 1) * uint64(pageSize)
			if extent > 64<<20 || extent > (filePages-page.id)*uint64(pageSize) || i+1 < len(pages) && pages[i+1].id < page.id+extent/uint64(pageSize) {
				return errors.New("report scan leaf extents overlap or exceed the source")
			}
			if extent > uint64(len(raw)) {
				full := make([]byte, int(extent))
				copy(full, raw)
				if _, err := file.ReadAt(full[len(raw):], int64(page.id)*int64(pageSize)+int64(len(raw))); err != nil {
					return err
				}
				raw = full
			} else {
				raw = raw[:int(extent)]
			}
			count := int(binary.NativeEndian.Uint16(raw[10:]))
			if 16+count*16 > len(raw) {
				return errors.New("truncated report scan leaf")
			}
			var previous []byte
			for offset := 16; offset < 16+count*16; offset += 16 {
				flag := binary.NativeEndian.Uint32(raw[offset:])
				at := uint64(offset) + uint64(binary.NativeEndian.Uint32(raw[offset+4:]))
				keySize, valueSize := uint64(binary.NativeEndian.Uint32(raw[offset+8:])), uint64(binary.NativeEndian.Uint32(raw[offset+12:]))
				if at < uint64(16+count*16) || keySize == 0 || at+keySize+valueSize > uint64(len(raw)) {
					return errors.New("invalid report scan value extent")
				}
				key, value := raw[at:at+keySize], raw[at+keySize:at+keySize+valueSize]
				if previous != nil && bytes.Compare(previous, key) >= 0 {
					return errors.New("report scan leaf keys are not ordered")
				}
				previous = key
				bucket := buckets[page.bucket]
				if flag == 1 && reportBucketChild(bucket.path, key) {
					continue
				}
				if flag != 0 {
					return errors.New("unknown report scan child or value flag")
				}
				if err := visit(page.bucket, bucket, key, value); err != nil {
					return err
				}
			}
		}
		_, err = file.ReadAt(make([]byte, 1), info.Size())
		if !errors.Is(err, io.EOF) {
			return errors.New("report scan source size changed")
		}
		return nil
	})
}
