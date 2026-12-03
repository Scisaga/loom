package control

import (
	"bufio"
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"

	bolt "go.etcd.io/bbolt"
)

type reportSortValue struct {
	bucket   int
	key, raw []byte
}
type reportSortRun struct {
	file           *os.File
	reader         *bufio.Reader
	hash           hash.Hash
	expected       [32]byte
	value          reportSortValue
	size           int
	previousBucket int
	previousKey    []byte
}
type reportSortHeap []*reportSortRun

func (h reportSortHeap) Len() int           { return len(h) }
func (h reportSortHeap) Less(i, j int) bool { return reportSortLess(h[i].value, h[j].value) }
func (h reportSortHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *reportSortHeap) Push(v any)        { *h = append(*h, v.(*reportSortRun)) }
func (h *reportSortHeap) Pop() any          { a := *h; v := a[len(a)-1]; *h = a[:len(a)-1]; return v }
func reportSortLess(a, b reportSortValue) bool {
	return a.bucket < b.bucket || a.bucket == b.bucket && bytes.Compare(a.key, b.key) < 0
}

func (run *reportSortRun) next(bucketCount int) (bool, error) {
	var header [12]byte
	n, err := io.ReadFull(run.reader, header[:])
	if errors.Is(err, io.EOF) && n == 0 {
		if !bytes.Equal(run.hash.Sum(nil), run.expected[:]) {
			return false, errors.New("report sort run digest changed")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	bucket, keySize, valueSize := int(binary.BigEndian.Uint32(header[:])), int(binary.BigEndian.Uint32(header[4:])), int(binary.BigEndian.Uint32(header[8:]))
	if bucket < 0 || bucket >= bucketCount || keySize < 1 || keySize > 1<<20 || valueSize > 64<<20 {
		return false, errors.New("invalid report sort record")
	}
	key := make([]byte, keySize)
	if _, err := io.ReadFull(run.reader, key); err != nil {
		return false, err
	}
	if run.previousKey != nil && (bucket < run.previousBucket || bucket == run.previousBucket && bytes.Compare(key, run.previousKey) <= 0) {
		return false, errors.New("report sort run is not ordered")
	}
	run.previousBucket, run.previousKey = bucket, key
	run.value, run.size = reportSortValue{bucket: bucket, key: key}, valueSize
	return true, nil
}

// Sort protected, disposable 16 MiB runs, then merge directly into sorted
// bounded bbolt transactions. Values remain opaque original bytes. Source
// reads are physical and target writes are logical, avoiding random I/O on
// either large tree. Run digests are checked before any replacement is allowed.
func compactReportDatabase(ctx context.Context, dst, src *bolt.DB, floors map[reportOwner]U64, expectedDigest *string) (retErr error) {
	return copyRetainedReportRuns(ctx, dst, src, floors, expectedDigest, 16<<20)
}

func copyRetainedReportRuns(ctx context.Context, dst, src *bolt.DB, floors map[reportOwner]U64, expectedDigest *string, runBytes int64) (retErr error) {
	if runBytes <= 0 {
		return errors.New("report sort requires a positive memory bound")
	}
	directory, err := os.MkdirTemp(filepath.Dir(dst.Path()), ".report-sort-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	var buckets []reportScanBucket
	if err := src.View(func(tx *bolt.Tx) error { var e error; buckets, e = reportScanBuckets(tx, false); return e }); err != nil {
		return err
	}
	var runs []*reportSortRun
	defer func() {
		for _, run := range runs {
			if run.file != nil {
				retErr = errors.Join(retErr, run.file.Close())
			}
		}
	}()
	var values []reportSortValue
	var buffered int64
	flush := func() error {
		if len(values) == 0 {
			return nil
		}
		sort.Slice(values, func(i, j int) bool { return reportSortLess(values[i], values[j]) })
		file, err := os.OpenFile(filepath.Join(directory, fmt.Sprintf("%06d", len(runs))), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		run := &reportSortRun{file: file, hash: sha256.New()}
		runs = append(runs, run)
		digest := sha256.New()
		writer := bufio.NewWriterSize(io.MultiWriter(file, digest), 256<<10)
		for _, value := range values {
			var header [12]byte
			binary.BigEndian.PutUint32(header[:], uint32(value.bucket))
			binary.BigEndian.PutUint32(header[4:], uint32(len(value.key)))
			binary.BigEndian.PutUint32(header[8:], uint32(len(value.raw)))
			for _, body := range [][]byte{header[:], value.key, value.raw} {
				if _, err := writer.Write(body); err != nil {
					return err
				}
			}
		}
		if err := writer.Flush(); err != nil {
			return err
		}
		copy(run.expected[:], digest.Sum(nil))
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		run.reader = bufio.NewReaderSize(io.TeeReader(file, run.hash), 64<<10)
		values, buffered = nil, 0
		return nil
	}
	if err := scanReportValues(ctx, src, nil, func(number int, bucket reportScanBucket, key, raw []byte) error {
		keep, err := keepReportCopyValue(bucket.path, key, raw, floors)
		if err != nil || !keep {
			return err
		}
		if len(bucket.path) == 1 && bytes.Equal(bucket.path[0], observationBucket) {
			id, _, err := locateReportKey(key)
			if err != nil {
				return err
			}
			if ReleaseDigest(raw) != id {
				return errors.New("retained original differs from its content key")
			}
		}
		values = append(values, reportSortValue{number, bytes.Clone(key), bytes.Clone(raw)})
		buffered += int64(len(key) + len(raw))
		if buffered >= runBytes {
			return flush()
		}
		return nil
	}); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	log.Printf("report maintenance: merging %d sorted runs", len(runs))
	if err := dst.Update(func(tx *bolt.Tx) error {
		for _, descriptor := range buckets {
			var parent *bolt.Bucket
			for _, name := range descriptor.path {
				var err error
				if parent == nil {
					parent, err = tx.CreateBucketIfNotExists(name)
				} else {
					parent, err = parent.CreateBucketIfNotExists(name)
				}
				if err != nil {
					return err
				}
			}
			if err := parent.SetSequence(descriptor.sequence); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	pending := &reportSortHeap{}
	for _, run := range runs {
		ok, err := run.next(len(buckets))
		if err != nil {
			return err
		}
		if ok {
			heap.Push(pending, run)
		}
	}
	tx, err := dst.Begin(true)
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			tx.Rollback()
		}
	}()
	digest := sha256.New()
	var written int64
	for number, descriptor := range buckets {
		hashReportScanBucket(digest, descriptor)
		var previous []byte
		for pending.Len() > 0 && (*pending)[0].value.bucket == number {
			if err := ctx.Err(); err != nil {
				return err
			}
			run := heap.Pop(pending).(*reportSortRun)
			value := run.value
			if previous != nil && bytes.Compare(previous, value.key) >= 0 {
				return errors.New("duplicate retained copy key")
			}
			previous = bytes.Clone(value.key)
			value.raw = make([]byte, run.size)
			if _, err := io.ReadFull(run.reader, value.raw); err != nil {
				return err
			}
			if written >= 16<<20 {
				if err := tx.Commit(); err != nil {
					tx = nil
					return err
				}
				tx, err = dst.Begin(true)
				if err != nil {
					return err
				}
				written = 0
			}
			bucket := tx.Bucket(descriptor.path[0])
			for _, name := range descriptor.path[1:] {
				bucket = bucket.Bucket(name)
			}
			bucket.FillPercent = 1
			if err := bucket.Put(value.key, value.raw); err != nil {
				return err
			}
			hashReportScanValue(digest, value.key, value.raw)
			written += int64(len(value.key) + len(value.raw))
			ok, err := run.next(len(buckets))
			if err != nil {
				return err
			}
			if ok {
				heap.Push(pending, run)
			}
		}
		digest.Write([]byte{'e'})
	}
	if pending.Len() != 0 {
		return errors.New("report sort has unconsumed buckets")
	}
	err = tx.Commit()
	tx = nil
	if err == nil {
		*expectedDigest = "sha256:" + hex.EncodeToString(digest.Sum(nil))
	}
	return err
}
