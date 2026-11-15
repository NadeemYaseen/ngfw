package telemetry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrQuota is returned by append when the buffer is full and the table drops new data.
var ErrQuota = errors.New("telemetry: disk buffer quota exceeded")

// segment is one spilled batch on disk.
type segment struct {
	table string
	path  string
	seq   int64
	count int
	size  int64
}

// diskBuffer stores batches that could not be delivered as JSONEachRow files under
// <dir>/<table>/<seq>-<count>.jsonl, bounded by a total byte quota.
type diskBuffer struct {
	dir   string
	quota int64

	mu    sync.Mutex
	segs  []segment // oldest first
	total int64
	seq   int64
}

func openDiskBuffer(dir string, quota int64) (*diskBuffer, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("telemetry: create %s: %w", dir, err)
	}
	b := &diskBuffer{dir: dir, quota: quota}
	tables, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if !t.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(dir, t.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			seg, ok := parseSegment(t.Name(), filepath.Join(dir, t.Name(), f.Name()), f)
			if !ok {
				continue
			}
			b.segs = append(b.segs, seg)
			b.total += seg.size
			if seg.seq > b.seq {
				b.seq = seg.seq
			}
		}
	}
	sort.Slice(b.segs, func(i, j int) bool { return b.segs[i].seq < b.segs[j].seq })
	return b, nil
}

func parseSegment(table, path string, f os.DirEntry) (segment, bool) {
	name := f.Name()
	if !strings.HasSuffix(name, ".jsonl") {
		return segment{}, false
	}
	seqS, countS, ok := strings.Cut(strings.TrimSuffix(name, ".jsonl"), "-")
	if !ok {
		return segment{}, false
	}
	seq, err1 := strconv.ParseInt(seqS, 10, 64)
	count, err2 := strconv.Atoi(countS)
	info, err3 := f.Info()
	if err1 != nil || err2 != nil || err3 != nil {
		return segment{}, false
	}
	return segment{table: table, path: path, seq: seq, count: count, size: info.Size()}, true
}

// append stores a batch. With dropNewest the batch is rejected (ErrQuota) when it does not fit;
// otherwise the oldest segments are evicted until it fits. It returns the evicted rows per table.
func (b *diskBuffer) append(table string, data []byte, count int, dropNewest bool) (evicted map[string]int, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	size := int64(len(data))
	if size > b.quota {
		return nil, ErrQuota
	}
	if b.total+size > b.quota {
		if dropNewest {
			return nil, ErrQuota
		}
		evicted = map[string]int{}
		for b.total+size > b.quota && len(b.segs) > 0 {
			old := b.segs[0]
			b.segs = b.segs[1:]
			b.total -= old.size
			evicted[old.table] += old.count
			_ = os.Remove(old.path)
		}
	}
	seq := time.Now().UnixNano()
	if seq <= b.seq {
		seq = b.seq + 1
	}
	b.seq = seq
	dir := filepath.Join(b.dir, table)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return evicted, err
	}
	path := filepath.Join(dir, fmt.Sprintf("%020d-%d.jsonl", seq, count))
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return evicted, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return evicted, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return evicted, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return evicted, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return evicted, err
	}
	b.segs = append(b.segs, segment{table: table, path: path, seq: seq, count: count, size: size})
	b.total += size
	return evicted, nil
}

// oldest returns the oldest segment, if any.
func (b *diskBuffer) oldest() (segment, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.segs) == 0 {
		return segment{}, false
	}
	return b.segs[0], true
}

// read loads a segment's data.
func (b *diskBuffer) read(seg segment) ([]byte, error) { return os.ReadFile(seg.path) }

// remove deletes a delivered (or unreadable) segment.
func (b *diskBuffer) remove(seg segment) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, s := range b.segs {
		if s.path == seg.path {
			b.segs = append(b.segs[:i], b.segs[i+1:]...)
			b.total -= s.size
			break
		}
	}
	_ = os.Remove(seg.path)
}

// stats returns the buffered bytes and segment count.
func (b *diskBuffer) stats() (bytes int64, segments int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total, len(b.segs)
}
