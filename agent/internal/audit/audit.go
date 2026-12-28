// Package audit is the appliance's append-only, hash-chained audit log.
//
// Entries are JSON lines in <data_dir>/audit/audit.jsonl. Every entry carries the hash of the
// previous entry and its own hash over the canonical JSON of all other fields, so deletion or
// modification of any line is detectable by Verify. The file rotates by size into
// audit.<lastSeq>.jsonl; the chain continues across files. Export to Central/SIEM is CEN-08.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Result classifies the outcome of an audited action.
type Result string

const (
	ResultSuccess Result = "success"
	ResultFailure Result = "failure"
	ResultDenied  Result = "denied"
)

// Actor is who performed the action.
type Actor struct {
	Name   string `json:"name,omitempty"`
	Role   string `json:"role,omitempty"`
	Method string `json:"method,omitempty"` // session | apikey | setup | cli | system | none
	KeyID  string `json:"key_id,omitempty"`
}

// Entry is one audit record.
type Entry struct {
	Seq        uint64          `json:"seq"`
	Time       time.Time       `json:"ts"`
	Actor      Actor           `json:"actor"`
	SourceIP   string          `json:"src_ip,omitempty"`
	Action     string          `json:"action"`           // operation id, e.g. config.commit
	Target     string          `json:"target,omitempty"` // request path or object
	Result     Result          `json:"result"`
	Status     int             `json:"status,omitempty"` // HTTP status when applicable
	Detail     json.RawMessage `json:"detail,omitempty"`
	DurationMS int64           `json:"duration_ms,omitempty"`
	RequestID  string          `json:"request_id,omitempty"`
	Prev       string          `json:"prev"` // hash of the previous entry ("" for the first ever)
	Hash       string          `json:"hash"`
}

// Options configures the log.
type Options struct {
	MaxFileBytes int64            // rotate when exceeded; default 64 MiB
	KeepFiles    int              // rotated files to keep; default 10
	Now          func() time.Time // default time.Now
	// Sync fsyncs every append (default true; tests disable it).
	Sync *bool
	// OnAppend is called with every stored entry (SIEM forwarding); it must not block.
	OnAppend func(Entry)
}

// Log is an open audit log. Safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	opts Options
	dir  string
	path string
	f    *os.File
	size int64
	seq  uint64
	prev string
	sync bool
}

const currentName = "audit.jsonl"

// Open opens or creates the log in dir and recovers the chain head from the last line.
func Open(dir string, opts Options) (*Log, error) {
	if dir == "" {
		return nil, errors.New("audit: directory is required")
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 64 << 20
	}
	if opts.KeepFiles <= 0 {
		opts.KeepFiles = 10
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("audit: create %s: %w", dir, err)
	}
	l := &Log{opts: opts, dir: dir, path: filepath.Join(dir, currentName), sync: opts.Sync == nil || *opts.Sync}
	if err := repairTail(l.path, opts.Now()); err != nil {
		return nil, err
	}
	if err := l.recoverHead(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", l.path, err)
	}
	l.f = f
	if fi, err := f.Stat(); err == nil {
		l.size = fi.Size()
	}
	return l, nil
}

// recoverHead reads the last entry of the current file (or the newest rotated file) to continue
// the chain.
func (l *Log) recoverHead() error {
	files := []string{l.path}
	files = append(files, l.rotatedFiles()...)
	for _, p := range files { // current first, then newest rotated
		last, err := lastEntry(p)
		if err != nil {
			return err
		}
		if last != nil {
			l.seq, l.prev = last.Seq, last.Hash
			return nil
		}
	}
	return nil
}

// repairTail cuts a torn last line off the file: an append that a power cut or a full disk
// stopped half-way leaves a line without its newline, and the next append would be glued onto
// it, breaking the chain for good (QA-05 chaos test on the lab, 2026-12-24: with the disk full,
// entry 100 was written up to `"src_ip":"1`, and the next entry continued the same line). The
// torn bytes are kept next to the log, as audit.jsonl.torn-<unix time>, for inspection.
func repairTail(path string, now time.Time) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || len(b) == 0 || b[len(b)-1] == '\n' {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: read %s: %w", path, err)
	}
	keep := bytes.LastIndexByte(b, '\n') + 1 // 0 when the only line is torn
	torn := fmt.Sprintf("%s.torn-%d", path, now.Unix())
	if err := os.WriteFile(torn, b[keep:], 0o600); err != nil {
		return fmt.Errorf("audit: keep the torn tail of %s: %w", path, err)
	}
	if err := os.Truncate(path, int64(keep)); err != nil {
		return fmt.Errorf("audit: cut the torn tail of %s: %w", path, err)
	}
	return nil
}

// writeLine writes one line (a seam for tests that simulate a full disk).
var writeLine = func(f *os.File, line []byte) (int, error) { return f.Write(line) }

// rotatedFiles returns rotated files newest first.
func (l *Log) rotatedFiles() []string {
	matches, _ := filepath.Glob(filepath.Join(l.dir, "audit.*.jsonl"))
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	return matches
}

func lastEntry(path string) (*Entry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var last []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
			last = append(last[:0], line...)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("audit: scan %s: %w", path, err)
	}
	if last == nil {
		return nil, nil
	}
	var e Entry
	if err := json.Unmarshal(last, &e); err != nil {
		return nil, fmt.Errorf("audit: corrupt last entry in %s: %w", path, err)
	}
	return &e, nil
}

// JSON marshals v into a Detail value; marshal errors become an error object so that auditing
// never fails because of a detail payload.
func JSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		b, _ = json.Marshal(map[string]string{"marshal_error": err.Error()})
	}
	return b
}

// Append writes e (Seq, Time if zero, Prev and Hash are set by the log) and returns the stored
// entry.
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return Entry{}, errors.New("audit: log is closed")
	}
	if e.Time.IsZero() {
		e.Time = l.opts.Now()
	}
	e.Time = e.Time.UTC().Truncate(time.Microsecond)
	if len(e.Detail) > 0 {
		var buf bytes.Buffer
		if err := json.Compact(&buf, e.Detail); err != nil {
			e.Detail = JSON(map[string]string{"invalid_detail": string(e.Detail)})
		} else {
			e.Detail = buf.Bytes()
		}
	}
	if e.Result == "" {
		e.Result = ResultSuccess
	}
	e.Seq = l.seq + 1
	e.Prev = l.prev
	e.Hash = ""
	e.Hash = hashEntry(e)
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')
	if l.size+int64(len(line)) > l.opts.MaxFileBytes && l.size > 0 {
		if err := l.rotateLocked(); err != nil {
			return Entry{}, err
		}
	}
	if _, err := writeLine(l.f, line); err != nil {
		// A full disk can take part of the line: cut it off, or the next entry would continue
		// it and break the chain.
		if terr := l.f.Truncate(l.size); terr != nil {
			return Entry{}, fmt.Errorf("audit: write: %w (and the partial line could not be removed: %v)", err, terr)
		}
		return Entry{}, fmt.Errorf("audit: write: %w", err)
	}
	if l.sync {
		if err := l.f.Sync(); err != nil {
			return Entry{}, fmt.Errorf("audit: fsync: %w", err)
		}
	}
	l.size += int64(len(line))
	l.seq = e.Seq
	l.prev = e.Hash
	if l.opts.OnAppend != nil {
		l.opts.OnAppend(e)
	}
	return e, nil
}

func (l *Log) rotateLocked() error {
	if err := l.f.Close(); err != nil {
		return err
	}
	rotated := filepath.Join(l.dir, fmt.Sprintf("audit.%012d.jsonl", l.seq))
	if err := os.Rename(l.path, rotated); err != nil {
		return fmt.Errorf("audit: rotate: %w", err)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("audit: open after rotate: %w", err)
	}
	l.f = f
	l.size = 0
	old := l.rotatedFiles()
	for i := l.opts.KeepFiles; i < len(old); i++ {
		_ = os.Remove(old[i])
	}
	return nil
}

// Head returns the sequence number and hash of the newest entry.
func (l *Log) Head() (uint64, string) { l.mu.Lock(); defer l.mu.Unlock(); return l.seq, l.prev }

// Tail returns up to limit entries with Seq < beforeSeq (0 = newest), newest first.
func (l *Log) Tail(limit int, beforeSeq uint64) ([]Entry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	l.mu.Lock()
	files := append([]string{l.path}, l.rotatedFiles()...)
	l.mu.Unlock()
	var out []Entry
	for _, p := range files {
		entries, err := readAll(p)
		if err != nil {
			return nil, err
		}
		for i := len(entries) - 1; i >= 0 && len(out) < limit; i-- {
			if beforeSeq == 0 || entries[i].Seq < beforeSeq {
				out = append(out, entries[i])
			}
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// Walk calls fn for every stored entry, newest first, reading each file once, until fn returns
// false.
func (l *Log) Walk(fn func(Entry) bool) error {
	l.mu.Lock()
	files := append([]string{l.path}, l.rotatedFiles()...)
	l.mu.Unlock()
	for _, p := range files {
		entries, err := readAll(p)
		if err != nil {
			return err
		}
		for i := len(entries) - 1; i >= 0; i-- {
			if !fn(entries[i]) {
				return nil
			}
		}
	}
	return nil
}

// Verify re-hashes every stored entry (oldest file first) and checks the chain. It returns the
// number of entries verified.
func (l *Log) Verify() (int, error) {
	l.mu.Lock()
	files := l.rotatedFiles()
	sort.Strings(files) // oldest first
	files = append(files, l.path)
	if l.f != nil && l.sync {
		_ = l.f.Sync()
	}
	l.mu.Unlock()
	count := 0
	var prevHash string
	var prevSeq uint64
	first := true
	for _, p := range files {
		entries, err := readAll(p)
		if err != nil {
			return count, err
		}
		for _, e := range entries {
			want := e.Hash
			e.Hash = ""
			if got := hashEntry(e); got != want {
				return count, fmt.Errorf("audit: entry %d in %s: hash mismatch", e.Seq, filepath.Base(p))
			}
			if !first {
				if e.Prev != prevHash {
					return count, fmt.Errorf("audit: entry %d in %s: broken chain (prev does not match entry %d)", e.Seq, filepath.Base(p), prevSeq)
				}
				if e.Seq != prevSeq+1 {
					return count, fmt.Errorf("audit: entry %d in %s: sequence gap after %d", e.Seq, filepath.Base(p), prevSeq)
				}
			}
			first = false
			prevHash, prevSeq = want, e.Seq
			count++
		}
	}
	return count, nil
}

// Close flushes and closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

func readAll(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("audit: %s line %d: %w", filepath.Base(path), lineNo, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// hashEntry hashes the canonical JSON of e with Hash cleared.
func hashEntry(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// String renders an entry for logs.
func (e Entry) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "#%d %s %s %s", e.Seq, e.Time.Format(time.RFC3339), e.Action, e.Result)
	if e.Actor.Name != "" {
		fmt.Fprintf(&b, " by %s", e.Actor.Name)
	}
	if e.Target != "" {
		fmt.Fprintf(&b, " on %s", e.Target)
	}
	return b.String()
}
