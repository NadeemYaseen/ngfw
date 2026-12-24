// Package zeek collects the logs of the optional Zeek sensor (IDS-10, ADR-0126) into ClickHouse.
//
// Zeek (gencore-zeek.service, script by render.Zeek) writes JSON logs and closes them every
// minute into a rotation directory, as <log>.<open time>.log. The collector reads the closed
// files in the order they were written, maps each line of the stored logs (conn, dns, http,
// ssl, files, notice, weird) to its table, and deletes each file once read. A cursor (file and
// offset) survives agent restarts, so delivery is at least once, as for the EVE spool
// (ADR-0036). It reads no further while the telemetry tables hold many unsent rows, so a slow
// store leaves the files on disk instead of losing rows; the files are bounded (MaxBacklog),
// oldest dropped first.
package zeek

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

var errUnknownLog = errors.New("zeek: log not stored")

// Options configures the collector.
type Options struct {
	// Dir is Zeek's rotation directory (default /var/log/gencore-zeek/rotated, render.ZeekRotatedDir).
	Dir string
	// CursorFile keeps the read position (default Dir/.cursor).
	CursorFile string
	// Poll is the interval between directory scans (default 5 s).
	Poll time.Duration
	// MaxBacklog bounds the unread files (default 512 MiB); beyond it the oldest are deleted.
	MaxBacklog int64
	// MaxLine bounds one log line (default 1 MiB); longer lines are skipped and counted.
	MaxLine int
	// Policy is the tables' telemetry policy (default: drop newest, as the protocol events).
	Policy     telemetry.Policy
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	Now        func() time.Time
}

// Status is what the collector has done since the agent started (API, UI).
type Status struct {
	// Records are the rows stored per log (conn, dns, …).
	Records map[string]uint64 `json:"records"`
	// Errors are problems by reason: parse, too_long, push, unknown_log, read, cursor, backlog_dropped.
	Errors map[string]uint64 `json:"errors"`
	// LastRecord is the time of the newest record read (zero: none yet).
	LastRecord time.Time `json:"last_record,omitzero"`
	// LastFile is the rotated file read last.
	LastFile string `json:"last_file,omitempty"`
	// BacklogBytes are the unread rotated files at the last scan.
	BacklogBytes int64 `json:"backlog_bytes"`
}

// Collector is a telemetry.Source reading Zeek's rotated JSON logs.
type Collector struct {
	opts Options
	log  *slog.Logger

	mRecords *prometheus.CounterVec
	mErrors  *prometheus.CounterVec
	mBacklog prometheus.Gauge

	mu     sync.Mutex
	status Status
}

// New creates a collector.
func New(opts Options) *Collector {
	if opts.Dir == "" {
		opts.Dir = "/var/log/gencore-zeek/rotated"
	}
	if opts.CursorFile == "" {
		opts.CursorFile = filepath.Join(opts.Dir, ".cursor")
	}
	if opts.Poll <= 0 {
		opts.Poll = 5 * time.Second
	}
	if opts.MaxBacklog <= 0 {
		opts.MaxBacklog = 512 << 20
	}
	if opts.MaxLine <= 0 {
		opts.MaxLine = 1 << 20
	}
	if opts.Policy.MaxRows == 0 {
		opts.Policy = telemetry.Policy{MaxRows: 10000, FlushEvery: 2 * time.Second, DropNewest: true}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	c := &Collector{opts: opts, log: opts.Logger.With("component", "zeek"),
		status: Status{Records: map[string]uint64{}, Errors: map[string]uint64{}}}
	c.mRecords = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_zeek_records_total", Help: "Zeek log records stored, by log (conn, dns, http, ssl, files, notice, weird)."}, []string{"log"})
	c.mErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_zeek_errors_total", Help: "Zeek log problems by reason (parse, too_long, push, unknown_log, read, cursor, backlog_dropped)."}, []string{"reason"})
	c.mBacklog = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_zeek_backlog_bytes", Help: "Unread Zeek log files."})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(c.mRecords, c.mErrors, c.mBacklog)
	}
	return c
}

// Name implements telemetry.Source.
func (c *Collector) Name() string { return "zeek" }

// Status returns a copy of the collector's status.
func (c *Collector) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	s.Records, s.Errors = make(map[string]uint64, len(c.status.Records)), make(map[string]uint64, len(c.status.Errors))
	for k, v := range c.status.Records {
		s.Records[k] = v
	}
	for k, v := range c.status.Errors {
		s.Errors[k] = v
	}
	return s
}

func (c *Collector) fail(reason string) {
	c.mErrors.WithLabelValues(reason).Inc()
	c.mu.Lock()
	c.status.Errors[reason]++
	c.mu.Unlock()
}

type tables map[string]*telemetry.Table // by log name

func (c *Collector) tables(p *telemetry.Pipeline) (tables, error) {
	tb := tables{}
	for _, l := range Logs {
		t, err := p.Table(l.Table, c.opts.Policy)
		if err != nil {
			return nil, err
		}
		tb[l.Name] = t
	}
	return tb, nil
}

// busy reports whether a table holds so many unsent rows that reading on would drop them.
func (tb tables) busy(limit int) bool {
	for _, t := range tb {
		if t.Pending() >= limit {
			return true
		}
	}
	return false
}

// Run implements telemetry.Source.
func (c *Collector) Run(ctx context.Context, p *telemetry.Pipeline) error {
	tb, err := c.tables(p)
	if err != nil {
		return err
	}
	t := time.NewTicker(c.opts.Poll)
	defer t.Stop()
	for {
		c.scan(tb, p.DeviceID())
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

type cursor struct {
	File   string `json:"file"`
	Offset int64  `json:"offset"`
}

func (c *Collector) loadCursor() cursor {
	var cur cursor
	if b, err := os.ReadFile(c.opts.CursorFile); err == nil {
		_ = json.Unmarshal(b, &cur)
	}
	return cur
}

func (c *Collector) saveCursor(cur cursor) {
	b, _ := json.Marshal(cur)
	tmp := c.opts.CursorFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		c.fail("cursor")
		return
	}
	if err := os.Rename(tmp, c.opts.CursorFile); err != nil {
		c.fail("cursor")
	}
}

type logFile struct {
	name string
	size int64
	mod  time.Time
}

// files lists the rotated logs, oldest first (by modification time, then name).
func (c *Collector) files() []logFile {
	ents, err := os.ReadDir(c.opts.Dir)
	if err != nil {
		return nil
	}
	var out []logFile
	for _, e := range ents {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, logFile{name: e.Name(), size: fi.Size(), mod: fi.ModTime()})
	}
	slices.SortFunc(out, func(a, b logFile) int {
		if c := a.mod.Compare(b.mod); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	return out
}

// logName is the Zeek log a rotated file belongs to: conn.2026-12-24-22-30-46.log → conn.
func logName(file string) string {
	name, _, _ := strings.Cut(file, ".")
	return name
}

// scan reads every rotated file it can, oldest first.
func (c *Collector) scan(tb tables, device string) {
	files := c.files()
	cur := c.loadCursor()
	// Backlog: drop the oldest files beyond the bound (never the one being read).
	var total int64
	for _, f := range files {
		total += f.size
	}
	for len(files) > 0 && total > c.opts.MaxBacklog {
		f := files[0]
		files = files[1:]
		total -= f.size
		if f.name == cur.File {
			continue
		}
		if os.Remove(filepath.Join(c.opts.Dir, f.name)) == nil {
			c.fail("backlog_dropped")
		}
	}
	c.mBacklog.Set(float64(total))
	c.mu.Lock()
	c.status.BacklogBytes = total
	c.mu.Unlock()
	limit := max(c.opts.Policy.MemoryLimitRows, telemetry.DefaultPolicy.MemoryLimitRows) / 2
	for _, f := range files {
		off := int64(0)
		if f.name == cur.File {
			off = cur.Offset
		}
		n, done := c.read(f.name, off, tb, device, limit)
		cur = cursor{File: f.name, Offset: off + n}
		if !done {
			c.saveCursor(cur) // the store is behind: go on at the next scan
			return
		}
		c.saveCursor(cur)
		if err := os.Remove(filepath.Join(c.opts.Dir, f.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.fail("read")
			return
		}
		c.mu.Lock()
		c.status.LastFile = f.name
		c.mu.Unlock()
	}
}

// read maps the lines of one file from off on. It returns the bytes consumed and whether the
// file was read to its end (false: the tables are busy, or a read failed).
func (c *Collector) read(name string, off int64, tb tables, device string, busyLimit int) (int64, bool) {
	log := logName(name)
	table, stored := tb[log]
	f, err := os.Open(filepath.Join(c.opts.Dir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, true
		}
		c.fail("read")
		return 0, false
	}
	defer f.Close()
	if !stored {
		c.fail("unknown_log") // a stream the script should have vetoed: dropped with its file
		return 0, true
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		c.fail("read")
		return 0, false
	}
	br := bufio.NewReaderSize(f, 64<<10)
	var n int64
	var last time.Time
	var stored64 uint64
	defer func() {
		c.mu.Lock()
		c.status.Records[log] += stored64
		if last.After(c.status.LastRecord) {
			c.status.LastRecord = last
		}
		c.mu.Unlock()
	}()
	for i := 0; ; i++ {
		if i%256 == 0 && tb.busy(busyLimit) {
			return n, false
		}
		line, size, err := readLine(br, c.opts.MaxLine)
		n += size
		if errors.Is(err, errTooLong) {
			c.fail("too_long")
			continue
		}
		if len(line) > 0 && line[0] == '{' {
			row, perr := Row(log, line, device, c.opts.Now())
			switch {
			case perr != nil:
				c.fail("parse")
			case table.Push(row) != nil:
				c.fail("push")
			default:
				stored64++
				c.mRecords.WithLabelValues(log).Inc()
				if b, ok := baseOf(row); ok {
					if t, err := time.Parse(time.RFC3339Nano, b.TS); err == nil {
						last = t
					}
				}
			}
		}
		if err == io.EOF {
			return n, true
		}
		if err != nil {
			c.fail("read")
			return n, false
		}
	}
}

func baseOf(row any) (Base, bool) {
	switch r := row.(type) {
	case ConnRow:
		return r.Base, true
	case DNSRow:
		return r.Base, true
	case HTTPRow:
		return r.Base, true
	case SSLRow:
		return r.Base, true
	case FilesRow:
		return r.Base, true
	case NoticeRow:
		return r.Base, true
	case WeirdRow:
		return r.Base, true
	}
	return Base{}, false
}

var errTooLong = errors.New("zeek: line too long")

// readLine returns the next line without its newline, and the bytes it took. A line longer than
// max is consumed and reported as errTooLong. A last line without a newline is returned with
// io.EOF (rotated files are complete).
func readLine(br *bufio.Reader, maxLen int) ([]byte, int64, error) {
	var buf []byte
	var size int64
	long := false
	for {
		chunk, err := br.ReadSlice('\n')
		size += int64(len(chunk))
		if !long {
			if len(buf)+len(chunk) > maxLen+1 {
				long, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil && !errors.Is(err, io.EOF):
			return nil, size, err
		}
		if long {
			return nil, size, errTooLong // at the end of the file, the next call returns io.EOF
		}
		return []byte(strings.TrimRight(string(buf), "\r\n")), size, err
	}
}
