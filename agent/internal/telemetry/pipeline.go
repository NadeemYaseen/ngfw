// Package telemetry is the agent's telemetry pipeline (AGT-05): sources push typed rows into
// per-table batchers; batches are written to ClickHouse (local or Central) through a Sink; when
// the sink is unavailable, batches spill to a bounded disk buffer and are replayed in order once
// it recovers. Backpressure is a per-table policy: high-volume tables drop the newest data when
// the buffer is full, alert-like tables evict the oldest. Design: docs/adr/0010-telemetry-pipeline.md.
package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Policy is the per-table batching and backpressure policy.
type Policy struct {
	// MaxRows / MaxBytes trigger a flush before FlushEvery elapses.
	MaxRows  int
	MaxBytes int
	// FlushEvery bounds the time a row waits in memory.
	FlushEvery time.Duration
	// DropNewest: when the disk buffer is full, reject new batches (flows); false evicts the
	// oldest segments instead (alerts).
	DropNewest bool
	// MemoryLimitRows caps rows held in memory while the sink is down and spilling is disabled
	// (or failing); beyond it the oldest rows in memory are dropped.
	MemoryLimitRows int
}

// DefaultPolicy is used for fields left zero.
var DefaultPolicy = Policy{MaxRows: 10000, MaxBytes: 4 << 20, FlushEvery: 2 * time.Second, DropNewest: true, MemoryLimitRows: 50000}

func (p Policy) withDefaults() Policy {
	d := DefaultPolicy
	if p.MaxRows > 0 {
		d.MaxRows = p.MaxRows
	}
	if p.MaxBytes > 0 {
		d.MaxBytes = p.MaxBytes
	}
	if p.FlushEvery > 0 {
		d.FlushEvery = p.FlushEvery
	}
	d.DropNewest = p.DropNewest
	if p.MemoryLimitRows > 0 {
		d.MemoryLimitRows = p.MemoryLimitRows
	}
	return d
}

// Options configures a Pipeline.
type Options struct {
	Sink Sink
	// Dir holds the disk buffer; empty disables spilling.
	Dir string
	// DiskQuota bounds the disk buffer in bytes (default 512 MiB).
	DiskQuota int64
	// DeviceID is available to sources (rows carry it explicitly).
	DeviceID string
	Logger   *slog.Logger
	// Registerer receives the pipeline metrics; nil disables them.
	Registerer prometheus.Registerer
	Now        func() time.Time
	// RetryMin/RetryMax bound the backoff between sink attempts while it is failing.
	RetryMin, RetryMax time.Duration
	// WriteTimeout bounds one sink write.
	WriteTimeout time.Duration
}

// Source produces rows. Run blocks until ctx ends; it must return nil on cancellation.
type Source interface {
	Name() string
	Run(ctx context.Context, p *Pipeline) error
}

// Pipeline owns tables, the sink and the disk buffer.
type Pipeline struct {
	opts Options
	log  *slog.Logger

	mu     sync.RWMutex
	tables map[string]*Table
	disk   *diskBuffer

	sinkUp   atomic.Bool
	lastErr  atomic.Pointer[string]
	backoff  atomic.Int64 // current retry delay (ns)
	nextTry  atomic.Int64 // unix nanos before which the sink is not retried
	flushReq chan string  // table names asking for an early flush
	drops    dropLog      // "disk buffer full" warnings, at most one a minute per table and kind

	mRows     *prometheus.CounterVec
	mBatches  *prometheus.CounterVec
	mFlushDur prometheus.Histogram
	mDisk     prometheus.Gauge
	mSinkUp   prometheus.Gauge
	mMemRows  *prometheus.GaugeVec
}

// Table is a per-table in-memory batcher.
type Table struct {
	p      *Pipeline
	name   string
	policy Policy

	mu      sync.Mutex
	buf     bytes.Buffer
	count   int
	dropped int
}

// New creates a pipeline. Call Run to start flushing.
func New(opts Options) (*Pipeline, error) {
	if opts.Sink == nil {
		return nil, errors.New("telemetry: Sink is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.DiskQuota <= 0 {
		opts.DiskQuota = 512 << 20
	}
	if opts.RetryMin <= 0 {
		opts.RetryMin = time.Second
	}
	if opts.RetryMax < opts.RetryMin {
		opts.RetryMax = 60 * time.Second
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = 30 * time.Second
	}
	p := &Pipeline{opts: opts, log: opts.Logger.With("component", "telemetry"), tables: map[string]*Table{}, flushReq: make(chan string, 64)}
	p.sinkUp.Store(true)
	p.backoff.Store(int64(opts.RetryMin))
	if opts.Dir != "" {
		d, err := openDiskBuffer(opts.Dir, opts.DiskQuota)
		if err != nil {
			return nil, err
		}
		p.disk = d
	}
	p.initMetrics()
	return p, nil
}

func (p *Pipeline) initMetrics() {
	p.mRows = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_telemetry_rows_total", Help: "Rows by table and outcome (pushed, flushed, spilled, replayed, dropped)."}, []string{"table", "outcome"})
	p.mBatches = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_telemetry_batches_total", Help: "Sink write attempts by table and result (ok, error)."}, []string{"table", "result"})
	p.mFlushDur = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "gencore_telemetry_flush_seconds", Help: "Sink write latency.", Buckets: prometheus.ExponentialBuckets(0.005, 2, 12)})
	p.mDisk = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_telemetry_disk_buffer_bytes", Help: "Bytes waiting in the disk buffer."})
	p.mSinkUp = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_telemetry_sink_up", Help: "1 when the last sink write succeeded."})
	p.mMemRows = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "gencore_telemetry_memory_rows", Help: "Rows waiting in memory per table."}, []string{"table"})
	p.mSinkUp.Set(1)
	if p.opts.Registerer != nil {
		p.opts.Registerer.MustRegister(p.mRows, p.mBatches, p.mFlushDur, p.mDisk, p.mSinkUp, p.mMemRows)
	}
}

// DeviceID returns the appliance id for sources.
func (p *Pipeline) DeviceID() string { return p.opts.DeviceID }

// Table registers (or returns) the batcher for a ClickHouse table.
func (p *Pipeline) Table(name string, policy Policy) (*Table, error) {
	if !reIdent.MatchString(name) {
		return nil, fmt.Errorf("telemetry: invalid table name %q", name)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if t, ok := p.tables[name]; ok {
		return t, nil
	}
	t := &Table{p: p, name: name, policy: policy.withDefaults()}
	p.tables[name] = t
	return t, nil
}

// Push encodes row as one JSON line and queues it. It never blocks; when memory is over the
// policy limit the oldest rows are dropped and counted.
func (t *Table) Push(row any) error {
	line, err := json.Marshal(row)
	if err != nil {
		return fmt.Errorf("telemetry: encode %s row: %w", t.name, err)
	}
	t.mu.Lock()
	t.buf.Write(line)
	t.buf.WriteByte('\n')
	t.count++
	t.p.mRows.WithLabelValues(t.name, "pushed").Inc()
	if t.count > t.policy.MemoryLimitRows {
		// Drop the oldest half to amortise the cost of trimming.
		dropped := t.trimLocked(t.policy.MemoryLimitRows / 2)
		t.dropped += dropped
		t.p.mRows.WithLabelValues(t.name, "dropped").Add(float64(dropped))
	}
	full := t.count >= t.policy.MaxRows || t.buf.Len() >= t.policy.MaxBytes
	t.p.mMemRows.WithLabelValues(t.name).Set(float64(t.count))
	t.mu.Unlock()
	if full {
		select {
		case t.p.flushReq <- t.name:
		default:
		}
	}
	return nil
}

// trimLocked drops rows from the front until at most keep remain; returns the number dropped.
func (t *Table) trimLocked(keep int) int {
	if t.count <= keep {
		return 0
	}
	drop := t.count - keep
	data := t.buf.Bytes()
	off := 0
	for i := 0; i < drop; i++ {
		n := bytes.IndexByte(data[off:], '\n')
		if n < 0 {
			break
		}
		off += n + 1
	}
	rest := append([]byte(nil), data[off:]...)
	t.buf.Reset()
	t.buf.Write(rest)
	t.count -= drop
	return drop
}

// take swaps out the current batch.
func (t *Table) take() ([]byte, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.count == 0 {
		return nil, 0
	}
	data := append([]byte(nil), t.buf.Bytes()...)
	n := t.count
	t.buf.Reset()
	t.count = 0
	t.p.mMemRows.WithLabelValues(t.name).Set(0)
	return data, n
}

// requeue puts an undelivered batch back in front of newer rows (bounded by the memory limit).
func (t *Table) requeue(data []byte, n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	merged := make([]byte, 0, len(data)+t.buf.Len())
	merged = append(merged, data...)
	merged = append(merged, t.buf.Bytes()...)
	t.buf.Reset()
	t.buf.Write(merged)
	t.count += n
	if t.count > t.policy.MemoryLimitRows {
		dropped := t.trimLocked(t.policy.MemoryLimitRows)
		t.dropped += dropped
		t.p.mRows.WithLabelValues(t.name, "dropped").Add(float64(dropped))
	}
	t.p.mMemRows.WithLabelValues(t.name).Set(float64(t.count))
}

// Dropped returns rows dropped from this table so far.
func (t *Table) Dropped() int { t.mu.Lock(); defer t.mu.Unlock(); return t.dropped }

// Pending returns rows waiting in memory.
func (t *Table) Pending() int { t.mu.Lock(); defer t.mu.Unlock(); return t.count }

// Run flushes tables on their schedules and replays the disk buffer until ctx ends, then performs
// a final best-effort flush (bounded by WriteTimeout).
func (p *Pipeline) Run(ctx context.Context) error {
	tick := time.NewTicker(p.minFlushEvery())
	defer tick.Stop()
	last := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			p.drain()
			return nil
		case name := <-p.flushReq:
			p.flushTable(ctx, name)
			last[name] = p.opts.Now()
		case <-tick.C:
			now := p.opts.Now()
			for _, t := range p.snapshotTables() {
				if now.Sub(last[t.name]) >= t.policy.FlushEvery {
					p.flushTable(ctx, t.name)
					last[t.name] = now
				}
			}
			p.replay(ctx)
		}
	}
}

func (p *Pipeline) minFlushEvery() time.Duration {
	d := DefaultPolicy.FlushEvery
	for _, t := range p.snapshotTables() {
		if t.policy.FlushEvery < d {
			d = t.policy.FlushEvery
		}
	}
	if d > time.Second {
		d = time.Second
	}
	return d
}

func (p *Pipeline) snapshotTables() []*Table {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*Table, 0, len(p.tables))
	for _, t := range p.tables {
		out = append(out, t)
	}
	return out
}

func (p *Pipeline) table(name string) *Table {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tables[name]
}

// Flush writes the table's batch now (tests and shutdown); on failure it spills or requeues.
func (p *Pipeline) Flush(ctx context.Context, name string) { p.flushTable(ctx, name) }

func (p *Pipeline) flushTable(ctx context.Context, name string) {
	t := p.table(name)
	if t == nil {
		return
	}
	data, n := t.take()
	if n == 0 {
		return
	}
	if !p.sinkUp.Load() && p.disk != nil && p.opts.Now().UnixNano() < p.nextTry.Load() {
		// Known-down sink inside its backoff window: go straight to disk; replay delivers in order.
		p.spill(t, data, n)
		return
	}
	err := p.write(ctx, name, data, n)
	switch {
	case err == nil:
		p.mRows.WithLabelValues(name, "flushed").Add(float64(n))
	case !retryable(err):
		p.log.Error("batch rejected by sink; rows discarded", "table", name, "rows", n, "err", err)
		p.mRows.WithLabelValues(name, "dropped").Add(float64(n))
	case p.disk != nil:
		p.spill(t, data, n)
	default:
		t.requeue(data, n)
	}
}

func (p *Pipeline) spill(t *Table, data []byte, n int) {
	evicted, err := p.disk.append(t.name, data, n, t.policy.DropNewest)
	for table, rows := range evicted {
		p.mRows.WithLabelValues(table, "dropped").Add(float64(rows))
		if et := p.table(table); et != nil {
			et.mu.Lock()
			et.dropped += rows
			et.mu.Unlock()
		}
		if rows, n, ok := p.drops.add("evicted", table, rows, p.opts.Now()); ok {
			p.log.Warn("disk buffer full; oldest rows evicted", "table", table, "rows", rows, "events", n, "for", t.name)
		}
	}
	switch {
	case errors.Is(err, ErrQuota):
		p.mRows.WithLabelValues(t.name, "dropped").Add(float64(n))
		t.mu.Lock()
		t.dropped += n
		t.mu.Unlock()
		if rows, k, ok := p.drops.add("dropped", t.name, n, p.opts.Now()); ok {
			p.log.Warn("disk buffer full; batches dropped", "table", t.name, "rows", rows, "batches", k)
		}
	case err != nil:
		p.log.Error("spill to disk failed; keeping rows in memory", "table", t.name, "err", err)
		t.requeue(data, n)
	default:
		p.mRows.WithLabelValues(t.name, "spilled").Add(float64(n))
	}
	b, _ := p.disk.stats()
	p.mDisk.Set(float64(b))
}

// write performs one sink write with timeout and updates sink state/backoff. A write in flight
// is bounded by WriteTimeout only, not cut off by shutdown: the sink may already have stored
// the batch, and a write cancelled then would be re-sent by the drain (a duplicate batch).
func (p *Pipeline) write(ctx context.Context, table string, data []byte, n int) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.opts.WriteTimeout)
	defer cancel()
	start := time.Now()
	err := p.opts.Sink.Write(wctx, table, data, n)
	p.mFlushDur.Observe(time.Since(start).Seconds())
	if err != nil {
		p.mBatches.WithLabelValues(table, "error").Inc()
		if retryable(err) {
			p.markDown(err)
		}
		return err
	}
	p.mBatches.WithLabelValues(table, "ok").Inc()
	p.markUp()
	return nil
}

func (p *Pipeline) markDown(err error) {
	msg := err.Error()
	p.lastErr.Store(&msg)
	if p.sinkUp.CompareAndSwap(true, false) {
		p.log.Warn("telemetry sink unavailable; buffering", "err", err)
		p.mSinkUp.Set(0)
	} else {
		next := min(2*time.Duration(p.backoff.Load()), p.opts.RetryMax)
		p.backoff.Store(int64(next))
	}
	p.nextTry.Store(p.opts.Now().Add(time.Duration(p.backoff.Load())).UnixNano())
}

func (p *Pipeline) markUp() {
	p.lastErr.Store(nil)
	p.backoff.Store(int64(p.opts.RetryMin))
	p.nextTry.Store(0)
	if p.sinkUp.CompareAndSwap(false, true) {
		p.log.Info("telemetry sink recovered")
		p.mSinkUp.Set(1)
	}
}

// replay delivers spilled segments oldest-first while the sink accepts them. While the sink is
// down it probes with one segment per backoff interval.
func (p *Pipeline) replay(ctx context.Context) {
	if p.disk == nil {
		return
	}
	for i := 0; i < 64; i++ { // bounded work per tick
		if ctx.Err() != nil {
			return
		}
		if !p.sinkUp.Load() && p.opts.Now().UnixNano() < p.nextTry.Load() {
			return
		}
		seg, ok := p.disk.oldest()
		if !ok {
			return
		}
		data, err := p.disk.read(seg)
		if err != nil {
			p.log.Error("unreadable spill segment removed", "path", seg.path, "err", err)
			p.disk.remove(seg)
			continue
		}
		err = p.write(ctx, seg.table, data, seg.count)
		switch {
		case err == nil:
			p.disk.remove(seg)
			p.mRows.WithLabelValues(seg.table, "replayed").Add(float64(seg.count))
		case !retryable(err):
			p.log.Error("spilled batch rejected by sink; discarded", "table", seg.table, "rows", seg.count, "err", err)
			p.disk.remove(seg)
			p.mRows.WithLabelValues(seg.table, "dropped").Add(float64(seg.count))
		default:
			b, _ := p.disk.stats()
			p.mDisk.Set(float64(b))
			return
		}
	}
	b, _ := p.disk.stats()
	p.mDisk.Set(float64(b))
}

// Replay runs one replay pass now (tests).
func (p *Pipeline) Replay(ctx context.Context) { p.replay(ctx) }

// drain flushes every table once at shutdown (spilling when the sink is down).
func (p *Pipeline) drain() {
	ctx, cancel := context.WithTimeout(context.Background(), p.opts.WriteTimeout)
	defer cancel()
	for _, t := range p.snapshotTables() {
		p.flushTable(ctx, t.name)
	}
}

// Status is a snapshot for health checks and the API.
type Status struct {
	SinkUp        bool   `json:"sink_up"`
	LastError     string `json:"last_error,omitempty"`
	DiskBytes     int64  `json:"disk_bytes"`
	DiskSegments  int    `json:"disk_segments"`
	DiskQuota     int64  `json:"disk_quota"`
	MemoryRows    int    `json:"memory_rows"`
	DroppedRows   int    `json:"dropped_rows"`
	SpillEnabled  bool   `json:"spill_enabled"`
	Tables        int    `json:"tables"`
	NextRetryUnix int64  `json:"next_retry_unix,omitempty"`
}

// Status reports the pipeline state.
func (p *Pipeline) Status() Status {
	st := Status{SinkUp: p.sinkUp.Load(), DiskQuota: p.opts.DiskQuota, SpillEnabled: p.disk != nil}
	if e := p.lastErr.Load(); e != nil {
		st.LastError = *e
	}
	if p.disk != nil {
		st.DiskBytes, st.DiskSegments = p.disk.stats()
	}
	for _, t := range p.snapshotTables() {
		st.MemoryRows += t.Pending()
		st.DroppedRows += t.Dropped()
		st.Tables++
	}
	if n := p.nextTry.Load(); n > 0 {
		st.NextRetryUnix = n / 1e9
	}
	return st
}

// ReadyCheck fails only when telemetry is being lost: the sink is down and the disk buffer is
// absent or over 90 % full. A down ClickHouse with room to buffer keeps the appliance ready.
func (p *Pipeline) ReadyCheck(context.Context) error {
	st := p.Status()
	if st.SinkUp {
		return nil
	}
	if !st.SpillEnabled {
		return fmt.Errorf("telemetry sink down and spilling disabled: %s", st.LastError)
	}
	if st.DiskBytes*10 > st.DiskQuota*9 {
		return fmt.Errorf("telemetry sink down and disk buffer %d%% full: %s", st.DiskBytes*100/st.DiskQuota, st.LastError)
	}
	return nil
}

// RunSources runs every source until ctx ends; a source error is logged and the source restarted
// after a delay, so one bad source never stops the others.
func (p *Pipeline) RunSources(ctx context.Context, sources ...Source) {
	var wg sync.WaitGroup
	for _, s := range sources {
		wg.Add(1)
		go func(s Source) {
			defer wg.Done()
			delay := p.opts.RetryMin
			for ctx.Err() == nil {
				err := s.Run(ctx, p)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					p.log.Error("telemetry source failed; restarting", "source", s.Name(), "err", err, "in", delay)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
				delay = min(2*delay, p.opts.RetryMax)
			}
		}(s)
	}
	wg.Wait()
}

// dropLogEvery is how often a full disk buffer is logged per table and kind. While the sink is
// down for days, the buffer drops a batch every few seconds; the metrics count every row.
const dropLogEvery = time.Minute

// dropLog rate-limits the "disk buffer full" warnings: the first is logged at once, later ones
// at most every dropLogEvery, with the rows and events since the last line.
type dropLog struct {
	mu   sync.Mutex
	last map[string]time.Time
	rows map[string]int
	n    map[string]int
}

// add records rows lost; when a line is due it returns the rows and events since the last one.
func (d *dropLog) add(kind, table string, rows int, now time.Time) (int, int, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.last == nil {
		d.last, d.rows, d.n = map[string]time.Time{}, map[string]int{}, map[string]int{}
	}
	k := kind + "/" + table
	d.rows[k] += rows
	d.n[k]++
	if at, ok := d.last[k]; ok && now.Sub(at) < dropLogEvery {
		return 0, 0, false
	}
	r, n := d.rows[k], d.n[k]
	d.last[k], d.rows[k], d.n[k] = now, 0, 0
	return r, n, true
}
