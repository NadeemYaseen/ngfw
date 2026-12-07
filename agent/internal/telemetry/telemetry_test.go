package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

var quiet = slog.New(slog.DiscardHandler)

// fakeCH records inserts; status != 0 makes every insert fail with that code.
type fakeCH struct {
	mu      sync.Mutex
	inserts []insert
	status  int
	queries []string
	auth    []string
	// beforeReply runs after an insert is stored and before the reply (with mu held).
	beforeReply func()
}

type insert struct {
	table string
	lines []string
}

func (f *fakeCH) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			_, _ = w.Write([]byte("Ok.\n"))
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.status != 0 {
			http.Error(w, "Code: 999. DB::Exception: simulated", f.status)
			return
		}
		q := r.URL.Query().Get("query")
		f.queries = append(f.queries, q)
		f.auth = append(f.auth, r.Header.Get("X-ClickHouse-User")+":"+r.Header.Get("X-ClickHouse-Key"))
		var body io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			body = gz
		}
		b, _ := io.ReadAll(body)
		table := strings.TrimPrefix(strings.Fields(q)[2], "gencore.")
		f.inserts = append(f.inserts, insert{table: table, lines: strings.Split(strings.TrimRight(string(b), "\n"), "\n")})
		if f.beforeReply != nil {
			f.beforeReply()
		}
		_, _ = w.Write([]byte("\n"))
	})
}

func (f *fakeCH) setStatus(s int) { f.mu.Lock(); f.status = s; f.mu.Unlock() }

func (f *fakeCH) rows(table string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, i := range f.inserts {
		if i.table == table {
			out = append(out, i.lines...)
		}
	}
	return out
}

type row struct {
	TS    string `json:"ts"`
	Dev   string `json:"device_id"`
	Value int    `json:"value"`
}

type env struct {
	ch   *fakeCH
	srv  *httptest.Server
	sink *ClickHouseHTTP
	dir  string
	now  time.Time
	reg  *prometheus.Registry
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ch := &fakeCH{}
	srv := httptest.NewServer(ch.handler())
	t.Cleanup(srv.Close)
	sink, err := NewClickHouseHTTP(ClickHouseConfig{URL: srv.URL, Username: "agent", Password: "pw", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return &env{ch: ch, srv: srv, sink: sink, dir: filepath.Join(t.TempDir(), "telemetry"), now: time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC), reg: prometheus.NewRegistry()}
}

func (e *env) pipeline(t *testing.T, dir string, quota int64) *Pipeline {
	t.Helper()
	p, err := New(Options{Sink: e.sink, Dir: dir, DiskQuota: quota, DeviceID: "dev-1", Logger: quiet, Registerer: prometheus.NewRegistry(),
		Now: func() time.Time { return e.now }, RetryMin: 100 * time.Millisecond, RetryMax: time.Second, WriteTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func counter(t *testing.T, p *Pipeline, table, outcome string) float64 {
	t.Helper()
	return testutil.ToFloat64(p.mRows.WithLabelValues(table, outcome))
}

func TestSinkInsertsGzipJSONEachRow(t *testing.T) {
	e := newEnv(t)
	err := e.sink.Write(context.Background(), "flows", []byte("{\"a\":1}\n{\"a\":2}\n"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.ch.rows("flows"); len(got) != 2 || got[1] != `{"a":2}` {
		t.Fatalf("rows = %v", got)
	}
	if !strings.HasPrefix(e.ch.queries[0], "INSERT INTO gencore.flows FORMAT JSONEachRow") || e.ch.auth[0] != "agent:pw" {
		t.Fatalf("query/auth = %q %q", e.ch.queries[0], e.ch.auth[0])
	}
	if err := e.sink.Write(context.Background(), "bad table", nil, 1); err == nil {
		t.Fatal("bad table accepted")
	}
	if err := e.sink.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.ch.setStatus(400)
	err = e.sink.Write(context.Background(), "flows", []byte("{}\n"), 1)
	if err == nil || retryable(err) {
		t.Fatalf("4xx must be non-retryable: %v", err)
	}
	e.ch.setStatus(503)
	err = e.sink.Write(context.Background(), "flows", []byte("{}\n"), 1)
	if err == nil || !retryable(err) {
		t.Fatalf("5xx must be retryable: %v", err)
	}
	if _, err := NewClickHouseHTTP(ClickHouseConfig{URL: "ftp://x"}); err == nil {
		t.Fatal("bad url accepted")
	}
}

func TestBatchingByRowsAndFlush(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, "", 0)
	tbl, err := p.Table("flows", Policy{MaxRows: 3, FlushEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Table("bad-name", Policy{}); err == nil {
		t.Fatal("bad table name accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Run(ctx); close(done) }()
	for i := 1; i <= 7; i++ {
		if err := tbl.Push(row{TS: "2026-11-15T10:00:00Z", Dev: "dev-1", Value: i}); err != nil {
			t.Fatal(err)
		}
	}
	// MaxRows 3 with FlushEvery an hour: the size trigger must deliver rows without waiting.
	deadline := time.Now().Add(3 * time.Second)
	for len(e.ch.rows("flows")) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(e.ch.rows("flows")); n < 3 {
		t.Fatalf("size-triggered flush delivered %d rows", n)
	}
	cancel()
	<-done // drain flushes the remaining row
	rows := e.ch.rows("flows")
	if len(rows) != 7 || rows[6] != `{"ts":"2026-11-15T10:00:00Z","device_id":"dev-1","value":7}` {
		t.Fatalf("rows = %v", rows)
	}
	if counter(t, p, "flows", "flushed") != 7 || counter(t, p, "flows", "pushed") != 7 {
		t.Fatalf("metrics flushed=%v pushed=%v", counter(t, p, "flows", "flushed"), counter(t, p, "flows", "pushed"))
	}
	if err := tbl.Push(make(chan int)); err == nil {
		t.Fatal("unencodable row accepted")
	}
}

func TestSpillAndReplayInOrder(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, e.dir, 1<<20)
	tbl, _ := p.Table("ids_alerts", Policy{MaxRows: 100, DropNewest: false})
	ctx := context.Background()
	e.ch.setStatus(503)
	for i := 1; i <= 3; i++ {
		_ = tbl.Push(row{Value: i})
		p.Flush(ctx, "ids_alerts") // each flush fails and spills
		e.now = e.now.Add(time.Second)
	}
	st := p.Status()
	if st.SinkUp || st.DiskSegments != 3 || st.DiskBytes == 0 || st.LastError == "" {
		t.Fatalf("status = %+v", st)
	}
	if err := p.ReadyCheck(ctx); err != nil {
		t.Fatalf("buffering must keep the appliance ready: %v", err)
	}
	if counter(t, p, "ids_alerts", "spilled") != 3 {
		t.Fatal("spilled counter")
	}
	// Segment files exist on disk and survive a restart.
	files, _ := filepath.Glob(filepath.Join(e.dir, "ids_alerts", "*.jsonl"))
	if len(files) != 3 {
		t.Fatalf("segments on disk = %v", files)
	}
	p2 := e.pipeline(t, e.dir, 1<<20)
	if st := p2.Status(); st.DiskSegments != 3 {
		t.Fatalf("segments after reopen = %d", st.DiskSegments)
	}
	// Sink recovers: replay delivers oldest first, then new rows flow directly.
	e.ch.setStatus(0)
	e.now = e.now.Add(time.Minute)
	p2.Replay(ctx)
	rows := e.ch.rows("ids_alerts")
	if len(rows) != 3 || !strings.Contains(rows[0], `"value":1`) || !strings.Contains(rows[2], `"value":3`) {
		t.Fatalf("replayed rows = %v", rows)
	}
	if st := p2.Status(); !st.SinkUp || st.DiskSegments != 0 || st.DiskBytes != 0 {
		t.Fatalf("status after replay = %+v", st)
	}
	if counter(t, p2, "ids_alerts", "replayed") != 3 {
		t.Fatal("replayed counter")
	}
	if left, _ := filepath.Glob(filepath.Join(e.dir, "ids_alerts", "*.jsonl")); len(left) != 0 {
		t.Fatalf("segments left: %v", left)
	}
}

func TestQuotaPolicies(t *testing.T) {
	e := newEnv(t)
	// Quota fits roughly two batches of one row each.
	line := `{"ts":"2026-11-15T10:00:00Z","device_id":"dev-1","value":1}` + "\n"
	quota := int64(2*len(line) + 10)
	p := e.pipeline(t, e.dir, quota)
	flows, _ := p.Table("flows", Policy{MaxRows: 100, DropNewest: true})
	alerts, _ := p.Table("ids_alerts", Policy{MaxRows: 100, DropNewest: false})
	ctx := context.Background()
	e.ch.setStatus(503)
	for i := 0; i < 4; i++ {
		_ = flows.Push(row{TS: "2026-11-15T10:00:00Z", Dev: "dev-1", Value: 1})
		p.Flush(ctx, "flows")
	}
	if st := p.Status(); st.DiskSegments != 2 || flows.Dropped() != 2 || counter(t, p, "flows", "dropped") != 2 {
		t.Fatalf("drop-newest: %+v dropped=%d", st, flows.Dropped())
	}
	if err := p.ReadyCheck(ctx); err == nil {
		t.Fatal("full buffer with a down sink must fail readiness")
	}
	// Evict-oldest table pushes the flow segments out.
	for i := 0; i < 2; i++ {
		_ = alerts.Push(row{TS: "2026-11-15T10:00:00Z", Dev: "dev-1", Value: 9})
		p.Flush(ctx, "ids_alerts")
	}
	st := p.Status()
	if st.DiskSegments != 2 || counter(t, p, "flows", "dropped") != 4 || flows.Dropped() != 4 || alerts.Dropped() != 0 {
		t.Fatalf("evict-oldest: %+v flowsDropped=%v", st, counter(t, p, "flows", "dropped"))
	}
	e.ch.setStatus(0)
	e.now = e.now.Add(time.Minute)
	p.Replay(ctx)
	if got := e.ch.rows("ids_alerts"); len(got) != 2 || len(e.ch.rows("flows")) != 0 {
		t.Fatalf("after replay: alerts=%d flows=%d", len(got), len(e.ch.rows("flows")))
	}
}

func TestMemoryLimitWithoutSpill(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, "", 0)
	tbl, _ := p.Table("flows", Policy{MaxRows: 1000, MemoryLimitRows: 10})
	e.ch.setStatus(503)
	ctx := context.Background()
	for i := 0; i < 25; i++ {
		_ = tbl.Push(row{Value: i})
	}
	if tbl.Pending() > 10 || tbl.Dropped() == 0 {
		t.Fatalf("pending=%d dropped=%d", tbl.Pending(), tbl.Dropped())
	}
	p.Flush(ctx, "flows") // fails, requeues within the limit
	if tbl.Pending() == 0 || tbl.Pending() > 10 {
		t.Fatalf("after failed flush pending=%d", tbl.Pending())
	}
	if err := p.ReadyCheck(ctx); err == nil {
		t.Fatal("down sink without spill must fail readiness")
	}
	e.ch.setStatus(0)
	e.now = e.now.Add(time.Minute)
	p.Flush(ctx, "flows")
	if tbl.Pending() != 0 || len(e.ch.rows("flows")) == 0 {
		t.Fatalf("recovery: pending=%d rows=%d", tbl.Pending(), len(e.ch.rows("flows")))
	}
	if err := p.ReadyCheck(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestNonRetryableBatchIsDiscarded(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, e.dir, 1<<20)
	tbl, _ := p.Table("flows", Policy{MaxRows: 100})
	e.ch.setStatus(400)
	_ = tbl.Push(row{Value: 1})
	p.Flush(context.Background(), "flows")
	if st := p.Status(); !st.SinkUp || st.DiskSegments != 0 || counter(t, p, "flows", "dropped") != 1 {
		t.Fatalf("status = %+v dropped=%v", st, counter(t, p, "flows", "dropped"))
	}
}

func TestBackoffGrowsAndSkipsWrites(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, e.dir, 1<<20)
	tbl, _ := p.Table("flows", Policy{MaxRows: 100})
	ctx := context.Background()
	e.ch.setStatus(503)
	_ = tbl.Push(row{Value: 1})
	p.Flush(ctx, "flows") // first failure: sink marked down, nextTry = now + RetryMin
	first := p.Status().NextRetryUnix
	if first == 0 {
		t.Fatal("no retry scheduled")
	}
	// Inside the window: flushes go straight to disk without touching the sink.
	before := len(e.ch.queries)
	_ = tbl.Push(row{Value: 2})
	p.Flush(ctx, "flows")
	if len(e.ch.queries) != before || p.Status().DiskSegments != 2 {
		t.Fatalf("write attempted inside backoff window: segments=%d", p.Status().DiskSegments)
	}
	// After the window a probe happens and fails again, doubling the backoff.
	e.now = e.now.Add(200 * time.Millisecond)
	p.Replay(ctx)
	if p.Status().NextRetryUnix-e.now.Unix() < 0 || time.Duration(p.backoff.Load()) != 200*time.Millisecond {
		t.Fatalf("backoff = %v", time.Duration(p.backoff.Load()))
	}
}

type fakeCounters struct{ err error }

func (f fakeCounters) InterfaceCounters(context.Context) ([]vppconn.InterfaceCounter, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []vppconn.InterfaceCounter{{Name: "eth0", RxBytes: 100, TxBytes: 50, Drops: 1}}, nil
}

func TestHealthSource(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, "", 0)
	src := &HealthSource{Counters: fakeCounters{}, Interval: time.Hour, Now: func() time.Time { return e.now }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.RunSources(ctx, src); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tbl := p.table("device_health"); tbl != nil && tbl.Pending() >= 10 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	p.Flush(context.Background(), "device_health")
	rows := e.ch.rows("device_health")
	joined := strings.Join(rows, "\n")
	for _, want := range []string{`"metric":"if.rx_bytes"`, `"labels":{"if":"eth0"}`, `"value":100`, `"metric":"agent.goroutines"`, `"metric":"vpp.stats_available"`, `"device_id":"dev-1"`, `"ts":"2026-11-15T10:00:00Z"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in %s", want, joined)
		}
	}
	// VPP absent: counters error → stats_available 0 and no interface rows.
	p2 := e.pipeline(t, "", 0)
	tbl, _ := p2.Table("device_health", Policy{})
	(&HealthSource{Counters: fakeCounters{err: errors.New("down")}}).sample(context.Background(), tbl, "dev-1", e.now)
	data, n := tbl.take()
	if n != 3 || !strings.Contains(string(data), `"metric":"vpp.stats_available","labels":{},"value":0`) {
		t.Fatalf("absent vpp sample: n=%d %s", n, data)
	}
}

func TestDiskBufferRecoversAndIgnoresJunk(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "flows"), 0o750)
	_ = os.WriteFile(filepath.Join(dir, "flows", "00000000000000000005-2.jsonl"), []byte("{}\n{}\n"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "flows", "00000000000000000001-1.jsonl"), []byte("{}\n"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "flows", "junk.txt"), []byte("x"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "flows", "00000000000000000003-1.jsonl.tmp"), []byte("x"), 0o640)
	b, err := openDiskBuffer(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if bytes, segs := b.stats(); segs != 2 || bytes != 9 {
		t.Fatalf("stats = %d %d", bytes, segs)
	}
	seg, _ := b.oldest()
	if seg.seq != 1 || seg.count != 1 {
		t.Fatalf("oldest = %+v", seg)
	}
	if _, err := b.append("flows", bytes.Repeat([]byte("x"), 2<<20), 1, false); !errors.Is(err, ErrQuota) {
		t.Fatalf("oversized batch: %v", err)
	}
}

// TestShutdownDuringWrite: stopping the pipeline while a write is in flight neither loses nor
// repeats the batch (the drain re-sent a batch whose write the shutdown had cancelled).
func TestShutdownDuringWrite(t *testing.T) {
	e := newEnv(t)
	p := e.pipeline(t, "", 0)
	tbl, err := p.Table("flows", Policy{MaxRows: 2, FlushEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	stored := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	e.ch.beforeReply = func() { // set before Run: no write is in flight yet
		once.Do(func() {
			close(stored)
			<-release
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Run(ctx); close(done) }()
	for i := 1; i <= 2; i++ {
		if err := tbl.Push(row{TS: "2026-11-15T10:00:00Z", Dev: "dev-1", Value: i}); err != nil {
			t.Fatal(err)
		}
	}
	<-stored // the sink has the batch; its reply is held back
	cancel()
	time.Sleep(50 * time.Millisecond) // the shutdown has reached the pipeline
	close(release)
	<-done
	if rows := e.ch.rows("flows"); len(rows) != 2 {
		t.Fatalf("rows = %v", rows)
	}
}

// A full disk buffer is logged once a minute per table and kind, with what was lost meanwhile.
func TestDropLogRateLimit(t *testing.T) {
	var d dropLog
	t0 := time.Unix(1000, 0)
	if r, n, ok := d.add("dropped", "flows", 10, t0); !ok || r != 10 || n != 1 {
		t.Fatalf("first: %d %d %t", r, n, ok)
	}
	for i := 1; i <= 19; i++ {
		if _, _, ok := d.add("dropped", "flows", 5, t0.Add(time.Duration(i)*3*time.Second)); ok {
			t.Fatalf("logged again after %d s", i*3)
		}
	}
	if _, _, ok := d.add("evicted", "flows", 7, t0.Add(10*time.Second)); !ok {
		t.Fatal("another kind has its own limit")
	}
	if r, n, ok := d.add("dropped", "flows", 5, t0.Add(time.Minute)); !ok || r != 100 || n != 20 {
		t.Fatalf("after a minute: %d %d %t", r, n, ok)
	}
}
