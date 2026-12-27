package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
)

// fakeCH records inserts by table; down makes it answer 503, reject answers 400 for rows
// containing the marker.
type fakeCH struct {
	mu     sync.Mutex
	rows   map[string][]string
	tokens []string
	down   bool
	reject string
}

func (f *fakeCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, "gzip", http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(zr)
	if f.reject != "" && bytes.Contains(body, []byte(f.reject)) {
		http.Error(w, "Code: 27. Cannot parse input", http.StatusBadRequest)
		return
	}
	q := r.URL.Query().Get("query")
	table := strings.TrimPrefix(strings.Fields(q)[2], "gencore.")
	f.rows[table] = append(f.rows[table], strings.Split(strings.TrimSpace(string(body)), "\n")...)
	f.tokens = append(f.tokens, r.URL.Query().Get("insert_deduplication_token"))
}

func (f *fakeCH) count(table string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rows[table])
}

func jetStreamServer(t *testing.T) *server.Server {
	t.Helper()
	ns, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats-server not ready")
	}
	t.Cleanup(ns.Shutdown)
	return ns
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func flowRows(device string, from, n int, extra string) string {
	var b strings.Builder
	for i := from; i < from+n; i++ {
		fmt.Fprintf(&b, `{"device_id":%q,"bytes":%d%s}`+"\n", device, i, extra)
	}
	return b.String()
}

// ADR-0164: batches are stored in JetStream, survive a ClickHouse outage, are joined into
// larger inserts, are kept once when a device retries, and a rejected batch is removed
// without losing its neighbours.
func TestBuffer(t *testing.T) {
	ns := jetStreamServer(t)
	ch := &fakeCH{rows: map[string][]string{}}
	srv := httptest.NewServer(ch)
	defer srv.Close()
	g, err := New(Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.EnableBuffer(ctx, BufferConfig{URL: ns.ClientURL(), BatchWait: 200 * time.Millisecond, Logger: testLogger(t)}); err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// ClickHouse is down: devices are still answered, nothing is lost.
	ch.mu.Lock()
	ch.down = true
	ch.mu.Unlock()
	const dev = "6f1c2a3e-1b2c-4d5e-8f90-000000000001"
	for i := range 5 {
		if n, err := g.Ingest(ctx, dev, "flows", strings.NewReader(flowRows(dev, i*10, 10, "")), false); err != nil || n != 10 {
			t.Fatalf("batch %d: %d %v", i, n, err)
		}
	}
	// A retried batch (same rows) is stored once.
	if _, err := g.Ingest(ctx, dev, "flows", strings.NewReader(flowRows(dev, 0, 10, "")), false); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.BufferPending(ctx); p != 5 {
		t.Fatalf("pending %d, want 5", p)
	}
	go g.RunWriter(ctx)
	go g.RunWriter(ctx) // a second replica
	time.Sleep(500 * time.Millisecond)
	if ch.count("flows") != 0 {
		t.Fatal("written while ClickHouse is down")
	}
	ch.mu.Lock()
	ch.down = false
	ch.mu.Unlock()
	waitFor(t, "the buffered rows", func() bool { return ch.count("flows") == 50 })
	waitFor(t, "an empty buffer", func() bool { p, _ := g.BufferPending(ctx); return p == 0 })
	ch.mu.Lock()
	for _, tok := range ch.tokens {
		if len(tok) != 32 {
			t.Errorf("insert without a deduplication token: %q", tok)
		}
	}
	ch.mu.Unlock()

	// A batch ClickHouse rejects is removed; the batches fetched with it are written.
	ch.mu.Lock()
	ch.reject = "poison"
	ch.mu.Unlock()
	_, _ = g.Ingest(ctx, dev, "dns_events", strings.NewReader(flowRows(dev, 0, 3, "")), false)
	_, _ = g.Ingest(ctx, dev, "dns_events", strings.NewReader(flowRows(dev, 3, 2, `,"x":"poison"`)), false)
	_, _ = g.Ingest(ctx, dev, "dns_events", strings.NewReader(flowRows(dev, 5, 3, "")), false)
	waitFor(t, "the good dns rows", func() bool { return ch.count("dns_events") == 6 })
	waitFor(t, "an empty buffer", func() bool { p, _ := g.BufferPending(ctx); return p == 0 })

	// Identity is still checked before anything is stored.
	if _, err := g.Ingest(ctx, dev, "flows", strings.NewReader(flowRows("other", 0, 1, "")), false); err == nil {
		t.Fatal("row naming another device buffered")
	}
}

// A batch larger than a NATS message is split at row boundaries.
func TestBufferChunks(t *testing.T) {
	ns := jetStreamServer(t)
	ch := &fakeCH{rows: map[string][]string{}}
	srv := httptest.NewServer(ch)
	defer srv.Close()
	g, _ := New(Config{URL: srv.URL})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.EnableBuffer(ctx, BufferConfig{URL: ns.ClientURL(), BatchWait: 200 * time.Millisecond, Logger: testLogger(t)}); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.buf.maxPayload = 4096 // a small server limit
	const dev = "6f1c2a3e-1b2c-4d5e-8f90-000000000002"
	// Rows that do not compress well.
	var b strings.Builder
	for i := range 400 {
		fmt.Fprintf(&b, `{"device_id":%q,"k":"%x"}`+"\n", dev, time.Now().UnixNano()*int64(i+7919)*2654435761)
	}
	if _, err := g.Ingest(ctx, dev, "flows", strings.NewReader(b.String()), false); err != nil {
		t.Fatal(err)
	}
	if p, _ := g.BufferPending(ctx); p < 2 {
		t.Fatalf("one message for a batch above the payload limit (%d)", p)
	}
	go g.RunWriter(ctx)
	waitFor(t, "all rows", func() bool { return ch.count("flows") == 400 })
}

func testLogger(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}
