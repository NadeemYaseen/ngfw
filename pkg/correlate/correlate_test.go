package correlate

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestArrayParam(t *testing.T) {
	if got := arrayParam(nil); got != "[]" {
		t.Fatalf("empty = %s", got)
	}
	if got := arrayParam([]string{"a", `it's`, `back\slash`}); got != `['a','it\'s','back\\slash']` {
		t.Fatalf("escaped = %s", got)
	}
}

type fakeCH struct {
	mu     sync.Mutex
	params []map[string]string
	bodies []string
	fail   bool
}

func (f *fakeCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	p := map[string]string{}
	for k, v := range r.URL.Query() {
		if strings.HasPrefix(k, "param_") {
			p[strings.TrimPrefix(k, "param_")] = v[0]
		}
	}
	f.mu.Lock()
	f.params = append(f.params, p)
	f.bodies = append(f.bodies, string(b))
	fail := f.fail
	f.mu.Unlock()
	if r.Method != http.MethodPost || fail {
		http.Error(w, "nope", 500)
	}
}

func TestTickParametersAndWatermark(t *testing.T) {
	ch := &fakeCH{}
	srv := httptest.NewServer(ch)
	defer srv.Close()
	state := filepath.Join(t.TempDir(), "correlate.json")
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	opts := Options{URL: srv.URL, DeviceID: "dev-1", StateFile: state, Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return now },
		Rules: func() map[string]string { return map[string]string{"r1": "it's a rule"} }}
	e, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ch.bodies) != 4 || !strings.Contains(ch.bodies[0], "closed = 0") || !strings.Contains(ch.bodies[1], "ingested_at >") ||
		!strings.Contains(ch.bodies[2], "FROM session_ends") || !strings.Contains(ch.bodies[3], "FROM capture_index") {
		t.Fatalf("statements = %d", len(ch.bodies))
	}
	close, merge, end, capt := ch.params[0], ch.params[1], ch.params[2], ch.params[3]
	v, _ := strconv.ParseInt(close["version"], 10, 64)
	v2, _ := strconv.ParseInt(merge["version"], 10, 64)
	v3, _ := strconv.ParseInt(end["version"], 10, 64)
	v4, _ := strconv.ParseInt(capt["version"], 10, 64)
	if v2 != v+1 || v3 != v+2 || v4 != v+3 || v <= 0 || v > 1<<32-1 || merge["device"] != "dev-1" || merge["rule_name"] != `['it\'s a rule']` {
		t.Fatalf("params = %v / %v", close, merge)
	}
	wantTo := now.Add(-30 * time.Second)
	if merge["to_ms"] != strconv.FormatInt(wantTo.UnixMilli(), 10) || !e.Watermark().Equal(wantTo) {
		t.Fatalf("window end = %s, watermark %v", merge["to_ms"], e.Watermark())
	}
	// The watermark survives a restart; a failed tick does not advance it.
	now = now.Add(time.Minute)
	e2, _ := New(opts)
	if !e2.Watermark().Equal(wantTo) {
		t.Fatalf("restored watermark = %v", e2.Watermark())
	}
	ch.fail = true
	if err := e2.Tick(context.Background()); err == nil {
		t.Fatal("tick against a failing server succeeded")
	}
	if !e2.Watermark().Equal(wantTo) {
		t.Fatal("failed tick advanced the watermark")
	}
	// After a long outage the window starts at the lookback, not at the stale watermark.
	ch.fail = false
	now = now.Add(48 * time.Hour)
	if err := e2.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	from, _ := strconv.ParseInt(ch.params[len(ch.params)-1]["from_ms"], 10, 64)
	if from != now.Add(-6*time.Hour).UnixMilli() {
		t.Fatalf("from after outage = %d", from)
	}
	if _, err := New(Options{URL: "nope"}); err == nil {
		t.Fatal("bad url accepted")
	}
}
