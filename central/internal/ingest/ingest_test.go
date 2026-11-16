package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

const dev = "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"

func TestStamp(t *testing.T) {
	out, n, err := Stamp(strings.NewReader(`{"ts":"2026-11-16 12:00:00","bytes":1}`+"\n\n"+`{"device_id":"`+dev+`","x":2}`), dev)
	if err != nil || n != 2 || bytes.Count(out, []byte(`"device_id":"`+dev+`"`)) != 2 {
		t.Fatalf("%d %v\n%s", n, err, out)
	}
	if _, _, err := Stamp(strings.NewReader(`{"device_id":"someone-else"}`), dev); !errors.Is(err, ErrIdentity) {
		t.Fatalf("foreign device: %v", err)
	}
	if _, _, err := Stamp(strings.NewReader(`[1,2]`), dev); !errors.Is(err, ErrRows) {
		t.Fatalf("non-object: %v", err)
	}
	if _, _, err := Stamp(strings.NewReader(`{"a":"`+strings.Repeat("x", MaxRow)+`"}`), dev); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("huge row: %v", err)
	}
}

func TestIngestForwardsAndMapsErrors(t *testing.T) {
	var mu sync.Mutex
	var got []string
	status := http.StatusOK
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, _ := gzip.NewReader(r.Body)
		b, _ := io.ReadAll(zr)
		mu.Lock()
		got = append(got, r.URL.Query().Get("query")+"|"+r.Header.Get("X-ClickHouse-User")+"|"+string(b))
		st := status
		mu.Unlock()
		w.WriteHeader(st)
	}))
	defer ch.Close()
	g, err := New(Config{URL: ch.URL, Username: "ingest", Password: "pw", Registerer: prometheus.NewRegistry()})
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"bytes":10}` + "\n"))
	_ = zw.Close()
	n, err := g.Ingest(context.Background(), dev, "flows", &gz, true)
	if err != nil || n != 1 || len(got) != 1 || !strings.Contains(got[0], "INSERT INTO gencore.flows FORMAT JSONEachRow|ingest|") || !strings.Contains(got[0], dev) {
		t.Fatalf("forward: %d %v %v", n, err, got)
	}
	if _, err := g.Ingest(context.Background(), dev, "sessions", strings.NewReader("{}"), false); !errors.Is(err, ErrTable) {
		t.Fatalf("derived table: %v", err)
	}
	status = http.StatusServiceUnavailable
	if _, err := g.Ingest(context.Background(), dev, "flows", strings.NewReader(`{"a":1}`), false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("5xx: %v", err)
	}
	status = http.StatusBadRequest
	if _, err := g.Ingest(context.Background(), dev, "flows", strings.NewReader(`{"a":1}`), false); !errors.Is(err, ErrRejected) {
		t.Fatalf("4xx: %v", err)
	}
	// In-flight cap per device.
	g.acquire(dev)
	g.acquire(dev)
	if _, err := g.Ingest(context.Background(), dev, "flows", strings.NewReader(`{"a":1}`), false); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy: %v", err)
	}
	g.release(dev)
	g.release(dev)
	if _, err := New(Config{URL: "ftp://x"}); err == nil {
		t.Fatal("bad url accepted")
	}
}
