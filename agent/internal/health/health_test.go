package health

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func newTestServer(t *testing.T) (*Server, *Registry) {
	t.Helper()
	reg := NewRegistry()
	log := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	s := New("127.0.0.1:0", log, reg, nil, WithCheckTimeout(200*time.Millisecond))
	return s, reg
}

func get(t *testing.T, h http.Handler, path string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
	var body map[string]any
	if strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("bad json: %v: %s", err, rr.Body.String())
		}
	}
	return rr, body
}

func TestHealthzAndVersion(t *testing.T) {
	s, _ := newTestServer(t)
	rr, body := get(t, s.Handler(), "/healthz")
	if rr.Code != 200 || body["status"] != "ok" {
		t.Fatalf("healthz: %d %v", rr.Code, body)
	}
	rr, body = get(t, s.Handler(), "/version")
	if rr.Code != 200 || body["version"] == nil {
		t.Fatalf("version: %d %v", rr.Code, body)
	}
	rr, _ = get(t, s.Handler(), "/nope")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", rr.Code)
	}
}

func TestReadyzAggregatesChecks(t *testing.T) {
	s, reg := newTestServer(t)
	rr, body := get(t, s.Handler(), "/readyz")
	if rr.Code != 200 || body["status"] != "ready" {
		t.Fatalf("no checks should be ready: %d %v", rr.Code, body)
	}
	reg.Register("vpp", func(context.Context) error { return nil })
	rr, body = get(t, s.Handler(), "/readyz")
	if rr.Code != 200 || body["status"] != "ready" {
		t.Fatalf("expected ready: %d %v", rr.Code, body)
	}
	reg.Register("clickhouse", func(context.Context) error { return errors.New("connection refused") })
	rr, body = get(t, s.Handler(), "/readyz")
	if rr.Code != http.StatusServiceUnavailable || body["status"] != "not_ready" {
		t.Fatalf("expected 503: %d %v", rr.Code, body)
	}
	checks := body["checks"].([]any)
	if len(checks) != 2 {
		t.Fatalf("want 2 checks, got %v", checks)
	}
	first := checks[0].(map[string]any) // sorted by name: clickhouse first
	if first["name"] != "clickhouse" || first["ok"] != false || !strings.Contains(first["error"].(string), "refused") {
		t.Fatalf("unexpected check result: %v", first)
	}
	// Re-registering replaces the check.
	reg.Register("clickhouse", func(context.Context) error { return nil })
	rr, _ = get(t, s.Handler(), "/readyz")
	if rr.Code != 200 {
		t.Fatalf("expected ready after fix: %d", rr.Code)
	}
}

func TestReadyzCheckTimeout(t *testing.T) {
	s, reg := newTestServer(t)
	reg.Register("slow", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return nil
		}
	})
	start := time.Now()
	rr, _ := get(t, s.Handler(), "/readyz")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rr.Code)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("check timeout not enforced")
	}
}

func TestMetricsExposed(t *testing.T) {
	reg := NewRegistry()
	prom := prometheus.NewRegistry()
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_test_gauge", Help: "t"})
	prom.MustRegister(g)
	g.Set(7)
	s := New("127.0.0.1:0", slog.Default(), reg, prom)
	if s.Prometheus() != prom {
		t.Fatal("Prometheus() should return the injected registry")
	}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "gencore_test_gauge 7") {
		t.Fatalf("metrics: %d %s", rr.Code, rr.Body.String())
	}
}

func TestServeAndShutdown(t *testing.T) {
	s, _ := newTestServer(t)
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	resp, err := http.Get("http://" + s.Addr() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestListenErrorSurfaces(t *testing.T) {
	s := New("256.256.256.256:1", slog.Default(), NewRegistry(), nil)
	if err := s.Listen(); err == nil {
		t.Fatal("expected bind error")
	}
}
