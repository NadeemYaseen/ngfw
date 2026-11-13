package vppconn

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.fd.io/govpp/adapter"
	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"
)

func TestBackoffBounds(t *testing.T) {
	min, max := 100*time.Millisecond, 2*time.Second
	prev := time.Duration(0)
	for attempt := 0; attempt < 12; attempt++ {
		for _, rnd := range []float64{0, 0.5, 0.999} {
			d := Backoff(attempt, min, max, rnd)
			if d < time.Duration(float64(min)*0.8) {
				t.Fatalf("attempt %d rnd %v: %v below jittered min", attempt, rnd, d)
			}
			if d > time.Duration(float64(max)*1.2) {
				t.Fatalf("attempt %d rnd %v: %v above jittered max", attempt, rnd, d)
			}
		}
		mid := Backoff(attempt, min, max, 0.5)
		if mid < prev && mid < max {
			t.Fatalf("attempt %d: %v not monotonic before cap (prev %v)", attempt, mid, prev)
		}
		prev = mid
	}
	// Doubling: attempt 3 at neutral jitter is 8x min.
	if got := Backoff(3, min, max, 0.5); got != 800*time.Millisecond {
		t.Fatalf("attempt 3 = %v, want 800ms", got)
	}
	// Cap applies.
	if got := Backoff(20, min, max, 0.5); got != max {
		t.Fatalf("capped = %v, want %v", got, max)
	}
	// Degenerate inputs do not panic and stay sane.
	if got := Backoff(-5, 0, 0, 0.5); got <= 0 {
		t.Fatalf("degenerate input returned %v", got)
	}
}

// failingAdapter is a govpp adapter whose Connect always fails immediately. The real socketclient
// waits up to MaxWaitReady (3 s) for the socket file before each attempt, which is far too slow for
// unit tests of the retry loop.
type failingAdapter struct{ attempts *atomic.Int64 }

func (f failingAdapter) Connect() error {
	f.attempts.Add(1)
	return errors.New("fake: vpp absent")
}
func (failingAdapter) Disconnect() error                       { return nil }
func (failingAdapter) GetMsgID(string, string) (uint16, error) { return 0, errors.New("fake") }
func (failingAdapter) SendMsg(uint32, []byte) error            { return errors.New("fake") }
func (failingAdapter) SetMsgCallback(adapter.MsgCallback)      {}
func (failingAdapter) WaitReady() error                        { return nil }

func TestManagerKeepsRetryingWithoutVPP(t *testing.T) {
	reg := prometheus.NewRegistry()
	var attempts atomic.Int64
	m := New(Options{
		Socket:       filepath.Join(t.TempDir(), "missing-api.sock"),
		ReconnectMin: 5 * time.Millisecond,
		ReconnectMax: 20 * time.Millisecond,
		Logger:       slog.New(slog.NewTextHandler(discard{}, nil)),
		Registerer:   reg,
		NewAdapter:   func(string) adapter.VppAPI { return failingAdapter{attempts: &attempts} },
	})
	var hookRan atomic.Bool
	m.OnConnect(func(context.Context, *core.Connection) { hookRan.Store(true) })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancellation")
	}
	if m.State() != Disconnected || m.IsConnected() {
		t.Fatalf("state = %v, want disconnected", m.State())
	}
	if _, err := m.Conn(); err != ErrNotConnected {
		t.Fatalf("Conn error = %v, want ErrNotConnected", err)
	}
	if err := m.ReadyCheck(context.Background()); err == nil {
		t.Fatal("ReadyCheck should fail while disconnected")
	}
	if got := testutil.ToFloat64(m.failures); got < 2 {
		t.Fatalf("expected several failed attempts, got %v", got)
	}
	if got := attempts.Load(); got < 4 {
		t.Fatalf("adapter Connect called %d times, want >= 4", got)
	}
	if got := testutil.ToFloat64(m.connected); got != 0 {
		t.Fatalf("connected gauge = %v, want 0", got)
	}
	if got := testutil.ToFloat64(m.reconnects); got != 0 {
		t.Fatalf("reconnects = %v, want 0", got)
	}
	if hookRan.Load() {
		t.Fatal("OnConnect hook must not run without a connection")
	}
}

// TestManagerRealAdapterStopsOnCancel uses the real socketclient against a missing socket and only
// checks that shutdown is prompt (bounded by govpp's MaxWaitReady) and leaves a clean state.
func TestManagerRealAdapterStopsOnCancel(t *testing.T) {
	m := New(Options{
		Socket:       filepath.Join(t.TempDir(), "missing-api.sock"),
		ReconnectMin: 5 * time.Millisecond,
		ReconnectMax: 20 * time.Millisecond,
		Logger:       slog.New(slog.NewTextHandler(discard{}, nil)),
	})
	var hookRan atomic.Bool
	m.OnConnect(func(context.Context, *core.Connection) { hookRan.Store(true) })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(socketclient.MaxWaitReady + 5*time.Second):
		t.Fatal("Run did not return after context cancellation")
	}
	if m.IsConnected() || hookRan.Load() {
		t.Fatal("must not report connected or run hooks without VPP")
	}
}

func TestManagerDefaults(t *testing.T) {
	m := New(Options{})
	if m.opts.Socket == "" || m.opts.ReconnectMin <= 0 || m.opts.ReconnectMax < m.opts.ReconnectMin {
		t.Fatalf("defaults not applied: %+v", m.opts)
	}
	if m.State().String() != "disconnected" || Connected.String() != "connected" {
		t.Fatal("State.String mismatch")
	}
	if !m.LastChange().IsZero() {
		t.Fatal("LastChange should be zero before any transition")
	}
	// Metrics must be registrable twice on separate registries without panicking.
	New(Options{Registerer: prometheus.NewRegistry()})
}

func TestStatsWithoutVPP(t *testing.T) {
	s := NewStats(filepath.Join(t.TempDir(), "missing-stats.sock"))
	if _, err := s.InterfaceCounters(context.Background()); err == nil {
		t.Fatal("expected error when stats socket is missing")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.InterfaceCounters(ctx); err == nil {
		t.Fatal("expected context error")
	}
	s.Close() // must not panic when never connected
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
