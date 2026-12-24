package vppconn

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.fd.io/govpp/adapter"
	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/binapi/memclnt"
	"go.fd.io/govpp/codec"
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

// pingAdapter is a govpp adapter that connects and answers health probes (control_ping) until
// silent is set, as a VPP whose main thread is busy with a long request.
type pingAdapter struct {
	connects *atomic.Int64
	silent   *atomic.Bool
	cb       atomic.Pointer[adapter.MsgCallback]
}

const (
	pingID      = 10
	pingReplyID = 11
)

func (a *pingAdapter) Connect() error    { a.connects.Add(1); return nil }
func (a *pingAdapter) Disconnect() error { return nil }
func (a *pingAdapter) GetMsgID(name, _ string) (uint16, error) {
	switch name {
	case "control_ping":
		return pingID, nil
	case "control_ping_reply":
		return pingReplyID, nil
	}
	return 100, nil
}
func (a *pingAdapter) SetMsgCallback(cb adapter.MsgCallback) { a.cb.Store(&cb) }
func (a *pingAdapter) WaitReady() error                      { return nil }
func (a *pingAdapter) SendMsg(ctx uint32, data []byte) error {
	if a.silent.Load() || binary.BigEndian.Uint16(data) != pingID {
		return nil
	}
	reply, err := codec.EncodeMsg(&memclnt.ControlPingReply{}, pingReplyID)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint32(reply[2:6], ctx)
	if cb := a.cb.Load(); cb != nil {
		go (*cb)(pingReplyID, reply)
	}
	return nil
}

// A VPP that stops answering is dropped and connected afresh by the manager (govpp's own
// reconnect can wait for ever on the stalled exchange).
func TestManagerReconnectsWhenVPPStopsResponding(t *testing.T) {
	saved := [3]any{core.HealthCheckProbeInterval, core.HealthCheckReplyTimeout, core.HealthCheckThreshold}
	core.HealthCheckProbeInterval, core.HealthCheckReplyTimeout, core.HealthCheckThreshold = 20*time.Millisecond, 20*time.Millisecond, 1
	t.Cleanup(func() {
		core.HealthCheckProbeInterval = saved[0].(time.Duration)
		core.HealthCheckReplyTimeout = saved[1].(time.Duration)
		core.HealthCheckThreshold = saved[2].(int)
	})
	var connects atomic.Int64
	var silent atomic.Bool
	m := New(Options{
		Socket:       filepath.Join(t.TempDir(), "api.sock"),
		ReconnectMin: 5 * time.Millisecond,
		ReconnectMax: 20 * time.Millisecond,
		Logger:       slog.New(slog.NewTextHandler(discard{}, nil)),
		NewAdapter:   func(string) adapter.VppAPI { return &pingAdapter{connects: &connects, silent: &silent} },
	})
	var statesMu sync.Mutex
	var states []string
	m.OnState(func(s State) { statesMu.Lock(); states = append(states, s.String()); statesMu.Unlock() })
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { _ = m.Run(ctx); close(stopped) }()
	// Runs before the health-check settings are restored (cleanups run last-in first-out): no
	// govpp goroutine may read them while they change.
	t.Cleanup(func() {
		cancel()
		<-stopped
		time.Sleep(100 * time.Millisecond)
	})
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if cond() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	waitFor("first connection", m.IsConnected)
	first, _ := m.Conn()
	silent.Store(true)
	waitFor("the connection to be dropped", func() bool { return !m.IsConnected() })
	silent.Store(false)
	waitFor("a new connection", m.IsConnected)
	second, _ := m.Conn()
	if second == first {
		t.Fatal("the manager kept the connection that stopped responding")
	}
	if connects.Load() < 2 {
		t.Fatalf("Connect called %d times, want a fresh connect", connects.Load())
	}
	// Every change reached the observer, however short the outage (vpp.state events, QA-05).
	statesMu.Lock()
	got := strings.Join(states, " ")
	statesMu.Unlock()
	if !strings.HasPrefix(got, "connected disconnected connected") {
		t.Fatalf("observed states %q, want connected disconnected connected", got)
	}
}
