// Package vppconn maintains the gencore-agent connection to the VPP binary API.
//
// The Manager owns the lifecycle: it keeps trying to connect while VPP is absent, follows govpp's
// health-check events once connected, and reconnects with exponential backoff after a loss. Renderers
// register OnConnect hooks so they can re-synchronise desired state after every (re)connect, which is
// how the agent survives a VPP restart without operator intervention.
package vppconn

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"go.fd.io/govpp/adapter"
	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"
)

// State is the manager's view of the connection.
type State int

const (
	// Disconnected means no usable binary API connection exists.
	Disconnected State = iota
	// Connected means the binary API connection is established and healthy.
	Connected
)

func (s State) String() string {
	if s == Connected {
		return "connected"
	}
	return "disconnected"
}

// ErrNotConnected is returned by readiness checks and Conn-dependent calls when VPP is unavailable.
var ErrNotConnected = errors.New("vpp: not connected")

// Hook runs after every successful (re)connect. The context is cancelled when the connection is lost
// or the manager stops. Hooks run sequentially in registration order.
type Hook func(ctx context.Context, conn *core.Connection)

// AdapterFactory builds the govpp adapter for a socket path; overridable for tests.
type AdapterFactory func(socket string) adapter.VppAPI

// Options configures a Manager.
type Options struct {
	Socket       string
	ReconnectMin time.Duration
	ReconnectMax time.Duration
	Logger       *slog.Logger
	// Registerer receives the manager's metrics; nil disables registration.
	Registerer prometheus.Registerer
	// NewAdapter defaults to the govpp socketclient.
	NewAdapter AdapterFactory
}

// Manager supervises the VPP binary API connection.
type Manager struct {
	opts Options
	log  *slog.Logger

	state atomic.Int32
	conn  atomic.Pointer[core.Connection]

	hooksMu   sync.RWMutex
	hooks     []Hook
	observers []func(State)

	connected   prometheus.Gauge
	reconnects  prometheus.Counter
	failures    prometheus.Counter
	lastChange  atomic.Int64 // unix nanos
	connectEver atomic.Bool
}

func init() {
	// govpp logs every failed attempt at Warn via logrus; the manager reports state itself.
	core.SetLogLevel(logrus.ErrorLevel)
	// govpp declares VPP "not responding" after three health probes unanswered for 250 ms each.
	// VPP's main thread legitimately stops answering for seconds while it runs a heavy request
	// (enabling NAT allocates every worker's session table: 2.5 s measured on a 4-vCPU VM), so
	// those limits tear down a healthy connection in the middle of a commit. A VPP that exits
	// closes the socket, which is detected at once; these limits only catch a hung VPP: about
	// 15 s without an answer (probes every 2 s, each waiting 3 s, three in a row).
	core.HealthCheckProbeInterval = 2 * time.Second
	core.HealthCheckReplyTimeout = 3 * time.Second
	core.HealthCheckThreshold = 2
}

// disconnectTimeout bounds govpp's Disconnect: it waits for its socket reader, which a stalled
// exchange can keep busy; the manager then abandons that connection and makes a new one.
const disconnectTimeout = 5 * time.Second

// New creates a Manager. It does not connect until Run is called.
func New(opts Options) *Manager {
	if opts.Socket == "" {
		opts.Socket = socketclient.DefaultSocketName
	}
	if opts.ReconnectMin <= 0 {
		opts.ReconnectMin = 500 * time.Millisecond
	}
	if opts.ReconnectMax < opts.ReconnectMin {
		opts.ReconnectMax = opts.ReconnectMin
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.NewAdapter == nil {
		opts.NewAdapter = func(socket string) adapter.VppAPI { return socketclient.NewVppClient(socket) }
	}
	m := &Manager{opts: opts, log: opts.Logger.With("component", "vppconn", "socket", opts.Socket)}
	m.connected = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gencore_vpp_connected", Help: "1 when the agent has a healthy VPP binary API connection.",
	})
	m.reconnects = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "gencore_vpp_reconnects_total", Help: "Successful reconnects after an initial connection.",
	})
	m.failures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "gencore_vpp_connect_failures_total", Help: "Failed connection attempts to the VPP binary API.",
	})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(m.connected, m.reconnects, m.failures)
	}
	return m
}

// OnConnect registers a hook executed after each successful (re)connect. If the manager is already
// connected the hook is also run immediately.
func (m *Manager) OnConnect(h Hook) {
	m.hooksMu.Lock()
	m.hooks = append(m.hooks, h)
	m.hooksMu.Unlock()
	if c := m.conn.Load(); c != nil && m.State() == Connected {
		go h(context.Background(), c)
	}
}

// OnState registers a function called on every change of state, in order, from the manager's
// goroutine: it must not block. Unlike polling State, it sees a VPP restart that is over within
// a poll interval (QA-05 chaos test, 2026-12-24: VPP killed and restarted, the agent connected
// again 0.9 s later, and the 1 s poll published no vpp.state event).
func (m *Manager) OnState(f func(State)) {
	m.hooksMu.Lock()
	m.observers = append(m.observers, f)
	m.hooksMu.Unlock()
}

// State returns the current connection state.
func (m *Manager) State() State { return State(m.state.Load()) }

// IsConnected reports whether the binary API is usable.
func (m *Manager) IsConnected() bool { return m.State() == Connected }

// Conn returns the live connection or ErrNotConnected.
func (m *Manager) Conn() (*core.Connection, error) {
	if c := m.conn.Load(); c != nil && m.IsConnected() {
		return c, nil
	}
	return nil, ErrNotConnected
}

// ReadyCheck satisfies the health registry's CheckFunc signature.
func (m *Manager) ReadyCheck(context.Context) error {
	if m.IsConnected() {
		return nil
	}
	return ErrNotConnected
}

// LastChange is when the state last changed (zero if never).
func (m *Manager) LastChange() time.Time {
	n := m.lastChange.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

func (m *Manager) setState(s State) {
	if State(m.state.Swap(int32(s))) == s {
		return
	}
	m.lastChange.Store(time.Now().UnixNano())
	if s == Connected {
		m.connected.Set(1)
	} else {
		m.connected.Set(0)
	}
	m.hooksMu.RLock()
	obs := m.observers
	m.hooksMu.RUnlock()
	for _, f := range obs {
		f(s)
	}
}

// Run blocks, supervising the connection until ctx is cancelled. It never returns an error for VPP
// being unavailable; it only returns when the context ends.
func (m *Manager) Run(ctx context.Context) error {
	defer m.setState(Disconnected)
	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		// One govpp attempt per cycle (attempts=1 means one retry inside govpp); backoff is ours.
		conn, events, err := core.AsyncConnect(m.opts.NewAdapter(m.opts.Socket), 1, m.opts.ReconnectMin)
		if err != nil {
			m.failures.Inc()
			if !m.sleep(ctx, attempt) {
				return nil
			}
			attempt++
			continue
		}
		failed := m.follow(ctx, conn, events)
		m.conn.Store(nil)
		m.setState(Disconnected)
		m.disconnect(conn)
		if ctx.Err() != nil {
			return nil
		}
		if failed {
			m.failures.Inc()
		}
		if !m.sleep(ctx, attempt) {
			return nil
		}
		attempt++
		if m.connectEver.Load() {
			// Keep backoff short once VPP has been seen: restarts usually complete within seconds.
			attempt = min(attempt, 4)
		}
	}
}

// follow consumes connection events until the connection fails or ctx ends. It returns true when the
// loop ended because govpp reported Failed (as opposed to context cancellation).
func (m *Manager) follow(ctx context.Context, conn *core.Connection, events <-chan core.ConnectionEvent) bool {
	var hookCancel context.CancelFunc
	stopHooks := func() {
		if hookCancel != nil {
			hookCancel()
			hookCancel = nil
		}
	}
	defer stopHooks()
	for {
		select {
		case <-ctx.Done():
			return false
		case ev, ok := <-events:
			if !ok {
				return true
			}
			switch ev.State {
			case core.Connected:
				m.conn.Store(conn)
				if m.connectEver.Swap(true) {
					m.reconnects.Inc()
					m.log.Info("vpp reconnected")
				} else {
					m.log.Info("vpp connected")
				}
				m.setState(Connected)
				stopHooks()
				hookCancel = m.startHooks(ctx, conn)
			case core.NotResponding:
				// govpp would disconnect and reconnect by itself, but its disconnect can wait for
				// ever on a stalled exchange while callers keep using the old connection. Drop it
				// and connect afresh instead.
				m.log.Warn("vpp connection lost", "state", ev.State.String(), "err", ev.Error)
				m.conn.Store(nil)
				m.setState(Disconnected)
				return true
			case core.Disconnected:
				m.log.Warn("vpp connection lost", "state", ev.State.String(), "err", ev.Error)
				m.setState(Disconnected)
				stopHooks()
			case core.Failed:
				if ev.Error != nil {
					m.log.Debug("vpp connect attempt failed", "err", ev.Error)
				}
				m.setState(Disconnected)
				return true
			}
		}
	}
}

// disconnect closes conn, giving up after disconnectTimeout (the goroutine then finishes or not
// on its own; the connection is no longer used).
func (m *Manager) disconnect(conn *core.Connection) {
	done := make(chan struct{})
	go func() {
		conn.Disconnect()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(disconnectTimeout):
		m.log.Warn("vpp disconnect did not finish; abandoning the old connection", "timeout", disconnectTimeout)
	}
}

// startHooks runs the hooks asynchronously and returns the cancel func that aborts them; the caller
// (follow) cancels it on disconnect or shutdown via stopHooks.
func (m *Manager) startHooks(parent context.Context, conn *core.Connection) context.CancelFunc {
	hctx, cancel := context.WithCancel(parent)
	go m.runHooks(hctx, conn)
	return cancel
}

func (m *Manager) runHooks(ctx context.Context, conn *core.Connection) {
	m.hooksMu.RLock()
	hooks := append([]Hook(nil), m.hooks...)
	m.hooksMu.RUnlock()
	for _, h := range hooks {
		if ctx.Err() != nil {
			return
		}
		h(ctx, conn)
	}
}

// sleep waits for the backoff delay; returns false if ctx ended.
func (m *Manager) sleep(ctx context.Context, attempt int) bool {
	d := Backoff(attempt, m.opts.ReconnectMin, m.opts.ReconnectMax, rand.Float64())
	m.log.Debug("vpp unavailable, retrying", "in", d.String(), "attempt", attempt+1)
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
