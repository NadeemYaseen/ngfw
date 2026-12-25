// Package correlator runs session correlation (pkg/correlate, ADR-0013) in Central for devices
// that send telemetry through the ingest gateway (ADR-0020 §5). One replica at a time leads,
// elected with a PostgreSQL advisory lock; watermarks live in PostgreSQL so leadership can move.
package correlator

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/correlate"
)

const leaderKey = 0x636f7272656c // "correl"

// Options configures the runner.
type Options struct {
	Store                             *store.Store
	URL, Database, Username, Password string
	Interval                          time.Duration // default 60 s
	// Window: devices that sent telemetry within it are correlated (default 1 h).
	Window time.Duration
	// Lateness is passed to each engine (default: the engine's 30 s).
	Lateness time.Duration
	Logger   *slog.Logger
}

// Runner correlates every gateway-fed device once per interval while it is the leader.
type Runner struct {
	opts    Options
	log     *slog.Logger
	mu      sync.Mutex
	engines map[string]*correlate.Engine
	rules   map[string]map[string]string
}

// New creates a runner.
func New(o Options) *Runner {
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.Window <= 0 {
		o.Window = time.Hour
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Runner{opts: o, log: o.Logger.With("component", "correlator"), engines: map[string]*correlate.Engine{}, rules: map[string]map[string]string{}}
}

func (r *Runner) engine(dev store.GatewayDevice) (*correlate.Engine, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules[dev.ID] = dev.Rules
	if e, ok := r.engines[dev.ID]; ok {
		return e, nil
	}
	id := dev.ID
	e, err := correlate.New(correlate.Options{
		URL: r.opts.URL, Database: r.opts.Database, Username: r.opts.Username, Password: r.opts.Password,
		DeviceID: id, Interval: r.opts.Interval, Lateness: r.opts.Lateness, State: r.opts.Store.CorrelationWatermark(id), Logger: r.log,
		Rules: func() map[string]string {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.rules[id]
		},
	})
	if err != nil {
		return nil, err
	}
	r.engines[id] = e
	return e, nil
}

// Pass correlates every gateway-fed device once; it returns how many succeeded.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	// Correlation works device by device, whatever their tenant: the all-tenant scope.
	devs, err := r.opts.Store.GatewayDevices(tenancy.AllTenants(ctx), r.opts.Window)
	if err != nil {
		return 0, err
	}
	ok := 0
	for _, d := range devs {
		e, err := r.engine(d)
		if err != nil {
			r.log.Warn("correlation engine", "device", d.ID, "err", err)
			continue
		}
		if err := e.Tick(ctx); err != nil {
			r.log.Warn("correlation tick failed", "device", d.ID, "err", err)
			continue
		}
		ok++
	}
	return ok, nil
}

// Run competes for leadership and runs passes while leading.
func (r *Runner) Run(ctx context.Context) error {
	t := time.NewTicker(r.opts.Interval)
	defer t.Stop()
	for {
		release, leader, err := r.opts.Store.TryLeader(ctx, leaderKey)
		if err != nil {
			r.log.Warn("leader election", "err", err)
		}
		if leader {
			r.log.Info("correlation leader")
			r.lead(ctx, t.C)
			release()
			// Engines hold in-memory watermarks; drop them so a later leadership reloads from PostgreSQL.
			r.mu.Lock()
			r.engines = map[string]*correlate.Engine{}
			r.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (r *Runner) lead(ctx context.Context, tick <-chan time.Time) {
	for {
		if n, err := r.Pass(ctx); err != nil {
			r.log.Warn("correlation pass", "err", err)
			return // lost the database: give up leadership and retry
		} else if n > 0 {
			r.log.Debug("correlation pass", "devices", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
	}
}
