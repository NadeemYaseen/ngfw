package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/agent/internal/zeek"
	"github.com/prometheus/client_golang/prometheus"
)

// zeekLink ties the optional Zeek sensor together (IDS-10, ADR-0126): the engine's restart
// after VPP recreated its TAP, the log collector, the status API and the health check.
type zeekLink struct {
	cfg agentcfg.Config
	log *slog.Logger
	// gen is the Zeek TAP generation (vpprender.Renderer.ZeekGen) Zeek last started on.
	gen       atomic.Uint64
	vpp       func() *vpprender.Renderer
	store     func() *configstore.Store
	collector atomic.Pointer[zeek.Collector]
	run       render.Runner
	units     render.Systemd

	mu        sync.Mutex
	unit      string
	unitAt    time.Time
	unitEvery time.Duration
}

func newZeekLink(cfg agentcfg.Config, log *slog.Logger) *zeekLink {
	return &zeekLink{cfg: cfg, log: log, run: render.ExecRunner{}, units: unitControl(cfg), unitEvery: 15 * time.Second,
		vpp: func() *vpprender.Renderer { return nil }, store: func() *configstore.Store { return nil }}
}

// recreated reports that VPP recreated gc-zeek since Zeek last started (render.Zeek.Recreated).
func (z *zeekLink) recreated() bool {
	r := z.vpp()
	return r != nil && r.ZeekGen() != z.gen.Load()
}

// restarted records that Zeek (re)started on the current TAP.
func (z *zeekLink) restarted() {
	if r := z.vpp(); r != nil {
		z.gen.Store(r.ZeekGen())
	}
}

// onTAPCreated restarts a running Zeek after VPP recreated its TAP outside a commit (a VPP
// restart); in a commit the engine pipeline restarts it (render.Zeek.Recreated).
func (z *zeekLink) onTAPCreated() {
	if !z.cfg.Renderers.Enabled {
		return
	}
	go func() {
		unit := render.Zeek{}.Unit()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := z.units.TryRestart(ctx, unit); err != nil {
			z.log.Warn("Zeek mirror recreated but Zeek could not be restarted", "unit", unit, "err", err)
			return
		}
		z.restarted()
		z.log.Info("Zeek capture TAP recreated; Zeek restarted to capture on it", "unit", unit)
	}()
}

// newCollector builds the log collector for the telemetry pipeline.
func (z *zeekLink) newCollector(reg prometheus.Registerer, policy telemetry.Policy) *zeek.Collector {
	c := zeek.New(zeek.Options{Dir: filepath.Join(z.cfg.Renderers.Root, render.ZeekRotatedDir), Logger: z.log, Registerer: reg, Policy: policy})
	z.collector.Store(c)
	return c
}

func (z *zeekLink) running() appconfigZeek {
	if s := z.store(); s != nil {
		if c, _ := s.Running(); c != nil {
			return appconfigZeek{enabled: c.Security.Zeek.Enabled, zones: c.Security.Zeek.Zones}
		}
	}
	return appconfigZeek{}
}

type appconfigZeek struct {
	enabled bool
	zones   []string
}

// unitState is gencore-zeek.service's ActiveState ("not-installed" when systemd does not know
// it), cached for a few seconds: the health check and the UI ask often.
func (z *zeekLink) unitState(ctx context.Context) string {
	if !z.cfg.Renderers.Enabled {
		return ""
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.unit != "" && time.Since(z.unitAt) < z.unitEvery {
		return z.unit
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := z.run.Run(ctx, "systemctl", "show", "--property=LoadState,ActiveState", "--value", render.Zeek{}.Unit())
	lines := strings.Fields(string(out))
	switch {
	case err != nil:
		z.unit = "unknown"
	case len(lines) >= 1 && lines[0] == "not-found":
		z.unit = "not-installed"
	case len(lines) >= 2:
		z.unit = lines[1]
	default:
		z.unit = "unknown"
	}
	z.unitAt = time.Now()
	return z.unit
}

// status is the API's view (GET /api/v1/security/zeek).
func (z *zeekLink) status() api.ZeekStatus {
	run := z.running()
	st := api.ZeekStatus{Enabled: run.enabled, Zones: append([]string{}, run.zones...), Interfaces: []string{},
		Records: map[string]uint64{}, Errors: map[string]uint64{}, Unit: z.unitState(context.Background())}
	if r := z.vpp(); r != nil {
		st.Interfaces = r.ZeekInterfaces()
	}
	if c := z.collector.Load(); c != nil {
		cs := c.Status()
		st.Collecting, st.Records, st.Errors, st.LastRecord, st.BacklogBytes = true, cs.Records, cs.Errors, cs.LastRecord, cs.BacklogBytes
	}
	return st
}

// check is the "zeek" readiness check: the sensor is on but its engine does not run.
func (z *zeekLink) check(ctx context.Context) error {
	if !z.running().enabled || !z.cfg.Renderers.Enabled {
		return nil
	}
	switch s := z.unitState(ctx); s {
	case "active", "activating", "reloading":
		return nil
	case "not-installed":
		return errors.New("the Zeek sensor is enabled (security.zeek) but Zeek is not installed (gencore-zeek.service is missing)")
	default:
		return fmt.Errorf("the Zeek sensor is enabled (security.zeek) but gencore-zeek.service is %s", s)
	}
}
