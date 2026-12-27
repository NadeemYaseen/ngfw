package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// applyAtStartup applies the running configuration to the engines until it succeeds (QA-05
// chaos test on the lab, 2026-12-24: after a power cut, Unbound could not yet bind the LAN
// address VPP had not created, the one startup apply stopped at it, and the engines after it
// in the pipeline, Suricata among them, were never started: inline inspection stayed
// fail-open until the next commit). Each attempt applies the configuration that is running
// then, and a commit during an attempt is applied again, so a retry never brings back an older
// document.
func applyAtStartup(ctx context.Context, log *slog.Logger, running func() (*appconfig.Config, configstore.Version),
	apply func(context.Context, *appconfig.Config) error, first, most time.Duration) {
	wait := first
	for attempt := 1; ; attempt++ {
		cfg, v := running()
		actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := apply(actx, cfg)
		cancel()
		if err == nil {
			if _, now := running(); now.N != v.N {
				continue // a commit came in meanwhile: apply what runs now
			}
			log.Info("running configuration applied to engines", "version", v.N, "attempt", attempt)
			return
		}
		log.Error("applying the running configuration at startup failed; trying again", "version", v.N, "attempt", attempt, "in", wait.String(), "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, most)
	}
}

// engineRepairEvery is how often the engines are checked against the running configuration.
const engineRepairEvery = 5 * time.Minute

type runningHolder interface {
	WithRunning(f func(*appconfig.Config))
}

type engineRepairer interface {
	Repair(ctx context.Context, running *appconfig.Config) ([]string, error)
}

type publisher interface {
	Publish(typ string, data any)
}

// repairEngines checks the engines against the running configuration every interval (AGT-04),
// as the data-plane renderer repairs VPP's drift: a file changed or removed by hand is written
// back and its engine reloaded, and an engine that should run is started. The commit lock is
// held meanwhile, so a commit cannot race it.
func repairEngines(ctx context.Context, log *slog.Logger, store runningHolder, p engineRepairer, bus publisher, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		store.WithRunning(func(c *appconfig.Config) {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			drifted, err := p.Repair(rctx, c)
			if len(drifted) > 0 {
				bus.Publish("engines.drift_repaired", map[string]any{"files": drifted})
			}
			if err != nil {
				log.Warn("the engines could not be brought in line with the running configuration", "err", err)
			}
		})
	}
}
