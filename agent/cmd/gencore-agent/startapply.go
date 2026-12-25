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
