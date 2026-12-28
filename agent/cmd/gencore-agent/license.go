package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/licensing"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/pkg/license"
)

// openLicense opens the appliance's licence store (DOC-04, ADR-0132). It never stops the agent:
// without it the licence routes answer 503 and nothing is gated.
func openLicense(cfg agentcfg.Config, log *slog.Logger) *licensing.Manager {
	keys, err := license.TrustedKeys(cfg.LicenseDevKeysFile, version.Version == "dev")
	if err != nil {
		log.Warn("licence keys", "err", err)
	}
	// Without a licence, an appliance gets a 30-day evaluation once Gencore's production key is
	// compiled in, that is once Gencore can issue licences (ADR-0173).
	m, err := licensing.Open(licensing.Options{Dir: filepath.Join(cfg.DataDir, "license"), Keys: keys, DeviceID: deviceIDOrEmpty(cfg.DataDir),
		Enforce: len(license.ProductionKeys()) > 0, Log: log})
	if err != nil {
		log.Error("licence store unavailable", "err", err)
		return nil
	}
	return m
}

// licenseLoop keeps the licence's clock guard and logs its warnings once a day.
func licenseLoop(ctx context.Context, m *licensing.Manager, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	var warned time.Time
	for {
		m.Tick()
		if time.Since(warned) >= 24*time.Hour {
			warned = time.Now()
			if st := m.Status(); st.State != license.StateValid {
				for _, w := range st.Warnings {
					log.Warn("licence", "state", st.State, "warning", w)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// licenseGate is the updater's licence hook; nil without a licence store.
func licenseGate(m *licensing.Manager) func(string) error {
	if m == nil {
		return nil
	}
	return m.GateClass
}

// licenseSource keeps a nil manager a nil interface.
func licenseSource(m *licensing.Manager) api.LicenseSource {
	if m == nil {
		return nil
	}
	return m
}
