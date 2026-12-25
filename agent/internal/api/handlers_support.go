package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/support"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/pkg/hwprofile"
)

// HardwareInfo is the detected hardware and the resulting resource plan (DP-02).
type HardwareInfo struct {
	Inventory hwprofile.Inventory `json:"inventory"`
	AutoTier  hwprofile.Tier      `json:"auto_tier"`
	Tier      hwprofile.Tier      `json:"tier"`
	Override  string              `json:"override,omitempty" jsonschema:"description=system.hw_profile_override of the running configuration"`
	Plan      *hwprofile.Plan     `json:"plan,omitempty"`
	PlanError string              `json:"plan_error,omitempty"`
}

var overrideTier = map[string]hwprofile.Tier{
	"EDGE-8": hwprofile.TierEdge, "ENT-24": hwprofile.TierEnterprise, "DC-64": hwprofile.TierDatacenter, "VIRT": hwprofile.TierVirtual,
}

func (s *Server) hardware() (*HardwareInfo, error) {
	inv, err := hwprofile.Detect(s.opts.HWRoot)
	if err != nil {
		return nil, err
	}
	out := &HardwareInfo{Inventory: inv, AutoTier: hwprofile.ChooseTier(inv)}
	out.Tier = out.AutoTier
	cfg, _ := s.opts.Store.Running()
	if o := cfg.System.HWProfileOverride; o != "" {
		out.Override = o
		if t, ok := overrideTier[o]; ok {
			out.Tier = t
		}
	}
	// The plan in effect (ADR-0084): the data ports from the agent's configuration, the
	// worker CPUs from VPP's startup.conf.
	plan, err := hwprofile.MakePlan(inv, out.Tier, s.opts.DataPorts, appliedWorkers(filepath.Join(s.opts.HWRoot, "etc/vpp/startup.conf")))
	if err != nil {
		out.PlanError = err.Error()
	} else {
		out.Plan = &plan
	}
	return out, nil
}

// appliedWorkers reads corelist-workers from VPP's startup.conf; nil when absent or unreadable.
func appliedWorkers(path string) []int {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(strings.Trim(strings.TrimSpace(line), "{}"))
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "corelist-workers" {
				if l, err := hwprofile.ParseCoreList(f[i+1]); err == nil {
					return l
				}
			}
		}
	}
	return nil
}

func (s *Server) handleHardware(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	hw, err := s.hardware()
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "hardware.unavailable", "hardware detection failed: %v", err)
	}
	return hw, nil
}

// supportItems lists everything that goes into a support bundle.
func (s *Server) supportItems() []support.Item {
	st := s.opts.Store
	items := []support.Item{
		support.JSONItem("version.json", func(context.Context) (any, error) { return version.Get(), nil }),
		support.JSONItem("health.json", func(ctx context.Context) (any, error) {
			if s.opts.Health == nil {
				return []any{}, nil
			}
			r, _ := s.opts.Health.Run(ctx, 2*time.Second)
			return r, nil
		}),
		support.JSONItem("config/status.json", func(ctx context.Context) (any, error) {
			return s.handleConfigStatus(nil, (&http.Request{}).WithContext(ctx), nil)
		}),
		support.JSONItem("config/running.json", func(context.Context) (any, error) {
			c, _ := st.Running()
			return support.RedactDocument(c)
		}),
		support.JSONItem("config/candidate.json", func(context.Context) (any, error) {
			c, ok := st.Candidate()
			if !ok {
				return nil, fmt.Errorf("no candidate")
			}
			return support.RedactDocument(c)
		}),
		support.JSONItem("config/versions.json", func(context.Context) (any, error) { return st.Versions(), nil }),
		support.JSONItem("config/snapshots.json", func(context.Context) (any, error) { return st.Snapshots(), nil }),
		support.JSONItem("audit/tail.json", func(context.Context) (any, error) { return s.opts.Audit.Tail(1000, 0) }),
		support.JSONItem("hardware.json", func(context.Context) (any, error) { return s.hardware() }),
	}
	if s.opts.License != nil {
		items = append(items, support.JSONItem("license.json", func(context.Context) (any, error) { return s.opts.License.Status(), nil }))
	}
	if s.opts.Dataplane != nil {
		items = append(items, support.JSONItem("dataplane.json", func(ctx context.Context) (any, error) { return s.opts.Dataplane.Snapshot(ctx) }))
	}
	items = append(items, support.EngineFiles(s.opts.EngineRoot)...)
	items = append(items, support.SystemFiles()...)
	items = append(items, support.AgentRuntime()...)
	if s.opts.Runner != nil {
		items = append(items, support.Commands(s.opts.Runner)...)
	}
	return items
}

func (s *Server) handleSupportBundle(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	host := s.view().hostname
	name := fmt.Sprintf("gencore-support-%s-%s.tar.gz", strings.ReplaceAll(host, "/", "_"), s.opts.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	m, err := support.Write(r.Context(), w, support.Options{Hostname: host, DeviceID: s.opts.DeviceID, Version: version.Version, Items: s.supportItems(), Now: s.opts.Now})
	auditDetail(r, "files", len(m.Files))
	auditDetail(r, "errors", len(m.Errors))
	if err != nil {
		s.log.Warn("support bundle incomplete", "err", err, "by", p.User)
	}
	return responded, nil
}
