package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/capture"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// captureDir is where capd writes segments and the agent reads them (ADR-0060 §5).
func captureDir(cfg agentcfg.Config) string { return filepath.Join(cfg.DataDir, "captures") }

// runCapd is `gencore-agent capd`: it drains gdpi's capture rings into pcapng segments
// (gencore-capd.service; ADR-0060 §5). It reads the agent's process config for the data
// directory; the agent writes what capd needs of the appliance configuration to capd.json.
func runCapd(args []string, _, stderr *os.File) int {
	fs := flag.NewFlagSet("capd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "path to agent process config (JSON)")
	dir := fs.String("dir", "", "capture directory (default: <data_dir>/captures)")
	shm := fs.String("shm", capture.ShmPath, "gdpi's capture rings")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if *dir == "" {
		cfg, err := agentcfg.Load(*cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "capd:", err)
			return exitConfig
		}
		*dir = captureDir(cfg)
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("service", "gencore-capd")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("capd starting", "dir", *dir, "shm", *shm)
	if err := (&capture.Capd{Dir: *dir, ShmPath: *shm, Logger: log}).Run(ctx); err != nil {
		log.Error("capd failed", "err", err)
		return exitRunFailed
	}
	return exitOK
}

// capdConfig is what capd needs of the running configuration and the data plane.
// encryptTo is the capture public key (base64) given to capd when security.capture_encrypt is on.
func capdConfig(c *appconfig.Config, ifName func(uint32) string, ifaces []uint32, encryptTo string) capture.Config {
	out := capture.Config{Profiles: map[string]capture.ProfileConfig{}, Interfaces: map[string]string{}}
	if c == nil {
		return out
	}
	idx := vpprender.CaptureProfileIndex(c)
	for _, p := range c.Security.CaptureProfiles {
		if i, ok := idx[p.Name]; ok {
			out.Profiles[strconv.Itoa(int(i))] = capture.ProfileConfig{Name: p.Name, MaxMBPerDay: p.MaxMBPerDay}
		}
	}
	for _, i := range ifaces {
		if n := ifName(i); n != "" {
			out.Interfaces[strconv.FormatUint(uint64(i), 10)] = n
		}
	}
	out.Days = c.Telemetry.Retention.CapturesDays
	out.DiskPercent = c.Security.CaptureDiskPercent
	if c.Security.CaptureEncrypt {
		// Unusable on purpose when the key is missing: capd then drops packets rather than
		// store them in the clear.
		out.EncryptTo = encryptTo
		if out.EncryptTo == "" {
			out.EncryptTo = "unavailable"
		}
	}
	return out
}

// keepCapdConfig rewrites capd.json when the configuration or the interfaces change.
func keepCapdConfig(ctx context.Context, dir string, running func() *appconfig.Config, dp *dataplaneLink, encryptTo string, log *slog.Logger) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		name := func(uint32) string { return "" }
		var ifaces []uint32
		if g := dp.current.Load(); g != nil {
			name = g.Name
			ifaces = g.Indexes()
		}
		if _, err := capture.WriteConfig(dir, capdConfig(running(), name, ifaces, encryptTo)); err != nil {
			log.Warn("capd.json not written", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// captureSource serves captures to the API from the files capd writes.
type captureSource struct {
	*capture.Store
	dp      *dataplaneLink
	trigger *capture.Trigger
}

func capturesFor(cfg agentcfg.Config, dp *dataplaneLink, trigger *capture.Trigger) api.CaptureSource {
	if dp == nil {
		return nil
	}
	st := capture.NewStore(captureDir(cfg))
	st.Key, _ = captureKey(cfg) // nil: encrypted segments are refused (the start-up logged why)
	return &captureSource{Store: st, dp: dp, trigger: trigger}
}

func (c *captureSource) Status(ctx context.Context) api.CaptureStatus {
	var out api.CaptureStatus
	if g := c.dp.current.Load(); g != nil {
		if st, err := g.CaptureStats(ctx); err == nil {
			out.Dataplane = st
		}
	}
	if w, err := capture.ReadStatus(c.Dir); err == nil {
		out.Writer = w
		out.WriterStale = time.Since(w.Updated) > time.Minute
	}
	if c.trigger != nil {
		st := c.trigger.Stats()
		out.Alerts = &st
	}
	return out
}
