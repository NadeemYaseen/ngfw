package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/support"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/pkg/hwprofile"
)

// runSupportBundle implements "gencore-agent support-bundle [-out file]" (OS-08, DOC-05): the
// redacted support bundle from the console, for when the web UI or API is not reachable. It
// reads the configuration store read-only, so it also works while the agent runs.
func runSupportBundle(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gencore-agent support-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "path to agent process config (JSON)")
	out := fs.String("out", "", "output file (default /var/tmp/gencore-support-<host>-<time>.tar.gz; - for stdout)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	host, items, closeAll := cliSupportItems(cfg)
	defer closeAll()
	now := time.Now().UTC()
	var w io.Writer = stdout
	name := *out
	if name == "" {
		name = filepath.Join("/var/tmp", fmt.Sprintf("gencore-support-%s-%s.tar.gz", strings.ReplaceAll(host, "/", "_"), now.Format("20060102-150405")))
	}
	if name != "-" {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer f.Close()
		w = f
	}
	m, err := support.Write(ctx, w, support.Options{Hostname: host, DeviceID: deviceIDOrEmpty(cfg.DataDir), Version: version.Version, Items: items})
	if err != nil {
		fmt.Fprintf(stderr, "support bundle: %v\n", err)
		return 1
	}
	if al, err := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{}); err == nil {
		_, _ = al.Append(audit.Entry{Actor: audit.Actor{Name: "console", Method: "cli"}, Action: "system.support_bundle", Result: audit.ResultSuccess,
			Detail: audit.JSON(map[string]any{"files": len(m.Files), "errors": len(m.Errors)})})
		_ = al.Close()
	}
	if name != "-" {
		fmt.Fprintf(stdout, "support bundle written to %s (%d files, %d collection errors listed in manifest.json)\n", name, len(m.Files), len(m.Errors))
	}
	return exitOK
}

// cliSupportItems is the API's item list without the parts only the running agent has (health
// checks, live data-plane counters).
func cliSupportItems(cfg agentcfg.Config) (string, []support.Item, func()) {
	host, _ := os.Hostname()
	var closers []func()
	items := []support.Item{
		support.JSONItem("version.json", func(context.Context) (any, error) { return version.Get(), nil }),
	}
	if st, err := openStoreForCLI(cfg, false); err == nil {
		closers = append(closers, func() { _ = st.Close() })
		if c, _ := st.Running(); c != nil && c.System.Hostname != "" {
			host = c.System.Hostname
		}
		items = append(items,
			support.JSONItem("config/running.json", func(context.Context) (any, error) {
				c, _ := st.Running()
				return support.RedactDocument(c)
			}),
			support.JSONItem("config/versions.json", func(context.Context) (any, error) { return st.Versions(), nil }),
			support.JSONItem("config/snapshots.json", func(context.Context) (any, error) { return st.Snapshots(), nil }))
	} else {
		items = append(items, support.Item{Name: "config/running.json", Data: func(context.Context) ([]byte, error) { return nil, err }})
	}
	if al, err := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{}); err == nil {
		closers = append(closers, func() { _ = al.Close() })
		items = append(items, support.JSONItem("audit/tail.json", func(context.Context) (any, error) { return al.Tail(1000, 0) }))
	}
	items = append(items, support.JSONItem("hardware.json", func(context.Context) (any, error) {
		inv, err := hwprofile.Detect("/")
		if err != nil {
			return nil, err
		}
		return map[string]any{"inventory": inv, "auto_tier": hwprofile.ChooseTier(inv)}, nil
	}))
	if lic := openLicense(cfg, slog.New(slog.DiscardHandler)); lic != nil {
		items = append(items, support.JSONItem("license.json", func(context.Context) (any, error) { return lic.Status(), nil }))
	}
	items = append(items, support.EngineFiles(cfg.Renderers.Root)...)
	items = append(items, support.SystemFiles()...)
	items = append(items, support.Commands(render.ExecRunner{})...)
	return host, items, func() {
		for _, c := range closers {
			c()
		}
	}
}
