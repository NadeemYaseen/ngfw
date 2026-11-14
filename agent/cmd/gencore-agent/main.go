// Command gencore-agent is the Gencore NGFW appliance control daemon.
//
// AGT-01: process skeleton, operational HTTP endpoints and VPP connection supervision.
// AGT-02: transactional configuration store under <data_dir>/config and the
// "gencore-agent validate <file>" subcommand. Renderers (AGT-03/04), telemetry and the
// Central link follow.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/agent/internal/vppconn"
)

const (
	exitOK        = 0
	exitConfig    = 2
	exitStartup   = 3
	exitRunFailed = 4
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	if len(args) > 0 && args[0] == "validate" {
		return runValidate(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("gencore-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "path to agent process config (JSON)")
	logLevel := fs.String("log-level", "", "override log level: debug|info|warn|error")
	logFormat := fs.String("log-format", "", "override log format: json|text")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if *showVersion {
		fmt.Fprintln(stdout, version.String())
		return exitOK
	}

	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	if *logLevel != "" {
		cfg.LogLevel = *logLevel
	}
	if *logFormat != "" {
		cfg.LogFormat = *logFormat
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}

	log := newLogger(stderr, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)
	log.Info("starting", "version", version.Version, "commit", version.Commit, "config", *cfgPath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	checks := health.NewRegistry()
	hs := health.New(cfg.ListenAddr, log, checks, nil)
	if err := hs.Listen(); err != nil {
		log.Error("cannot bind health server", "addr", cfg.ListenAddr, "err", err)
		return exitStartup
	}

	vpp := vppconn.New(vppconn.Options{
		Socket:       cfg.VPP.APISocket,
		ReconnectMin: cfg.VPP.ReconnectMin.Std(),
		ReconnectMax: cfg.VPP.ReconnectMax.Std(),
		Logger:       log,
		Registerer:   hs.Prometheus(),
	})
	checks.Register("vpp", vpp.ReadyCheck)

	store, err := configstore.Open(configstore.Options{
		Dir:    filepath.Join(cfg.DataDir, "config"),
		Logger: log,
		// Applier: the renderer pipeline (AGT-03) replaces the default no-op.
	})
	if err != nil {
		log.Error("cannot open configuration store", "err", err)
		return exitStartup
	}
	defer store.Close()
	_, running := store.Running()
	log.Info("configuration loaded", "version", running.N, "kind", running.Kind, "hash", running.Hash[:12])
	checks.Register("config", store.Health)

	errCh := make(chan error, 2)
	go func() { errCh <- wrap("health server", hs.Serve(ctx)) }()
	go func() { errCh <- wrap("vpp connection manager", vpp.Run(ctx)) }()

	code := exitOK
	select {
	case <-ctx.Done():
		log.Info("shutdown signal received")
	case err := <-errCh:
		if err != nil {
			log.Error("component failed", "err", err)
			code = exitRunFailed
		}
		stop()
	}

	// Drain the remaining component with a bounded grace period.
	timeout := time.After(10 * time.Second)
	for remaining := 1; remaining > 0; remaining-- {
		select {
		case err := <-errCh:
			if err != nil && code == exitOK {
				log.Error("component failed during shutdown", "err", err)
				code = exitRunFailed
			}
		case <-timeout:
			log.Warn("shutdown grace period exceeded")
			return code
		}
	}
	log.Info("stopped")
	return code
}

// runValidate implements "gencore-agent validate <file>": it migrates, decodes and semantically
// validates a configuration document and prints every problem. Exit status 1 on errors, 0
// otherwise (warnings are printed but do not fail).
func runValidate(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gencore-agent validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print problems as JSON")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: gencore-agent validate [-json] <config.json>")
		return exitConfig
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitConfig
	}
	problems, err := configstore.ValidateDocument(raw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(problems)
	} else {
		for _, p := range problems {
			fmt.Fprintln(stdout, p.String())
		}
		fmt.Fprintf(stdout, "%d error(s), %d warning(s)\n", len(problems.Errors()), len(problems)-len(problems.Errors()))
	}
	if problems.HasErrors() {
		return 1
	}
	return exitOK
}

func wrap(name string, err error) error {
	if err == nil || errors.Is(err, context.Canceled) {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}

func newLogger(w *os.File, level, format string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.ToLower(format) == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
