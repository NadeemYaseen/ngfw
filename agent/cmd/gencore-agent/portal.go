package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/gencore/ngfw/agent/internal/access"
	"github.com/gencore/ngfw/agent/internal/portal"
	"github.com/gencore/ngfw/agent/internal/render"
)

// runPortal is the captive portal process (gencore-portal.service, ADR-0112 §4): it serves the
// login pages on the addresses the agent rendered and asks the agent for every decision.
func runPortal(args []string, _, stderr *os.File) int {
	fs := flag.NewFlagSet("portal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", render.PortalConfigPath, "portal file the agent renders")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", "portal")
	b, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(stderr, "portal:", err)
		return exitConfig
	}
	var pc render.PortalConfig
	if err := json.Unmarshal(b, &pc); err != nil || len(pc.Listen) == 0 || pc.Socket == "" {
		fmt.Fprintln(stderr, "portal: the configuration names no address or socket", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	h := &portal.Handler{Log: log, Ask: func(ctx context.Context, req access.Request) (access.Reply, error) {
		return access.Ask(ctx, pc.Socket, req)
	}}
	log.Info("captive portal listening", "addresses", pc.Listen)
	if err := portal.Server(ctx, h, pc.Listen, log); err != nil {
		log.Error("captive portal stopped", "err", err)
		return exitRunFailed
	}
	return 0
}
