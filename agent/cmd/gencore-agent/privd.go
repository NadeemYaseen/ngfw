package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/ipsec"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/privd"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/runner"
)

// runPrivd serves the agent's privileged operations (OS-06 step B, ADR-0158): engine files and
// units, from the allow list of the same engines the agent renders with.
func runPrivd(args []string, _, stderr *os.File) int {
	fs := flag.NewFlagSet("privd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "the agent's process configuration")
	agentUser := fs.String("user", "", "the only user served, name or uid (default renderers.privd_user)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", "privd")
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "privd:", err)
		return exitConfig
	}
	if *agentUser == "" {
		*agentUser = cfg.Renderers.PrivdUser
	}
	uid, err := lookupUID(*agentUser)
	if err != nil {
		fmt.Fprintln(stderr, "privd:", err)
		return exitConfig
	}
	// Declarations only: no hook, secret or key is needed to know what an engine owns.
	engines := applianceEngines(cfg, idsHooks{}, render.PPPoEServer{}, nil, nil)
	// Sockets only in the data-plane namespace (B2).
	policy := privd.PolicyFor(engines).WithNetns(netnsPath(cfg))
	sock := cfg.Renderers.PrivdSocket
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		fmt.Fprintln(stderr, "privd:", err)
		return exitRunFailed
	}
	if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "privd:", err)
		return exitRunFailed
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		fmt.Fprintln(stderr, "privd:", err)
		return exitRunFailed
	}
	// Owner root, group the agent's primary group, 0660: SO_PEERCRED is the real check.
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		if gid, err := strconv.Atoi(u.Gid); err == nil {
			_ = os.Chown(sock, 0, gid)
		}
	}
	_ = os.Chmod(sock, 0o660)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	srv := &privd.Server{Policy: policy, Files: render.LocalFiles{Root: cfg.Renderers.Root}, Services: render.Systemd{Runner: render.ExecRunner{}},
		UID: uid, Logger: log, Commands: privdCommands(cfg, policy), Transient: true}
	log.Info("privd serving", "socket", sock, "uid", uid, "units", policy.Units())
	if err := srv.Serve(ctx, l); err != nil {
		log.Error("privd stopped", "err", err)
		return exitRunFailed
	}
	return 0
}

func lookupUID(name string) (int, error) {
	if n, err := strconv.Atoi(name); err == nil {
		return n, nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return -1, fmt.Errorf("user %q: %w", name, err)
	}
	return strconv.Atoi(u.Uid)
}

// privdCommands is what privd's command templates may hold here (B3): the data-plane namespace,
// the engines' units and the namespace services, and the two directories update bundles come
// from (the web UI's upload, the updater's verified downloads).
func privdCommands(cfg agentcfg.Config, policy privd.Policy) privd.CommandPolicy {
	return privd.CommandPolicy{
		Netns:      cfg.Dataplane.Netns,
		Units:      append(policy.Units(), netnsServices...),
		BundleDirs: []string{filepath.Join(cfg.DataDir, "os-upload"), filepath.Join(cfg.DataDir, "updater", "downloads")},
	}
}

// privdClient is the privd client when renderers.privsep is on (ADR-0158), else nil: the agent
// then does the work itself.
func privdClient(cfg agentcfg.Config) *privd.Client {
	if !cfg.Renderers.Privsep {
		return nil
	}
	privdOnce.Do(func() { privdShared = &privd.Client{Path: cfg.Renderers.PrivdSocket} })
	return privdShared
}

var (
	privdOnce   sync.Once
	privdShared *privd.Client
)

// runnerFor runs the agent's commands: through privd when renderers.privsep is on (B3), else
// here.
func runnerFor(cfg agentcfg.Config) runner.Runner {
	if c := privdClient(cfg); c != nil {
		return c
	}
	return runner.Local{}
}

// xfrmFor is the IPsec service's view of the namespace's SAs.
func xfrmFor(cfg agentcfg.Config, ns string) ipsec.XFRM {
	x := ipsec.XFRM{Netns: ns}
	if c := privdClient(cfg); c != nil {
		x.List = func() ([]ipsec.KernelSA, error) { return c.XFRMSAs(ns) }
	}
	return x
}

// pppoeProbe looks at the namespace's PPPoE sessions.
func pppoeProbe(cfg agentcfg.Config) pppoe.NetnsProbe {
	p := pppoe.NetnsProbe{Path: netnsPath(cfg)}
	if c := privdClient(cfg); c != nil {
		p.Sessions = func() ([]byte, error) { return c.PPPoESessions(p.Path) }
	}
	return p
}

// unitControl restarts an engine outside a commit (VPP recreated its TAP): through privd's
// `systemctl try-restart {unit}` with privsep, as the agent's user may not control units
// (B4, ADR-0165); here otherwise.
func unitControl(cfg agentcfg.Config) render.Systemd {
	return render.Systemd{Runner: combined{runnerFor(cfg)}}
}

// combined is a runner.Runner as a render.Runner.
type combined struct{ r runner.Runner }

func (c combined) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return c.r.CombinedOutput(ctx, name, args...)
}
