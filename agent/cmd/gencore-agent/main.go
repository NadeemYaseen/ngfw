// Command gencore-agent is the Gencore NGFW appliance control daemon.
//
// AGT-01: process skeleton, operational HTTP endpoints and VPP connection supervision.
// AGT-02: transactional configuration store under <data_dir>/config and the
// "gencore-agent validate <file>" subcommand.
// AGT-06: local management API (HTTPS REST + WebSocket events) with local users, API keys,
// roles and the hash-chained audit log; "openapi" and "set-password" subcommands.
// Renderers (AGT-03/04), telemetry and the Central link follow.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
)

const (
	exitOK        = 0
	exitConfig    = 2
	exitStartup   = 3
	exitRunFailed = 4
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	if len(args) > 0 {
		switch args[0] {
		case "validate":
			return runValidate(args[1:], stdout, stderr)
		case "openapi":
			return runOpenAPI(stdout, stderr)
		case "set-password":
			return runSetPassword(args[1:], stdout, stderr)
		}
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

	bus := events.New()
	store, err := configstore.Open(configstore.Options{
		Dir:    filepath.Join(cfg.DataDir, "config"),
		Logger: log,
		// Applier: the renderer pipeline (AGT-03) replaces the default no-op.
		OnEvent: func(ev configstore.Event) { bus.Publish(string(ev.Kind), ev) },
	})
	if err != nil {
		log.Error("cannot open configuration store", "err", err)
		return exitStartup
	}
	defer store.Close()
	_, running := store.Running()
	log.Info("configuration loaded", "version", running.N, "kind", running.Kind, "hash", running.Hash[:12])
	checks.Register("config", store.Health)

	components := 2
	errCh := make(chan error, 4)
	go func() { errCh <- wrap("health server", hs.Serve(ctx)) }()
	go func() { errCh <- wrap("vpp connection manager", vpp.Run(ctx)) }()
	go publishVPPState(ctx, vpp, bus)

	if !cfg.API.Disabled {
		serveAPI, err := setupAPI(cfg, log, store, bus, checks)
		if err != nil {
			log.Error("cannot start management API", "err", err)
			return exitStartup
		}
		components++
		go func() { errCh <- wrap("management api", serveAPI(ctx)) }()
	}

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

	// Drain the remaining components with a bounded grace period.
	timeout := time.After(10 * time.Second)
	for remaining := components - 1; remaining > 0; remaining-- {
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

// setupAPI opens the API's stores and TLS material and returns the serve function.
func setupAPI(cfg agentcfg.Config, log *slog.Logger, store *configstore.Store, bus *events.Bus, checks *health.Registry) (func(context.Context) error, error) {
	sec, err := secrets.Open(filepath.Join(cfg.DataDir, "secrets"))
	if err != nil {
		return nil, err
	}
	keys, err := auth.OpenAPIKeys(filepath.Join(cfg.DataDir, "apikeys.json"))
	if err != nil {
		return nil, err
	}
	auditLog, err := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{})
	if err != nil {
		return nil, err
	}
	if n, err := auditLog.Verify(); err != nil {
		log.Error("audit log integrity check failed", "entries_ok", n, "err", err)
	} else {
		log.Info("audit log verified", "entries", n)
	}
	srv, err := api.New(api.Options{
		Store:           store,
		Secrets:         sec,
		Sessions:        auth.NewSessions(cfg.API.SessionTTL.Std(), cfg.API.IdleTimeout.Std()),
		APIKeys:         keys,
		Lockout:         auth.NewLockout(cfg.API.LockoutThreshold, cfg.API.LockoutDuration.Std()),
		Audit:           auditLog,
		Bus:             bus,
		Health:          checks,
		Logger:          log,
		MaxBodyBytes:    cfg.API.MaxBodyBytes,
		InsecureCookies: cfg.API.InsecureHTTP,
	})
	if err != nil {
		return nil, err
	}
	var tlsConf *tls.Config
	if !cfg.API.InsecureHTTP {
		certFile, keyFile := cfg.API.TLSCertFile, cfg.API.TLSKeyFile
		if certFile == "" {
			certFile = filepath.Join(cfg.DataDir, "tls", "api.crt")
			keyFile = filepath.Join(cfg.DataDir, "tls", "api.key")
		}
		running, _ := store.Running()
		hosts := []string{running.System.Hostname}
		if running.System.Domain != "" {
			hosts = append(hosts, running.System.Hostname+"."+running.System.Domain)
		}
		cert, _, err := api.LoadOrCreateCertificate(certFile, keyFile, hosts, time.Now(), log)
		if err != nil {
			return nil, err
		}
		tlsConf = api.TLSConfig(cert)
	}
	ln, err := net.Listen("tcp", cfg.API.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("bind %s: %w", cfg.API.ListenAddr, err)
	}
	if port := store.RunningMeta(); port.N > 0 {
		running, _ := store.Running()
		if p := running.System.API.HTTPSPort; p != 0 && !strings.HasSuffix(cfg.API.ListenAddr, ":"+strconv.Itoa(p)) {
			log.Warn("system.api.https_port differs from api.listen_addr; the process setting wins until the renderer manages the listener", "https_port", p, "listen_addr", cfg.API.ListenAddr)
		}
	}
	return func(ctx context.Context) error {
		defer auditLog.Close()
		return srv.Serve(ctx, ln, tlsConf)
	}, nil
}

// publishVPPState turns connection-state changes into bus events for API subscribers.
func publishVPPState(ctx context.Context, vpp *vppconn.Manager, bus *events.Bus) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	last := vpp.State()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if st := vpp.State(); st != last {
				last = st
				bus.Publish("vpp.state", map[string]string{"state": st.String()})
			}
		}
	}
}

// runOpenAPI prints the OpenAPI document (used to refresh the committed copy and by CI).
func runOpenAPI(stdout, stderr *os.File) int {
	doc, err := api.GenerateOpenAPI((&api.Server{}).RouteTable())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = stdout.Write(doc)
	return exitOK
}

// runSetPassword implements "gencore-agent set-password [-config f] [-password-file f] <user>":
// console/recovery path to set a local user's password without the API. The password is read
// from -password-file or the first line of stdin.
func runSetPassword(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gencore-agent set-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "path to agent process config (JSON)")
	pwFile := fs.String("password-file", "", "read the password from this file instead of stdin")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: gencore-agent set-password [-config agent.json] [-password-file f] <user>")
		return exitConfig
	}
	user := fs.Arg(0)
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	var raw []byte
	if *pwFile != "" {
		raw, err = os.ReadFile(*pwFile)
	} else {
		if fi, _ := os.Stdin.Stat(); fi != nil && fi.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprint(stderr, "Password (input is echoed): ")
		}
		raw, err = readLine(os.Stdin)
	}
	if err != nil {
		fmt.Fprintf(stderr, "read password: %v\n", err)
		return exitConfig
	}
	password := strings.TrimRight(string(raw), "\r\n")
	log := slog.New(slog.DiscardHandler)
	store, err := configstore.Open(configstore.Options{Dir: filepath.Join(cfg.DataDir, "config"), Logger: log})
	if err != nil {
		fmt.Fprintf(stderr, "open configuration store: %v\n", err)
		return exitStartup
	}
	defer store.Close()
	running, _ := store.Running()
	var found *appconfig.AdminUser
	for i := range running.System.AdminUsers {
		if running.System.AdminUsers[i].Name == user {
			found = &running.System.AdminUsers[i]
		}
	}
	if found == nil {
		fmt.Fprintf(stderr, "user %q is not in the running configuration\n", user)
		return 1
	}
	id, ok := secrets.ParseRef(found.PasswordHash)
	if !ok {
		fmt.Fprintf(stderr, "user %q has an inline password_hash; change it to a secret:// reference first\n", user)
		return 1
	}
	if err := auth.CheckPasswordPolicy(password, user); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	sec, err := secrets.Open(filepath.Join(cfg.DataDir, "secrets"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitStartup
	}
	if err := sec.Set(id, hash); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if al, err := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{}); err == nil {
		_, _ = al.Append(audit.Entry{Actor: audit.Actor{Name: user, Method: "cli"}, Action: "auth.set_password", Target: "secret://" + id})
		_ = al.Close()
	}
	fmt.Fprintf(stdout, "password for %q stored in secret://%s\n", user, id)
	return exitOK
}

func readLine(r io.Reader) ([]byte, error) {
	var out []byte
	buf := make([]byte, 1)
	for len(out) < 4096 {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			out = append(out, buf[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}
	return out, nil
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
