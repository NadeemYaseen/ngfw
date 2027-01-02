// Command gencore-agent is the Gencore NGFW appliance control daemon.
//
// AGT-01: process skeleton, operational HTTP endpoints and VPP connection supervision.
// AGT-02: transactional configuration store under <data_dir>/config and the
// "gencore-agent validate <file>" subcommand.
// AGT-06: local management API (HTTPS REST + WebSocket events) with local users, API keys,
// roles and the hash-chained audit log; "openapi" and "set-password" subcommands.
// AGT-09: backup/restore, factory reset, snapshots. AGT-05: telemetry pipeline to ClickHouse
// with a disk-backed buffer and the device_health source.
// Renderers (AGT-03/04) and the Central link follow.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/alertblock"
	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/backup"
	"github.com/gencore/ngfw/agent/internal/bootsec"
	"github.com/gencore/ngfw/agent/internal/capture"
	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/deviceid"
	"github.com/gencore/ngfw/agent/internal/dhcpha"
	"github.com/gencore/ngfw/agent/internal/dnsfilter"
	"github.com/gencore/ngfw/agent/internal/eve"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/fqdn"
	"github.com/gencore/ngfw/agent/internal/hastate"
	"github.com/gencore/ngfw/agent/internal/hasync"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/hostident"
	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/ipsec"
	"github.com/gencore/ngfw/agent/internal/ispdns"
	"github.com/gencore/ngfw/agent/internal/keyring"
	"github.com/gencore/ngfw/agent/internal/l2guard"
	"github.com/gencore/ngfw/agent/internal/ldapdir"
	"github.com/gencore/ngfw/agent/internal/learned"
	"github.com/gencore/ngfw/agent/internal/licensing"
	"github.com/gencore/ngfw/agent/internal/linkwatch"
	"github.com/gencore/ngfw/agent/internal/livestats"
	"github.com/gencore/ngfw/agent/internal/macmap"
	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/notify"
	"github.com/gencore/ngfw/agent/internal/openvpn"
	"github.com/gencore/ngfw/agent/internal/osslot"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/prefs"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/reports"
	"github.com/gencore/ngfw/agent/internal/retention"
	"github.com/gencore/ngfw/agent/internal/routestate"
	"github.com/gencore/ngfw/agent/internal/rules"
	"github.com/gencore/ngfw/agent/internal/runner"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/agent/internal/sysinfo"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/agent/internal/threatfeed"
	"github.com/gencore/ngfw/agent/internal/tlsproxy"
	"github.com/gencore/ngfw/agent/internal/updater"
	"github.com/gencore/ngfw/agent/internal/urlcat"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/agent/internal/vppmetrics"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/agent/internal/wanmon"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/correlate"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/geoip"
	"github.com/gencore/ngfw/pkg/policy"
	"github.com/gencore/ngfw/pkg/syslogfwd"
	"github.com/gencore/ngfw/pkg/tufrepo"
	webui "github.com/gencore/ngfw/web"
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
		case "backup":
			return runBackup(args[1:], stdout, stderr)
		case "restore":
			return runRestore(args[1:], stdout, stderr)
		case "enroll":
			return runEnroll(args[1:], stdout, stderr)
		case "geoip-update":
			return runGeoIPUpdate(args[1:], stdout, stderr)
		case "hwlayout":
			return runHWLayout(args[1:], stdout, stderr)
		case "nics":
			return runNICs(args[1:], stdout, stderr)
		case "capd":
			return runCapd(args[1:], stdout, stderr)
		case "portal":
			return runPortal(args[1:], stdout, stderr)
		case "tlsproxy":
			return runTLSProxy(args[1:], stdout, stderr)
		case "privd":
			return runPrivd(args[1:], stdout, stderr)
		case "verify-bundle":
			return runVerifyBundle(args[1:], stdout, stderr)
		case "support-bundle":
			return runSupportBundle(args[1:], stdout, stderr)
		case "cloud-answers":
			return runCloudAnswers(args[1:], stdout, stderr)
		case "cpu-isolation":
			return runCPUIsolation(args[1:], stdout, stderr)
		case "setup":
			return runSetup(args[1:], stdout, stderr)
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
	if fs.NArg() > 0 {
		// An unknown subcommand (a unit of a newer release, say) must not start a second agent.
		fmt.Fprintf(stderr, "gencore-agent: unknown command %q\n", fs.Arg(0))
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
	// GencoreOS (ADR-0081 §5), before any state is opened: a new release's first start saves the
	// state as the previous release left it; the previous slot booting again restores it.
	osMgr, osOutcome := prepareOS(cfg, log)
	if err := sysinfo.DisableTHP(); err != nil {
		log.Warn("transparent huge pages not disabled for the agent", "err", err)
	}
	if l := sysinfo.SetGoMemoryLimit(); l > 0 {
		log.Info("go memory limit from the service's memory cap", "bytes", l)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	checks := health.NewRegistry()
	// Host resources and the "disk" readiness check (SYS-02): the history database is what
	// usually fills a disk.
	resources := sysinfo.New(sysinfo.Options{Paths: []string{"/", cfg.DataDir, "/var/lib/clickhouse", "/var/log"}})
	checks.Register("disk", resources.Check)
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

	// One stats-segment reader shared by the Prometheus exporter, the API and telemetry (TEL-01).
	stats := vppconn.NewStats(cfg.VPP.StatsSocket)
	defer stats.Close()
	dataplane := vppmetrics.New(vppmetrics.Options{Source: stats})
	hs.Prometheus().MustRegister(dataplane)
	// Live interface rates for the dashboard, sampled once a second (ADR-0064).
	live := livestats.New(stats, time.Second, 300)
	// Live traffic per application from gdpi's counters (DPI-03, ADR-0104).
	liveApps := livestats.NewApps(stats, 2*time.Second)

	bus := events.New()
	// SIEM forwarding of audit entries and IDS alerts (TEL-11); targets follow system.logging.remote.
	fwd := syslogfwd.New(syslogfwd.Options{Version: version.Version, Logger: log, Registerer: hs.Prometheus()})
	defer fwd.Close()
	var applier configstore.Applier = configstore.NoopApplier{}
	var pipeline *render.Pipeline
	var ruleMgr *rules.Manager
	var vppRender *vpprender.Renderer
	// Suricata's capture follows the VPP renderer, which applies first in a commit (ADR-0035).
	// Suricata restarts (rather than reloads) when VPP recreated its capture TAPs since it last
	// started: suricataGen is the capture generation it runs on.
	var suricataGen atomic.Uint64
	ids := idsHooks{
		recreated: func() bool { return vppRender != nil && vppRender.CaptureGen() != suricataGen.Load() },
		restarted: func() {
			if vppRender != nil {
				suricataGen.Store(vppRender.CaptureGen())
			}
		},
	}
	// The Zeek sensor restarts the same way when VPP recreated its TAP (ADR-0126).
	zk := newZeekLink(cfg, log)
	zk.vpp = func() *vpprender.Renderer { return vppRender }
	ids.zeekRecreated, ids.zeekRestarted = zk.recreated, zk.restarted
	gsteerOn := func() bool {
		if vppRender != nil {
			if on, known := vppRender.Gsteer(); known {
				return on
			}
		}
		_, err := os.Stat(vpprender.GsteerPlugin)
		return err == nil
	}
	// The key-encryption key first: the secret store and capture encryption need it (SEC-05).
	kek, kerr := openKeyring(cfg, log)
	if kerr != nil {
		log.Error("cannot load the key-encryption key: secrets cannot be read", "err", kerr, "dir", keysDir(cfg))
		return exitStartup
	}
	kst := kek.Status()
	log.Info("key-encryption key loaded", "protection", kst.Protection, "tpm_present", kst.TPMPresent, "detail", kst.Detail)
	migrateSecrets(cfg, log)
	// The PPPoE server (ADR-0092): RADIUS for pppd, its engine and its sessions in VPP.
	pppoeSrv, err := newPPPoEServerLink(cfg, log)
	if err != nil {
		log.Error("cannot set up the PPPoE server", "err", err)
		return exitStartup
	}
	pppoeSrv.stats = stats
	if cfg.Renderers.Enabled {
		ids.gsteer = gsteerOn
		pipeline, err = newRenderPipeline(cfg, log, ids, pppoeSrv)
		if err != nil {
			log.Error("cannot build renderer pipeline", "err", err)
			return exitStartup
		}
		// The engines the running configuration enables, and the capture writer, must be running:
		// systemd restarts most of them after a crash, Kea's own units do not (QA-05).
		checks.Register("services", func(ctx context.Context) error { return pipeline.Health(ctx, "gencore-capd.service") })
		// The ruleset manager follows the engines: it validates against the rendered suricata.yaml
		// (ADR-0037).
		ruleMgr = rules.New(rules.Options{RulesDir: filepath.Join(cfg.Renderers.Root, "/var/lib/gencore/suricata/rules"), CacheDir: filepath.Join(cfg.DataDir, "rulesets"),
			SuricataConfig: filepath.Join(cfg.Renderers.Root, "/etc/gencore/suricata/suricata.yaml"), Runner: render.ExecRunner{}, Logger: log,
			ValidateArgs: render.Suricata{AlertDir: alertSpoolDir(cfg)}.ValidateSet(), CommandSocket: render.SuricataCommandSocket})
		// The host's hostname and time zone follow the configuration (ENG-06, ADR-0076).
		applier = configstore.Chain{hostident.Applier{Run: runnerFor(cfg).CombinedOutput, Logger: log}, pipeline, ruleMgr}
	} else {
		log.Warn("engine renderers disabled (renderers.enabled=false): commits are stored but not applied to engines")
	}
	var dpLink *dataplaneLink
	// Who is logged in at which address, from RADIUS accounting (rules with users, ADR-0050).
	logins := radius.NewTable(0, nil)
	// The LDAP directory: groups of logged-in users, portal and OpenVPN passwords (ADR-0152).
	var ldapRunning atomic.Pointer[func() *appconfig.Config]
	var ldapSecret func(string) (string, error)
	if sec, err := openSecrets(cfg); err == nil {
		ldapSecret = sec.Resolve
	}
	directory := ldapdir.New(ldapdir.Options{
		Config: func() *appconfig.LDAP {
			if f := ldapRunning.Load(); f != nil {
				if c := (*f)(); c != nil && c.Identity != nil {
					return c.Identity.LDAP
				}
			}
			return nil
		},
		Secret:  ldapSecret,
		Active:  logins.Users,
		Changed: logins.Regroup,
		Logger:  log.With("component", "ldap"),
	})
	go directory.Run(ctx)
	// The PPPoE WAN client's sessions, as pppd's hooks report them (ADR-0051).
	var sessions *pppoe.Watcher
	if cfg.Dataplane.Enabled {
		sessions = pppoe.NewWatcher("", pppoeProbe(cfg))
		dpLink = setupDataplane(cfg, log, vpp, checks, hs.Prometheus(), bus, ids.restarted, zk.onTAPCreated, logins, directory, sessions, pppoeSrv)
		vppRender = dpLink.r
		// VPP first: FRR, Kea and Unbound bind to the linux-cp interfaces it creates (ADR-0026 §4).
		applier = configstore.Chain{vppRender, applier}
	} else {
		log.Warn("data plane renderer disabled (dataplane.enabled=false): commits are not programmed into VPP")
	}
	store, err := configstore.Open(configstore.Options{
		Dir:     filepath.Join(cfg.DataDir, "config"),
		Logger:  log,
		Applier: applier,
		OnEvent: func(ev configstore.Event) {
			bus.Publish(string(ev.Kind), ev)
			if n := haSync.Load(); n != nil {
				n.Kick() // the primary pushes the shared sections after each change (ADR-0122 §4)
			}
		},
	})
	if err != nil {
		log.Error("cannot open configuration store", "err", err)
		return exitStartup
	}
	if dpLink != nil {
		n, err := haSyncNode(cfg, log, store, dpLink)
		if err != nil {
			log.Error("HA configuration sync unavailable", "err", err)
		} else {
			haSync.Store(n)
			dpLink.sync = n
			go n.Run(ctx)
		}
	}
	// Alert-driven blocking in the data plane (IDS-12, ADR-0054).
	var blocker *alertblock.Blocker
	var capTrigger *capture.Trigger
	if dpLink != nil {
		sec, _ := openSecrets(cfg)
		go logins.Serve(ctx, dpLink.netns, func() radius.Settings { return radiusSettings(store, sec, log) }, log)
		blocker = alertblock.New(alertblock.Options{
			VPP: func() alertblock.VPP {
				if g := dpLink.current.Load(); g != nil {
					return g
				}
				return nil
			},
			Config:    func() *appconfig.Config { c, _ := store.Running(); return c },
			StateFile: filepath.Join(cfg.DataDir, "alertblock.json"), Logger: log, Registerer: hs.Prometheus(),
			Logins: func() map[string][]netip.Addr {
				m := map[string][]netip.Addr{}
				for _, l := range logins.Logins() {
					m[l.User] = append(m[l.User], l.IP)
				}
				return m
			},
		})
		go func() { _ = blocker.Run(ctx) }()
		// Alert-triggered capture (CAP-01, ADR-0060 §3) and what capd needs to know.
		capTrigger = capture.NewTrigger(capture.TriggerOptions{
			VPP: func() capture.VPP {
				if g := dpLink.current.Load(); g != nil {
					return g
				}
				return nil
			},
			Enabled: func() bool {
				c, _ := store.Running()
				return c != nil && slices.ContainsFunc(c.Security.CaptureProfiles, func(p appconfig.CaptureProfile) bool { return p.OnAlertOnly })
			},
			Logger: log, Registerer: hs.Prometheus(),
		})
		go func() { _ = capTrigger.Run(ctx) }()
		encryptTo := ""
		if k, err := captureKey(cfg); err == nil {
			encryptTo = capture.EncodePublic(k.PublicKey())
		} else {
			log.Error("capture encryption key unavailable: with security.capture_encrypt on, packets are not stored", "err", err)
		}
		go keepCapdConfig(ctx, captureDir(cfg), func() *appconfig.Config { c, _ := store.Running(); return c }, dpLink, encryptTo, log)
	}
	defer store.Close()
	runningCfg, running := store.Running()
	log.Info("configuration loaded", "version", running.N, "kind", running.Kind, "hash", running.Hash[:12])
	checks.Register("config", store.Health)
	zk.store = func() *configstore.Store { return store }
	checks.Register("zeek", zk.check)
	// Logins carry their user's directory groups: the appliance's own directory for the users it
	// lists (ADR-0091), else LDAP (ADR-0152).
	logins.SetDirectory(func(user string) []string {
		c, _ := store.Running()
		if c == nil || c.Identity == nil {
			return nil
		}
		for _, u := range c.Identity.Users {
			if strings.EqualFold(u.Name, user) {
				return slices.Clone(u.Groups)
			}
		}
		return directory.Groups(user)
	})
	runningNow := func() *appconfig.Config { c, _ := store.Running(); return c }
	ldapRunning.Store(&runningNow)
	pppoeSrv.running.Store(&runningNow)
	if dpLink != nil {
		dpLink.access.running.Store(&runningNow)
		go dpLink.access.serve(ctx, log)
		go dpLink.serveTLSProxy(ctx, log)
		dpLink.openvpn.running.Store(&runningNow)
	}
	if dpLink != nil {
		go watchUserExpiry(ctx, func() *appconfig.Config { c, _ := store.Running(); return c }, dpLink, log)
	}
	if vppRender != nil {
		vppRender.SetRunning(runningCfg) // reconciled by the VPP connect hook
		go vppRender.RunDriftCheck(ctx, cfg.Dataplane.DriftInterval.Std())
		// IPv6 from the ISP: delegated prefixes and learned addresses reach the firewall and the
		// router advertisements within seconds (ADR-0079).
		go vppRender.RunIPv6Watch(ctx, 5*time.Second)
		// The ISP's DNS servers for the resolver, when isp_dns asks for them (ADR-0151).
		go ispdns.New(ispdns.Options{
			Config:  func() *appconfig.Config { c, _ := store.Running(); return c },
			Learned: func() []netip.Addr { return wanDNS(vppRender, sessions) },
			Logger:  log.With("component", "ispdns"),
		}).Run(ctx, 15*time.Second)
	}
	fwd.Configure(runningCfg.System.Hostname, runningCfg.System.Logging.Remote)
	if ruleMgr != nil {
		_ = ruleMgr.Apply(ctx, runningCfg, nil)
		go ruleMgr.Run(ctx)
	}
	ret := retentionFor(cfg, log)
	applyRetention := func(c *appconfig.Config) {
		if ret == nil || c == nil {
			return
		}
		// ClickHouse may still be starting: retried on the next commit and every hour.
		actx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if err := ret.Apply(actx, c.Telemetry.Retention); err != nil {
			log.Warn("analytics retention not applied", "err", err)
		}
	}
	go func() {
		sub := bus.Subscribe(16)
		defer sub.Close()
		hourly := time.NewTicker(time.Hour)
		defer hourly.Stop()
		c, _ := store.Running()
		applyRetention(c)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hourly.C:
				c, _ := store.Running()
				applyRetention(c)
			case ev := <-sub.C():
				if ev.Type == string(configstore.EventCommitted) || ev.Type == string(configstore.EventReset) {
					c, _ := store.Running()
					fwd.Configure(c.System.Hostname, c.System.Logging.Remote)
					applyRetention(c)
				}
			}
		}
	}()
	if pipeline != nil {
		// Startup reconciles engines with the running document (design doc 07: startup = last
		// confirmed running). A failure is logged and reported; the agent keeps serving so the
		// operator can repair the configuration.
		// It runs in the background: an engine can wait for interfaces VPP creates only once the
		// agent has connected (Suricata's capture TAPs; lab run 2026-11-26), and the health
		// endpoint and the API must not wait for that.
		// An engine that fails (a service that cannot bind an address VPP has not created yet)
		// is tried again, and with it every engine after it (applyAtStartup).
		go applyAtStartup(ctx, log, store.Running,
			func(actx context.Context, c *appconfig.Config) error { return pipeline.Apply(actx, c, c) },
			5*time.Second, time.Minute)
		go repairEngines(ctx, log, store, pipeline, bus, engineRepairEvery)
	}

	components := 2
	errCh := make(chan error, 5)
	go func() { errCh <- wrap("health server", hs.Serve(ctx)) }()
	// GencoreOS (ADR-0081 §5): once ready, mark the booted slot good; a no-op on the software edition.
	go osslot.Gate{
		Exec:  runnerFor(cfg),
		Ready: func(ctx context.Context) bool { _, ok := checks.Run(ctx, 10*time.Second); return ok },
		OnGood: func() {
			o, err := osslot.Confirm(osPendingFile(cfg), osslot.DefaultCmdline)
			switch {
			case err != nil:
				log.Error("GencoreOS update record", "err", err)
			case o != nil:
				log.Info("GencoreOS update took: the new release is healthy", "version", o.Version, "slot", o.Booted)
				if osMgr != nil {
					osMgr.SetOutcome(o)
				}
			}
		},
		Log: log,
	}.Run(ctx)
	go func() { errCh <- wrap("vpp connection manager", vpp.Run(ctx)) }()
	go live.Run(ctx)
	go liveApps.Run(ctx)
	publishVPPState(vpp, bus)

	// E-mail notifications of a standalone appliance (AGT-12, ADR-0044).
	var wanStatus func() []wanmon.Status
	if dpLink != nil {
		wanStatus = dpLink.wan.Status
	}
	// SNMP's interface tables from VPP's counters (ENG-06, ADR-0080).
	startSNMP(ctx, cfg, log, store, dpLink, stats)
	// The licence (DOC-04, ADR-0132): opened before the notifier, which mails its reminders.
	lic := openLicense(cfg, log)
	if lic != nil {
		go licenseLoop(ctx, lic, log)
	}
	// The IPDR history and portal (ADR-0183).
	ipdrl, err := newIPDRLink(cfg, log, store, dpLink, logins, pppoeSrv, stats.BootTime)
	if err != nil {
		log.Error("the IPDR portal is not available", "err", err)
	}
	notifier := setupNotifier(cfg, log, store, checks, firewallFor(dpLink, stats), wanStatus, lic, ipdrl)
	subscriberEvent := notifier.Subscriber
	pppoeSrv.notify.Store(&subscriberEvent)
	go notifier.Run(ctx)
	// Scheduled reports (TEL-15, ADR-0111).
	reportSrc := reportsFor(cfg, log, store)
	if reportSrc != nil {
		go reportSrc.sched.Run(ctx)
	}

	if !cfg.Telemetry.Disabled {
		// L2 guard alerts (FW-14, ADR-0103): the event stream, syslog and mail.
		l2Alert := func(a l2guard.Alert) {
			bus.Publish("security.l2", a)
			sev := syslogfwd.SevWarning
			if a.Severity == l2guard.Critical {
				sev = syslogfwd.SevCritical
			}
			fwd.Send(syslogfwd.Message{Time: a.TS, Severity: sev, Kind: "l2", ID: a.Kind, Text: a.Text,
				Fields: map[string]string{"interface": a.Interface, "addr": a.Addr, "mac": a.MAC, "prev_mac": a.PrevMAC, "rate": strconv.FormatUint(a.Rate, 10)}})
			notifier.L2Alert(a.Severity == l2guard.Critical, a.Text)
		}
		runTelemetry, err := setupTelemetry(cfg, log, checks, hs.Prometheus(), stats, store, fwd, dpLink, notifier.IDSAlert, l2Alert, blocker, capTrigger, logins, zk, ipdrl)
		if err != nil {
			log.Error("cannot start telemetry pipeline", "err", err)
			return exitStartup
		}
		components++
		go func() { errCh <- wrap("telemetry pipeline", runTelemetry(ctx)) }()
	}

	// Device channel to Gencore Central once enrolled (CEN-02, ADR-0015).
	if err := central.RecoverPair(cfg.DataDir); err != nil {
		log.Error("cannot recover interrupted certificate renewal", "err", err)
	}
	updates := api.Updates{Off: "this appliance is not enrolled in Gencore Central; updates are delivered by Central rollouts"}
	var link api.CentralLink
	var tufUpdater *updater.Updater
	if cc, err := central.Open(cfg.DataDir, log); err == nil {
		link = cc
		checks.Register("central", cc.Health)
		cc.SetApplier(storeApplier{store})
		if sec, err := openSecrets(cfg); err == nil {
			cc.SetSecrets(sec)
		} else {
			log.Error("Central secrets cannot be stored", "err", err)
		}
		if lic != nil {
			cc.SetLicense(lic)
		}
		u, off := setupUpdater(cfg, log, centralSource(cc), dpLink, ruleMgr, licenseGate(lic))
		if u != nil {
			cc.SetUpdater(u)
			updates = api.Updates{Source: u}
			tufUpdater = u
		} else {
			updates = api.Updates{Off: off}
		}
		components++
		go func() {
			errCh <- wrap("central device channel", cc.Run(ctx, func(ctx context.Context) enroll.Heartbeat {
				results, ok := checks.Run(ctx, 2*time.Second)
				failing := map[string]string{}
				for _, r := range results {
					if !r.OK && r.Name != "central" {
						failing[r.Name] = r.Error
					}
				}
				c, meta := store.Running()
				return enroll.Heartbeat{AgentVersion: version.Version, RunningVersion: int64(meta.N), Hostname: c.System.Hostname, Healthy: ok || len(failing) == 0, Checks: failing,
					HA: haHeartbeat(dpLink)}
			}))
		}()
	} else if !errors.Is(err, central.ErrNotEnrolled) {
		log.Error("Central enrolment state unreadable; device channel disabled", "err", err)
	} else {
		// Not managed by Central: the update server of the configuration (ADR-0085).
		settings := mirrorSettings(store)
		if u, off := setupUpdater(cfg, log, updateSource{urls: updater.URLs(settings)}, dpLink, ruleMgr, licenseGate(lic)); u != nil {
			mirror := &updater.Mirror{U: u, Settings: settings, Log: log}
			updates = api.Updates{Source: u, Mirror: mirror}
			tufUpdater = u
			components++
			go func() { errCh <- wrap("update server checks", mirror.Run(ctx)) }()
		} else {
			updates = api.Updates{Off: off}
		}
	}

	// GencoreOS (ADR-0081): a rolled-back update goes out of the updater's record; uploads from
	// the web UI.
	var osAPI api.OSSource
	if osMgr != nil {
		osAPI = osMgr
		if osOutcome != nil && osOutcome.RolledBack && tufUpdater != nil {
			if running, err := tufUpdater.Revert(tufrepo.ClassOS, osOutcome.Version); err != nil {
				log.Error("updater record after the rollback", "err", err)
			} else {
				log.Info("updater record back to the running release", "version", running)
			}
		}
	}
	if !cfg.API.Disabled {
		serveAPI, err := setupAPI(cfg, log, store, bus, checks, dataplane, live, liveApps, fwd, updates, link, firewallFor(dpLink, stats), rulesetsFor(ruleMgr), notifier, diagnosticsFor(dpLink, stats, cfg.Dataplane.Netns, runnerFor(cfg)), logins, directory, sessions, blocker, capturesFor(cfg, dpLink, capTrigger), wanLinksFor(dpLink), haFor(dpLink), lldpFor(dpLink), ipsecFor(dpLink), osAPI, threatFeedsFor(dpLink), urlCategoriesFor(dpLink), pppoeServerFor(dpLink), reportSrc, accessFor(dpLink), openvpnLinkFor(dpLink), zk, lic, ipdrl)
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
func setupAPI(cfg agentcfg.Config, log *slog.Logger, store *configstore.Store, bus *events.Bus, checks *health.Registry, dataplane *vppmetrics.Exporter, live *livestats.Sampler, liveApps *livestats.AppSampler, fwd *syslogfwd.Forwarder, updates api.Updates, link api.CentralLink, firewall api.FirewallSource, rulesets api.RulesetSource, notifier api.NotificationTester, diag api.Diagnostics, logins *radius.Table, directory *ldapdir.Directory, sessions *pppoe.Watcher, blocker *alertblock.Blocker, captures api.CaptureSource, wanLinks func() api.WANLinksStatus, haStatus func() api.HAStatus, lldpNeighbors func(context.Context) (api.LLDPStatus, error), ipsecCtl api.IPsecControl, osAPI api.OSSource, threatFeeds func() []api.ThreatFeed, urlCategories api.URLCategorySource, pppoeServer api.PPPoEServerControl, reportSrc *reportSource, acc *accessLink, ovpn *openvpnLink, zk *zeekLink, lic *licensing.Manager, ipdrl *ipdrLink) (func(context.Context) error, error) {
	sec, err := openSecrets(cfg)
	if err != nil {
		return nil, err
	}
	keys, err := auth.OpenAPIKeys(filepath.Join(cfg.DataDir, "apikeys.json"))
	if err != nil {
		return nil, err
	}
	views, err := prefs.Open(filepath.Join(cfg.DataDir, "views.json"))
	if err != nil {
		return nil, err
	}
	auditLog, err := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{OnAppend: func(e audit.Entry) {
		fwd.Send(syslogfwd.AuditMessage(e.Time, e.Seq, e.Action, string(e.Result), e.Actor.Name, e.Actor.Role, e.Actor.Method, e.SourceIP, e.Target, e.Status, e.String()))
	}})
	if err != nil {
		return nil, err
	}
	if n, err := auditLog.Verify(); err != nil {
		log.Error("audit log integrity check failed", "entries_ok", n, "err", err)
	} else {
		log.Info("audit log verified", "entries", n)
	}
	if acc != nil {
		// Portal logins and logouts (ADR-0112 §4): the user, the client address and the outcome.
		f := func(action, user, client string, ok bool, detail string) {
			res := audit.ResultSuccess
			if !ok {
				res = audit.ResultFailure
			}
			if _, err := auditLog.Append(audit.Entry{Actor: audit.Actor{Name: user, Method: "portal"}, SourceIP: client, Action: action, Result: res, Detail: audit.JSON(map[string]string{"detail": detail})}); err != nil {
				log.Warn("audit append failed", "action", action, "err", err)
			}
		}
		acc.audit.Store(&f)
	}
	if ovpn != nil {
		// OpenVPN logins and disconnects (ADR-0113 §4).
		f := func(action, user, client string, ok bool, detail string) {
			res := audit.ResultSuccess
			if !ok {
				res = audit.ResultFailure
			}
			if _, err := auditLog.Append(audit.Entry{Actor: audit.Actor{Name: user, Method: "openvpn"}, SourceIP: client, Action: action, Result: res, Detail: audit.JSON(map[string]string{"detail": detail})}); err != nil {
				log.Warn("audit append failed", "action", action, "err", err)
			}
		}
		ovpn.audit.Store(&f)
	}
	var cgnat api.CGNATSource
	if f, ok := firewall.(firewallSource); ok {
		cgnat = f
		// RFC 7422 §3: a record whenever the deterministic mapping changes, with its parameters
		// (inside and outside prefix and mask, subscribers per address, ports each, first port;
		// no reserved ports). The audit log is hash-chained and forwarded to syslog (ADR-0140).
		rec := func(add bool, m policy.CGNATMapping) {
			if ipdrl != nil {
				ipdrl.feed.Changed(add, m)
			}
			action := "nat.cgnat_mapping_removed"
			if add {
				action = "nat.cgnat_mapping_added"
			}
			detail := map[string]any{"inside": m.Inside.String(), "outside": m.Outside.String(), "inside_mask": m.Inside.Bits(), "outside_mask": m.Outside.Bits(),
				"sharing_ratio": m.Ratio(), "ports_per_subscriber": m.Ports(), "first_port": policy.CGNATFirstPort, "reserved_ports": []int{}}
			if _, err := auditLog.Append(audit.Entry{Actor: audit.Actor{Name: "dataplane", Method: "system"}, Action: action, Target: m.Inside.String(), Result: audit.ResultSuccess, Detail: audit.JSON(detail)}); err != nil {
				log.Warn("audit append failed", "action", action, "err", err)
			}
		}
		f.dp.cgnatRecord.Store(&rec)
	}
	if blocker != nil {
		blocker.SetAudit(func(action, target string, detail any) {
			if _, err := auditLog.Append(audit.Entry{Actor: audit.Actor{Name: "ids", Method: "system"}, Action: action, Target: target, Result: audit.ResultSuccess, Detail: audit.JSON(detail)}); err != nil {
				log.Warn("audit append failed", "action", action, "err", err)
			}
		})
	}
	srv, err := api.New(api.Options{
		BootSecurity: bootsec.Reader{Run: runnerFor(cfg).CombinedOutput},
		DataPorts:    dataPortPCIs(cfg),
		Store:        store,
		Secrets:      sec,
		KeyStatus: func() keyring.Status {
			k, err := openKeyring(cfg, log)
			if err != nil {
				return keyring.Status{Detail: err.Error()}
			}
			return k.Status()
		},
		Sessions:        auth.NewSessions(cfg.API.SessionTTL.Std(), cfg.API.IdleTimeout.Std()),
		APIKeys:         keys,
		Views:           views,
		Lockout:         auth.NewLockout(cfg.API.LockoutThreshold, cfg.API.LockoutDuration.Std()),
		Audit:           auditLog,
		Bus:             bus,
		Health:          checks,
		Logger:          log,
		MaxBodyBytes:    cfg.API.MaxBodyBytes,
		InsecureCookies: cfg.API.InsecureHTTP,
		UI:              webui.FS(),
		Dataplane:       dataplane,
		LiveRates:       live,
		LiveApps:        liveApps,
		Analytics:       analyticsClient(cfg, log),
		Retention:       retentionSource(cfg, log),
		Reports:         reportSrc.api(),
		Access:          acc.api(),
		OpenVPN:         ovpn.api(),
		DeviceID:        deviceIDOrEmpty(cfg.DataDir),
		Updates:         updates,
		OS:              osAPI,
		Firewall:        firewall,
		CGNAT:           cgnat,
		IPDR:            ipdrl.service(),
		LiveClients:     liveClientsFor(firewall),
		Blocks:          blocksFor(blocker),
		Notifier:        notifier,
		Diagnostics:     diag,
		Resources:       sysinfo.New(sysinfo.Options{Paths: []string{"/", cfg.DataDir, "/var/lib/clickhouse", "/var/log"}}).Read,
		Routing:         routingFor(cfg),
		PPPoE:           pppoeStatusFor(store, sessions),
		PPPoEServer:     pppoeServer,
		WANLinks:        wanLinks,
		HA:              haStatus,
		LLDP:            lldpNeighbors,
		IPsec:           ipsecCtl,
		TLSInspection:   tlsControl{sec: sec, store: store},
		Bonds:           bondsFor(firewall),
		Links:           linksFor(firewall),
		Shapers:         shapersFor(firewall),
		Captures:        captures,
		CaptureProfileNames: func() map[string]uint8 {
			c, _ := store.Running()
			if c == nil {
				return nil
			}
			return vpprender.CaptureProfileIndex(c)
		},
		Logins:    logins.Logins,
		Directory: directory.Status,
		LDAPLookup: func(ctx context.Context, l *appconfig.LDAP, user string) (ldapdir.Result, error) {
			sec, err := openSecrets(cfg)
			if err != nil {
				return ldapdir.Result{}, fmt.Errorf("%w: %v", ldapdir.ErrUnavailable, err)
			}
			return ldapdir.Lookup(ctx, l, sec.Resolve, user)
		},
		DHCPLeases:    dhcpLeases(log, store),
		Rulesets:      rulesets,
		ThreatFeeds:   threatFeeds,
		Zeek:          zk.status,
		URLCategories: urlCategories,
		Central:       link,
		License:       licenseSource(lic),
		EngineRoot:    cfg.Renderers.Root,
		Runner:        render.ExecRunner{},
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
		go ipdrl.backfill(ctx, auditLog.Walk)
		return srv.Serve(ctx, ln, tlsConf)
	}, nil
}

// blockSource serves alert-driven blocking to the API (ADR-0054).
type blockSource struct{ b *alertblock.Blocker }

func blocksFor(b *alertblock.Blocker) api.BlockSource {
	if b == nil {
		return nil
	}
	return blockSource{b}
}

func (s blockSource) Blocks() api.BlocksInfo {
	snap := s.b.Snapshot()
	out := api.BlocksInfo{Addresses: make([]api.BlockedAddress, 0, len(snap.Addresses)), Flows: make([]api.BlockedFlow, 0, len(snap.Flows)), Stats: api.BlockStats(snap.Stats)}
	for _, a := range snap.Addresses {
		var until *time.Time
		if !a.Until.IsZero() {
			u := a.Until
			until = &u
		}
		out.Addresses = append(out.Addresses, api.BlockedAddress{Addr: a.Addr.String(), Since: a.Since, Until: until, Profile: a.Profile, Signature: a.Signature, SID: a.SID, Peer: a.Peer,
			Manual: a.Manual, Reason: a.Reason, By: a.By})
	}
	out.Users = make([]api.BlockedUser, 0, len(snap.Users))
	for _, u := range snap.Users {
		bu := api.BlockedUser{User: u.User, Since: u.Since, Reason: u.Reason, By: u.By, Addresses: make([]string, 0, len(u.Addresses))}
		if !u.Until.IsZero() {
			until := u.Until
			bu.Until = &until
		}
		for _, a := range u.Addresses {
			bu.Addresses = append(bu.Addresses, a.String())
		}
		out.Users = append(out.Users, bu)
	}
	for _, f := range snap.Flows {
		out.Flows = append(out.Flows, api.BlockedFlow(f))
	}
	return out
}

func (s blockSource) Block(ctx context.Context, a netip.Addr, until time.Time, reason, by string) error {
	err := s.b.Block(ctx, a, until, reason, by)
	if errors.Is(err, alertblock.ErrOwnAddress) {
		return api.ErrOwnAddress
	}
	return err
}

func (s blockSource) BlockUser(ctx context.Context, user string, until time.Time, reason, by string) error {
	return s.b.BlockUser(ctx, user, until, reason, by)
}

func (s blockSource) UnblockUser(ctx context.Context, user string) error {
	err := s.b.UnblockUser(ctx, user)
	if errors.Is(err, alertblock.ErrNotBlocked) {
		return api.ErrNotBlocked
	}
	return err
}

func (s blockSource) Unblock(ctx context.Context, a netip.Addr) error {
	err := s.b.Unblock(ctx, a)
	if errors.Is(err, alertblock.ErrNotBlocked) {
		return api.ErrNotBlocked
	}
	return err
}

// firewallSource serves the firewall API from the renderer, the current VPP adapter and the stats
// segment (FW-05, ADR-0030).
type firewallSource struct {
	dp    *dataplaneLink
	stats *vppconn.Stats
}

func firewallFor(dp *dataplaneLink, stats *vppconn.Stats) api.FirewallSource {
	if dp == nil {
		return nil // keep the interface nil: the API then answers dataplane.unavailable
	}
	return firewallSource{dp: dp, stats: stats}
}

// liveClientsFor serves per-client rates from the same VPP connection (ADR-0064 §2).
func liveClientsFor(fw api.FirewallSource) api.LiveClientsSource {
	if f, ok := fw.(firewallSource); ok {
		return f
	}
	return nil
}

func (f firewallSource) LiveClients(ctx context.Context, max int) ([]api.LiveClientRate, error) {
	g, err := f.vpp()
	if err != nil {
		return nil, err
	}
	rs, err := g.ClientRates(ctx, uint32(max))
	if err != nil {
		return nil, err
	}
	out := make([]api.LiveClientRate, len(rs))
	for i, c := range rs {
		out[i] = api.LiveClientRate{Addr: c.Addr, MAC: c.MAC.String(), UpBps: c.UpBps, DownBps: c.DownBps, UpPps: c.UpPps, DownPps: c.DownPps, Flows: c.Flows,
			Queue: f.dp.r.QueueOf(c.Addr, c.MAC)}
	}
	return out, nil
}

func (f firewallSource) vpp() (*vpprender.GoVPP, error) {
	if g := f.dp.current.Load(); g != nil {
		return g, nil
	}
	return nil, vpprender.ErrUnavailable
}

func (f firewallSource) RuleHits(ctx context.Context) ([]api.RuleHit, error) {
	g, err := f.vpp()
	if err != nil {
		return nil, err
	}
	raw, err := f.stats.ACLMatches(ctx)
	if err != nil {
		return nil, err
	}
	counters := make(map[uint32][]vpprender.Counter, len(raw))
	for idx, cs := range raw {
		out := make([]vpprender.Counter, len(cs))
		for k, c := range cs {
			out[k] = vpprender.Counter{Packets: c.Packets, Bytes: c.Bytes}
		}
		counters[idx] = out
	}
	blocked, err := g.AppBlocked(ctx)
	if err != nil {
		return nil, err
	}
	hits := f.dp.r.RuleHits(counters, g.ACLIndex, blocked)
	out := make([]api.RuleHit, 0, len(hits))
	for _, h := range hits {
		out = append(out, api.RuleHit{ID: h.ID, Name: h.Name, Packets: h.Packets, Bytes: h.Bytes, InPackets: h.InPackets, OutPackets: h.OutPackets,
			AppBlocked: h.AppBlocked})
	}
	return out, nil
}

func (f firewallSource) Connections(ctx context.Context) ([]api.Connection, error) {
	g, err := f.vpp()
	if err != nil {
		return nil, err
	}
	sessions, err := g.NATSessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]api.Connection, 0, len(sessions))
	type key struct {
		proto    uint8
		src, dst netip.AddrPort
	}
	natted := map[key]bool{}
	for _, s := range sessions {
		if s.TimedOut {
			continue
		}
		natted[key{s.Proto, s.Inside, s.Remote}], natted[key{s.Proto, s.Remote, s.Inside}] = true, true
		out = append(out, api.Connection{ConnectionKey: api.ConnectionKey{Proto: s.Proto, Inside: s.Inside.String(), Remote: s.Remote.String()},
			Outside: s.Outside.String(), Packets: s.Packets, Bytes: s.Bytes, IdleSeconds: s.IdleSeconds, Static: s.Static, Source: "nat"})
	}
	// The session firewall v2 tracks every connection (FW-05): those NAT does not list, which it
	// allowed. A connection judged on the inside has NAT's inside and remote; one judged after
	// NAT on the outside (ADR-0139) the remote side first.
	if st, err := g.GfwV2Stats(ctx); err != nil || !st.Available || st.Mode == vpprender.GfwV2Off {
		return out, nil
	}
	ss, err := g.GfwV2Sessions(ctx, connectionsMax)
	if err != nil {
		return nil, err
	}
	v2 := f.gfwV2Conns(g, ss)
	for k, x := range ss {
		if v2[k].Verdict != "allow" || natted[key{x.Proto, netip.AddrPortFrom(x.Src, x.SrcPort), netip.AddrPortFrom(x.Dst, x.DstPort)}] {
			continue
		}
		c := v2[k]
		out = append(out, api.Connection{ConnectionKey: api.ConnectionKey{Proto: c.Proto, Inside: c.Src, Remote: c.Dst, Session: api.SessionHandle(x.Index, x.SessionID)},
			Source: "firewall", SrcZone: c.SrcZone, DstZone: c.DstZone, Rule: c.Origin, RuleName: c.RuleName, State: c.State})
	}
	return out, nil
}

// connectionsMax bounds the connections gfw v2 lists on the Connections page.
const connectionsMax = 20000

func (f firewallSource) VPN(ctx context.Context) (api.VPNStatus, error) {
	out := api.VPNStatus{IPsec: []api.IPsecConnStatus{}, WireGuard: []api.WGPeerStatus{}, IPsecClients: []api.IPsecClient{}, IPsecProblems: []string{},
		At: time.Now().UTC()}
	if f.dp.ipsec != nil {
		ipsecStatus(f.dp.r.IPsec(), f.dp.ipsec.Status(), &out)
	}
	g, err := f.vpp()
	if err != nil {
		return out, err
	}
	st, err := g.VPNStatus(ctx)
	if err != nil {
		return out, err
	}
	for _, p := range st.WireGuard {
		w := api.WGPeerStatus{Interface: p.Interface, PublicKey: p.PublicKey, Established: p.Established}
		if p.HandshakeAge >= 0 {
			secs := int64(p.HandshakeAge / time.Second)
			w.LatestHandshake = &secs
		}
		if p.Endpoint.IsValid() {
			w.Endpoint = p.Endpoint.String()
		}
		out.WireGuard = append(out.WireGuard, w)
	}
	return out, nil
}

// ipsecStatus reports the site-to-site connections of the plan and the remote-access clients
// from what charon last listed (ADR-0077).
func ipsecStatus(plan vpprender.IPsecPlan, st ipsec.Status, out *api.VPNStatus) {
	for _, c := range plan.Conns {
		cs := api.IPsecConnStatus{Name: c.Name, Interface: c.Interface, State: "down"}
		for _, ch := range st.Children {
			if ch.Conn != ipsec.ConnName(c.Name) {
				continue
			}
			if cs.State == "down" || ch.State == "INSTALLED" {
				cs.State, cs.Remote, cs.EstablishedSeconds = ch.State, addrString(ch.Remote), ch.Established
			}
		}
		cs.Up = cs.State == "INSTALLED" && st.Running
		out.IPsec = append(out.IPsec, cs)
	}
	if plan.RemoteAccess != nil {
		for _, ch := range st.Children {
			if ch.Conn != ipsec.RemoteAccessConn || ch.State != "INSTALLED" {
				continue
			}
			for _, v := range ch.VIPs {
				out.IPsecClients = append(out.IPsecClients, api.IPsecClient{User: ch.User, Address: v.String(), Remote: addrString(ch.Remote), EstablishedSeconds: ch.Established})
			}
		}
	}
	out.IPsecProblems = append(out.IPsecProblems, st.Problems...)
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func (f firewallSource) DenyLog(ctx context.Context) (api.DenyLogStatus, error) {
	g, err := f.vpp()
	if err != nil {
		return api.DenyLogStatus{}, err
	}
	s, err := g.DenyLogStats(ctx)
	if err != nil {
		return api.DenyLogStatus{}, err
	}
	return api.DenyLogStatus{Available: s.Available, Enabled: s.Enabled, ExportReady: s.ExportReady, RecordsPerSecond: s.RecordsPerSecond,
		DedupeMs: s.DedupeMs, ACLDrops: s.ACLDrops, Logged: s.Logged, Deduplicated: s.Deduplicated, RateLimited: s.RateLimited,
		NotLogged: s.NotLogged, InspectSkipped: s.InspectSkipped, Unexported: s.Unexported}, nil
}

func (f firewallSource) GfwV2(ctx context.Context) (api.GfwV2Status, error) {
	g, err := f.vpp()
	if err != nil {
		return api.GfwV2Status{}, err
	}
	s, err := g.GfwV2Stats(ctx)
	if err != nil {
		return api.GfwV2Status{}, err
	}
	out := api.GfwV2Status{Available: s.Available, Mode: gfwV2Mode(s.Mode), MaxSessions: s.MaxSessions, Judged: s.Judged, AllowRule: s.AllowRule,
		AllowDefault: s.AllowDefault, DenyRule: s.DenyRule, DenyDefault: s.DenyDefault, ToAppliance: s.ToSelf, NoZone: s.NoDstZone, Rejudged: s.Rejudged,
		Unjudged:  api.GfwV2Unjudged{ICMPErrors: s.UnjudgedICMPError, Fragments: s.UnjudgedFragment, Other: s.UnjudgedOther, TableFull: s.UnjudgedOverflow},
		ALG:       api.GfwV2ALG{Expected: s.ALGExpected, Allowed: s.ALGAllowed, Refused: s.ALGRefused},
		DenyState: s.DenyState, Stateless: api.GfwV2Stateless{Judged: s.SPJudged, Denied: s.SPDenied}}
	if !s.Available {
		return out, nil
	}
	ds, err := g.GfwV2Denied(ctx)
	if err != nil {
		return api.GfwV2Status{}, err
	}
	fs, err := g.GfwV2Flood(ctx)
	if err != nil {
		return api.GfwV2Status{}, err
	}
	for _, z := range fs {
		class := func(i int) api.FloodClass {
			return api.FloodClass{Alarm: z.Alarm[i], Activate: z.Activate[i], Maximum: z.Maximum[i], Rate: z.Rate[i], Alarming: z.Alarming[i],
				Dropped: z.RedDrops[i] + z.MaxDrops[i]}
		}
		name := ""
		if f.dp != nil && f.dp.r != nil {
			name = f.dp.r.GfwV2ZoneName(z.Zone)
		}
		out.Flood = append(out.Flood, api.ZoneFlood{Zone: name, SYN: class(0), UDP: class(1), ICMP: class(2),
			MaxSessionsPerSource: z.MaxPerSource, SourceDrops: z.SourceDrops})
	}
	for _, d := range ds {
		c := f.gfwV2Conn(g, d.Src, d.Dst, d.SrcPort, d.DstPort, d.Proto, d.SrcZone, d.DstZone, d.ACLIndex, d.Entry, d.At)
		c.Verdict = "deny"
		out.Denied = append(out.Denied, c)
	}
	return out, nil
}

func (f firewallSource) GfwV2Sessions(ctx context.Context, max int) ([]api.GfwV2Connection, error) {
	g, err := f.vpp()
	if err != nil {
		return nil, err
	}
	ss, err := g.GfwV2Sessions(ctx, max)
	if err != nil {
		return nil, err
	}
	return f.gfwV2Conns(g, ss), nil
}

// gfwV2Conns names gfw v2's sessions by the applied configuration, one for one.
func (f firewallSource) gfwV2Conns(g *vpprender.GoVPP, ss []vpprender.GfwV2Session) []api.GfwV2Connection {
	states := []string{"embryonic", "established", "time-wait"}
	out := make([]api.GfwV2Connection, 0, len(ss))
	for _, x := range ss {
		c := f.gfwV2Conn(g, x.Src, x.Dst, x.SrcPort, x.DstPort, x.Proto, x.SrcZone, x.DstZone, x.ACLIndex, x.Entry, x.JudgedAt)
		c.Verdict = "allow"
		switch x.Verdict {
		case 3, 4:
			c.Verdict = "deny"
		case vpprender.GfwV2VerdictALG:
			c.Origin, c.RuleName = vpprender.OriginALG, ""
		case vpprender.GfwV2VerdictState:
			c.Verdict, c.Origin, c.RuleName = "deny", vpprender.OriginState, ""
		}
		if int(x.State) < len(states) {
			c.State = states[x.State]
		}
		out = append(out, c)
	}
	return out
}

// gfwV2Conn names a gfw v2 verdict by the applied configuration's zones and rules.
func (f firewallSource) gfwV2Conn(g *vpprender.GoVPP, src, dst netip.Addr, sport, dport uint16, proto, sz, dz uint8, acl, entry uint32, at time.Time) api.GfwV2Connection {
	c := api.GfwV2Connection{Src: netip.AddrPortFrom(src, sport).String(), Dst: netip.AddrPortFrom(dst, dport).String(), Proto: proto, At: at.UTC()}
	if proto == 1 || proto == 58 { // ICMP: the ACL plugin's "ports" are type and code
		c.Src, c.Dst = src.String(), dst.String()
	}
	if f.dp != nil && f.dp.r != nil {
		c.SrcZone, c.DstZone, c.Origin, c.RuleName = f.dp.r.GfwV2Verdict(sz, dz, acl, entry, g.ACLIndex)
	}
	return c
}

func gfwV2Mode(m uint8) string {
	switch m {
	case vpprender.GfwV2Shadow:
		return "shadow"
	case vpprender.GfwV2Enforce:
		return "enforce"
	}
	return "off"
}

func (f firewallSource) Bandwidth(ctx context.Context) (api.BandwidthStatus, error) {
	g, err := f.vpp()
	if err != nil {
		return api.BandwidthStatus{}, err
	}
	stats, available, err := g.QoSStats(ctx)
	if err != nil {
		return api.BandwidthStatus{}, err
	}
	out := api.BandwidthStatus{Available: available, Classes: []api.BandwidthClass{}}
	classes, rules := f.dp.r.QoSClasses()
	queues := f.dp.r.QueueClasses()
	per := map[uint8]string{vpprender.QoSPerRule: "rule", vpprender.QoSPerUser: "user", vpprender.QoSPerClient: "client"}
	for _, s := range stats {
		c, ok := classes[s.Index]
		if !ok {
			continue
		}
		b := api.BandwidthClass{Name: c.Name, Queue: queues[s.Index], Per: per[c.Per], UploadKbps: c.UpKbps, DownloadKbps: c.DownKbps, Rules: []api.BandwidthRule{},
			Budgets: s.Budgets, PassedPackets: s.PassedPackets, PassedBytes: s.PassedBytes, DroppedPackets: s.DroppedPackets, DroppedBytes: s.DroppedBytes}
		if c.DSCP != vpprender.NoDSCP {
			d := c.DSCP
			b.DSCP = &d
		}
		for _, r := range rules[s.Index] {
			b.Rules = append(b.Rules, api.BandwidthRule{ID: r.ID, Name: r.Name})
		}
		out.Classes = append(out.Classes, b)
	}
	return out, nil
}

func (f firewallSource) Inspection(ctx context.Context) (api.Inspection, error) {
	g, err := f.vpp()
	if err != nil {
		return api.Inspection{}, err
	}
	st, err := g.SteerStatus(ctx)
	if err != nil || st == nil {
		return api.Inspection{Interfaces: []api.InspectedInterface{}, At: time.Now().UTC()}, err
	}
	out := api.Inspection{Available: true, Transport: st.Transport, Healthy: st.Healthy, FailClosed: st.FailClosed, TimeoutMs: st.TimeoutMs,
		Interfaces: []api.InspectedInterface{}, Counters: api.InspectionCounters(st.Counters), At: time.Now().UTC()}
	for _, n := range slices.Sorted(maps.Keys(st.Interfaces)) {
		m := st.Interfaces[n]
		out.Interfaces = append(out.Interfaces, api.InspectedInterface{Name: n, Mode: m.Base().String(), PerRule: m.PerRule()})
	}
	out.Bypass = []api.InspectionBypass{}
	bc, err := g.BypassCounts(ctx)
	if err != nil {
		return out, err
	}
	for _, b := range bc {
		name := f.dp.r.IPSProfileName(b.Profile)
		if name == "" {
			name = fmt.Sprintf("#%d", b.Profile)
		}
		out.Bypass = append(out.Bypass, api.InspectionBypass{Profile: name, AfterMB: b.IPSBypass.Bytes >> 20, Apps: b.IPSBypass.Apps, BySize: b.BySize, ByApp: b.ByApp})
	}
	return out, nil
}

func (f firewallSource) CloseConnection(ctx context.Context, k api.ConnectionKey) error {
	g, err := f.vpp()
	if err != nil {
		return err
	}
	if k.Session != "" {
		index, id, ok := api.ParseSessionHandle(k.Session)
		if !ok {
			return fmt.Errorf("session %q: not a session handle", k.Session)
		}
		return g.GfwV2SessionClose(ctx, index, id)
	}
	in, err := netip.ParseAddrPort(k.Inside)
	if err != nil {
		return err
	}
	rem, err := netip.ParseAddrPort(k.Remote)
	if err != nil {
		return err
	}
	return g.CloseNATSession(ctx, k.Proto, in, rem)
}

// setupDataplane builds the VPP renderer (AGT-03, ADR-0026). Every (re)connect registers the
// route source again and reconciles the running configuration, so a VPP restart heals itself.
// dataplaneLink gives telemetry the renderer and the current VPP adapter: flow records are
// collected on the export link, interface indexes resolved to names, and duplicates dropped.
type dataplaneLink struct {
	r       *vpprender.Renderer
	wan     *wanmon.Monitor
	ha      *hastate.Monitor
	sync    *hasync.Node
	ipsec   *ipsec.Service
	feeds   *threatfeed.Manager
	urlcats *urlcat.Manager
	pppoe   *pppoeServerLink
	access  *accessLink
	openvpn *openvpnLink
	current *atomic.Pointer[vpprender.GoVPP]
	netns   string // path the agent opens
	flows   bool
	// cgnatRecord records det44 mapping changes in the audit log (RFC 7422 §3, ADR-0140); set
	// once the audit log is open.
	cgnatRecord *atomic.Pointer[func(add bool, m policy.CGNATMapping)]
	// tlsSink takes the TLS inspection proxy's records (ADR-0181 §6); set once telemetry is up.
	tlsSink atomic.Pointer[func([]tlsproxy.Record)]
}

func setupDataplane(cfg agentcfg.Config, log *slog.Logger, vpp *vppconn.Manager, checks *health.Registry, reg prometheus.Registerer, bus *events.Bus, idsRestarted, zeekTAPCreated func(), logins *radius.Table, directory *ldapdir.Directory, sessions *pppoe.Watcher, pppoeSrv *pppoeServerLink) *dataplaneLink {
	ports := map[string]vpprender.Port{}
	for name, p := range cfg.Dataplane.Ports {
		ports[name] = vpprender.Port{Device: p.Device, Host: p.Host, XDP: p.Driver == "af_xdp"}
	}
	current := &atomic.Pointer[vpprender.GoVPP]{}
	cgnatRecord := &atomic.Pointer[func(bool, policy.CGNATMapping)]{}
	fl := cfg.Dataplane.Flows
	// WireGuard private and pre-shared keys are secret:// references (DP-07).
	var secret vpprender.SecretFunc
	if sec, err := openSecrets(cfg); err == nil {
		secret = sec.Resolve
	} else {
		log.Warn("secret store unavailable; WireGuard keys cannot be resolved", "err", err)
	}
	// FQDN address objects (FW-04, ADR-0043): resolved by the agent, refreshed every minute.
	names := fqdn.New(fqdn.Options{Logger: log})
	// Country address objects use the DB-IP Lite data (FW-04, ADR-0043 addendum).
	var countries func(string) []netip.Prefix
	if h := geoHolder(cfg, log); h != nil {
		countries = h.CountryPrefixes
	}
	// Threat-intelligence IP feeds (ENG-05, ADR-0088): feed address objects; a changed list
	// recompiles the firewall.
	var r *vpprender.Renderer
	feeds := threatfeed.New(threatfeed.Options{Dir: filepath.Join(cfg.DataDir, "feeds"), Logger: log,
		Config: func() *appconfig.Config {
			if r == nil {
				return nil
			}
			return r.RunningConfig()
		},
		Own: func(ctx context.Context) ([]netip.Addr, error) {
			g := current.Load()
			if g == nil {
				return nil, vpprender.ErrUnavailable
			}
			return g.OwnAddresses(ctx)
		},
		OnChange: func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if ops, err := r.Resync(ctx); err != nil {
				log.Warn("applying changed threat feeds failed", "err", err)
			} else {
				log.Info("threat feeds changed; firewall updated", "operations", len(ops))
			}
		},
	})
	// URL categories (DPI-09, ADR-0089): the lists app objects name, built into the database
	// gdpi maps; a new build is loaded by a resync.
	urlcats := urlcat.New(urlcat.Options{Dir: filepath.Join(cfg.DataDir, "urlcat"), Logger: log,
		Config: func() *appconfig.Config {
			if r == nil {
				return nil
			}
			return r.RunningConfig()
		},
		OnChange: func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if _, err := r.Resync(ctx); err != nil {
				log.Warn("loading the new URL category database failed", "err", err)
			}
		},
		// The categories the resolver blocks (ADR-0094): zones beside Unbound's own RPZ zones,
		// reloaded alone when their list changes.
		RPZDir:        unboundRPZDir,
		DNSCategories: render.DNSCategories,
		OnZones:       reloadUnboundZones(log, runnerFor(cfg)),
	})
	// Routes FRR learned (BGP, OSPF) place their prefixes in zones (ADR-0048).
	routes := learned.New(cfg.Dataplane.Netns)
	routes.Run = runnerFor(cfg).Output
	devices := deviceTracker(log, current)
	// Network access control (FW-15, ADR-0112): approved and logged-in devices.
	acc := newAccessLink(cfg, log, devices, directory)
	// Multi-WAN links' health (DP-18, ADR-0073 §2): probed through each link; a change re-renders
	// the links.
	wan := wanMonitor(cfg, log, bus, current, func() *vpprender.Renderer { return r })
	r = vpprender.New(vpprender.Options{
		WANHealth: wan.Healthy, HAHold: haHold,
		Ports: ports, Logger: log, Registerer: reg, IPSMemif: cfg.Dataplane.IPS.Transport == "memif", Secret: secret, FQDN: names.Lookup, MAC: devices.Lookup, Geo: countries, Feed: feeds.Networks, URLDB: urlcats.Current,
		Learned: routes.Routes, Users: logins.Addresses, Authorized: acc.authorized,
		// Per-user bandwidth budgets follow the logins (ADR-0057).
		Logins: func() map[netip.Addr]string {
			m := map[netip.Addr]string{}
			for _, l := range logins.Logins() {
				m[l.IP] = l.User
			}
			return m
		},
		PPPoE: func(name string) (vpprender.PPPoESession, bool) {
			s, ok := sessions.Session(name)
			return vpprender.PPPoESession{ID: s.ID, PeerMAC: s.PeerMAC, Local: s.Local, Peer: s.Peer}, ok
		},
		PPPoEServer:          pppoeSrv.sessions,
		OnPPPoEServerCreated: func() { pppoeSrv.tapCreated(log, cfg.Renderers.Enabled, unitControl(cfg)) },
		// Routes for the appliance's own traffic (DP-14, ADR-0026 addendum 2026-12-04).
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			if c := privdClient(cfg); c != nil {
				return c.SyncHostRoutes(netnsPath(cfg), want, rules)
			}
			return hostroute.SyncNetns(netnsPath(cfg), want, rules)
		},
		// OpenVPN's tun, which the agent keeps (ADR-0113 §3).
		Tunnels: func(want []hostroute.Tunnel) error {
			if c := privdClient(cfg); c != nil {
				return c.SyncTunnels(netnsPath(cfg), want)
			}
			return hostroute.SyncTunnels(netnsPath(cfg), want)
		},
		Flows: vpprender.FlowOptions{Enabled: !fl.Disabled, Active: uint32(fl.Active.Std() / time.Second), Passive: uint32(fl.Passive.Std() / time.Second)},
		Dataplane: func() (vpprender.Dataplane, error) {
			if g := current.Load(); g != nil {
				return g, nil
			}
			return nil, vpprender.ErrUnavailable
		},
		OnIDSCreated: func() {
			if !cfg.Renderers.Enabled {
				return // the operator runs Suricata (Demo A script); it must reopen the TAP itself
			}
			// Outside a commit (VPP restarted): a Suricata already running captures on the previous
			// TAPs, restart it; a stopped one is left to the next commit. In a commit the engine
			// pipeline restarts it (CaptureGen).
			go func() {
				unit := render.Suricata{}.Unit()
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				if err := unitControl(cfg).TryRestart(ctx, unit); err != nil {
					log.Warn("IDS mirror recreated but the IDS engine could not be restarted", "unit", unit, "err", err)
					return
				}
				idsRestarted()
				log.Info("IDS capture TAPs recreated; IDS engine restarted to capture on them", "unit", unit)
			}()
		},
		OnZeekCreated: zeekTAPCreated,
		OnCGNATMapping: func(add bool, m policy.CGNATMapping) {
			log.Info("CGNAT mapping changed", "added", add, "subscribers", m.Inside, "pool", m.Outside, "per_address", m.Ratio(), "ports", m.Ports(), "first_port", policy.CGNATFirstPort)
			if f := cgnatRecord.Load(); f != nil {
				(*f)(add, m)
			}
		},
		OnDrift: func(ops []vpprender.Op) {
			names := make([]string, 0, len(ops))
			for _, o := range ops {
				names = append(names, o.String())
			}
			bus.Publish("dataplane.drift_repaired", map[string]any{"operations": names})
		},
	})
	onGeoReload(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := r.Resync(ctx); err != nil {
			log.Warn("applying new GeoIP data to country objects failed", "err", err)
		}
	})
	go func() {
		// Rules with users (ADR-0050): re-apply when a login starts or ends.
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		last := logins.Version()
		for range t.C {
			v := logins.Version()
			if v == last {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
			if ops, err := r.Resync(ctx); err != nil {
				log.Warn("applying a login change failed", "err", err)
			} else {
				log.Info("logins changed; user rules updated", "logins", len(logins.Logins()), "operations", len(ops))
				last = v
			}
			cancel()
		}
	}()
	pppoeSrv.current = current
	go pppoeSrv.run(context.Background(), log, r, logins, bus)
	go func() {
		// PPPoE (ADR-0051): register a session in VPP as soon as pppd has it, and remove it when
		// it ends. A failed apply is retried at the next tick.
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		var applied, warned uint64
		for range t.C {
			sessions.Refresh()
			v := sessions.Version()
			if v == applied {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
			ops, err := r.Resync(ctx)
			cancel()
			if err != nil {
				if warned != v { // once per change, not every tick while VPP is away
					log.Warn("applying a PPPoE session change failed; retrying", "err", err)
					warned = v
				}
				continue
			}
			applied = v
			live := sessions.Sessions()
			for name, s := range live {
				log.Info("PPPoE session up", "interface", name, "address", s.Local, "peer", s.Peer, "session", s.ID, "operations", len(ops))
			}
			if len(live) == 0 {
				log.Info("PPPoE session down; redialling", "operations", len(ops))
			}
			bus.Publish("network", map[string]any{"pppoe": live})
		}
	}()
	go func() {
		// Time-based rules (ADR-0049): re-apply when a schedule starts or ends. Checked every 30 s,
		// so a rule takes effect within half a minute of its window.
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		last := r.ActiveSchedules(time.Now())
		for range t.C {
			now := r.ActiveSchedules(time.Now())
			if now == last {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
			if ops, err := r.Resync(ctx); err != nil {
				log.Warn("applying a schedule change failed", "err", err)
			} else {
				log.Info("schedule changed; time-based rules updated", "active", now, "operations", len(ops))
				last = now
			}
			cancel()
		}
	}()
	go func() {
		// Learned routes change with the peers: re-read every 30 s and update the zones' address
		// sets when they change. Before the first read the sets have no learned prefixes.
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for ; ; <-t.C {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			changed, err := routes.Refresh(ctx)
			switch {
			case err != nil:
				log.Debug("reading learned routes failed", "err", err)
			case changed:
				if ops, err := r.Resync(ctx); err != nil {
					log.Warn("applying learned routes to the zones failed", "err", err)
				} else {
					log.Info("learned routes changed; zone address sets updated", "routes", len(routes.Routes()), "operations", len(ops))
				}
			}
			cancel()
		}
	}()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
			if names.Refresh(ctx, r.FQDNNames()) {
				if ops, err := r.Resync(ctx); err != nil {
					log.Warn("applying new host-name addresses failed", "err", err)
				} else {
					log.Info("host-name objects resolved to new addresses; firewall updated", "operations", len(ops))
				}
			}
			cancel()
		}
	}()
	// MAC address objects follow their devices (FW-13, ADR-0072): within seconds of a new
	// address appearing in the neighbor table.
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for range t.C {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if devices.Refresh(ctx, append(r.MACs(), acc.MACs()...)) {
				if ops, err := r.Resync(ctx); err != nil {
					log.Warn("applying new device addresses failed", "err", err)
				} else {
					log.Info("devices moved to new addresses; firewall updated", "operations", len(ops))
				}
			}
			cancel()
		}
	}()
	vpp.OnConnect(func(ctx context.Context, conn *core.Connection) {
		g, err := vpprender.NewGoVPP(ctx, conn)
		if err != nil {
			log.Error("cannot prepare the VPP renderer", "err", err)
			return
		}
		g.Netns = cfg.Dataplane.Netns
		g.CustomAppsPath = filepath.Join(cfg.DataDir, "dpi", "custom-protocols.txt")
		current.Store(g)
		go func() { <-ctx.Done(); current.CompareAndSwap(g, nil) }()
		if ops, err := r.Resync(ctx); err != nil {
			log.Error("reconciling VPP after connect failed", "err", err)
		} else {
			log.Info("VPP reconciled after connect", "operations", len(ops))
			// A VPP restart recreates the linux-cp interfaces; services in the data-plane
			// namespace bound to the old ones (Kea's raw sockets, Unbound's listeners) must
			// restart to bind the new ones (lab, 2026-11-27). try-restart leaves stopped units.
			if slices.ContainsFunc(ops, func(o vpprender.Op) bool { return o.Kind == vpprender.OpAddLCP }) {
				go restartNetnsServices(log, runnerFor(cfg))
			}
		}
	})
	checks.Register("dataplane", func(context.Context) error {
		if st := r.Status(); st.LastError != "" {
			return fmt.Errorf("last VPP reconcile failed: %s", st.LastError)
		}
		return nil
	})
	// Inline inspection that cannot reach Suricata either forwards traffic uninspected or drops
	// it (ADR-0035): both are degraded service, reported to Central with the heartbeat.
	checks.Register("inspection", func(ctx context.Context) error {
		g := current.Load()
		if g == nil {
			return nil // the dataplane check reports a missing VPP
		}
		st, err := g.SteerStatus(ctx)
		if err != nil || st == nil || !st.Transport || st.Healthy {
			return nil
		}
		if st.FailClosed {
			return errors.New("the IDS/IPS engine (Suricata) is not passing packets: inspected traffic is dropped (fail-closed)")
		}
		return errors.New("the IDS/IPS engine (Suricata) is not passing packets: inspected traffic is forwarded uninspected (fail-open)")
	})
	if reg != nil {
		reg.MustRegister(inspectionCollector{current: current})
	}
	go wan.Run(context.Background())
	// Carrier changes of the data-plane ports as events (QA-05): a pulled LAN cable was reported
	// nowhere, only a monitored WAN link was.
	go linkwatch.New(linkwatch.Options{Logger: log,
		Read: func(ctx context.Context) ([]linkwatch.Link, error) {
			g := current.Load()
			if g == nil {
				return nil, errors.New("VPP is not connected")
			}
			ls, err := g.LinkStatus(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]linkwatch.Link, 0, len(ls))
			for _, l := range ls {
				out = append(out, linkwatch.Link{Name: l.Name, AdminUp: l.AdminUp, LinkUp: l.LinkUp})
			}
			return out, nil
		},
		OnChange: func(name string, up bool) {
			typ := "interface.link_up"
			if !up {
				typ = "interface.link_down"
			}
			bus.Publish(typ, map[string]any{"interface": name, "link_up": up})
		},
	}).Run(context.Background())
	// DHCP follows the active node (ADR-0122 §3): the agent steers the local Kea servers' HA
	// state with the node's VRRP state. The sockets are the renderers' defaults.
	var ha *hastate.Monitor
	dhcp := dhcpha.New(dhcpha.Options{Logger: log,
		Sockets: []string{ctlsock.Kea4, ctlsock.Kea6},
		Want: func() dhcpha.Role {
			switch ha.Status().State {
			case hastate.Active:
				return dhcpha.Serve
			case hastate.Standby:
				return dhcpha.Stand
			}
			return dhcpha.Hold
		},
	})
	ha = haMonitor(log, bus, current, r, dhcp.Kick)
	go ha.Run(context.Background())
	go dhcp.Run(context.Background())
	checks.Register("ha", func(context.Context) error {
		switch st := ha.Status(); st.State {
		case hastate.Unknown:
			return fmt.Errorf("HA state unknown: %s", st.Error)
		case hastate.Partial:
			return errors.New("HA pair split: this node holds only some of the virtual addresses (a tracked interface is down on each node)")
		}
		if n := haSync.Load(); n != nil {
			if s := n.Status(); s.Error != "" {
				return fmt.Errorf("HA configuration sync: %s", s.Error)
			}
		}
		return nil
	})
	// IPv6 router advertisements (DP-06, ADR-0074): from the interfaces' linux-cp devices, as
	// the renderer last applied them; in an HA pair only where this node holds the virtual
	// address (ADR-0122), so a standby node withdraws itself as a router.
	ns := netnsPath(cfg)
	go radv.New(radv.Options{Logger: log,
		Interfaces: func() []radv.Interface {
			return slices.DeleteFunc(slices.Clone(r.RouterAdverts()), func(it radv.Interface) bool { return !ha.Active(it.Dev) })
		},
		Open: func(dev string) (radv.Conn, error) { return radv.Open(ns, dev) },
	}).Run(context.Background())
	// IPsec (DP-19, ADR-0077): strongSwan negotiates in the namespace, the service copies the
	// SAs it installs into VPP.
	var ipsecSecrets ipsec.SecretStore
	if sec, err := openSecrets(cfg); err == nil {
		ipsecSecrets = sec
	}
	ipsecSvc := ipsec.New(ipsec.Options{
		Socket: cfg.Dataplane.CharonSocket, Kernel: xfrmFor(cfg, ns), Plan: r.IPsec, Secrets: ipsecSecrets, Logger: log,
		// Remote-access users join the login table: user rules and flows know them (ADR-0077).
		Logins: func(m map[netip.Addr]string) { logins.SyncSource("ipsec", m) },
		VPP: func() (ipsec.Dataplane, error) {
			if g := current.Load(); g != nil {
				return g, nil
			}
			return nil, errors.New("VPP is not connected")
		},
	})
	go ipsecSvc.Run(context.Background())
	// A changed plan reaches charon within the service's poll; a reconcile (VPP restarted and
	// its SAs lost) needs a pass now.
	checks.Register("ipsec", func(context.Context) error {
		st := ipsecSvc.Status()
		if len(st.Problems) > 0 {
			return errors.New("IPsec: " + strings.Join(st.Problems, "; "))
		}
		return nil
	})
	go feeds.Run(context.Background())
	go urlcats.Run(context.Background())
	go acc.run(context.Background(), log, r, logins)
	// OpenVPN (DP-20, ADR-0113): the agent decides every login over the management socket.
	ovpn := newOpenVPNLink(cfg, log, logins, directory)
	go ovpn.run(context.Background())
	dp := &dataplaneLink{r: r, wan: wan, ha: ha, ipsec: ipsecSvc, feeds: feeds, urlcats: urlcats, pppoe: pppoeSrv, access: acc, openvpn: ovpn, current: current, netns: netnsPath(cfg), flows: !fl.Disabled, cgnatRecord: cgnatRecord}
	if reg != nil {
		reg.MustRegister(vppmetrics.NewGfwCollector(gfwCounters(dp)))
	}
	return dp
}

// haMonitor follows this node's part in an HA pair (AGT-10, ADR-0122): ha.state events, the
// status API, and the services that run only on the active node.
func haMonitor(log *slog.Logger, bus *events.Bus, current *atomic.Pointer[vpprender.GoVPP], r *vpprender.Renderer, changed func()) *hastate.Monitor {
	return hastate.New(hastate.Options{Logger: log,
		Config: func() hastate.Config {
			h := r.HA()
			return hastate.Config{Mode: h.Mode, Role: h.Role, Peer: h.Peer, Groups: h.Groups}
		},
		Read: func(ctx context.Context) ([]hastate.Group, error) {
			g := current.Load()
			if g == nil {
				return nil, errors.New("VPP is not connected")
			}
			vrs, err := g.VRRPStatus(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]hastate.Group, 0, len(vrs))
			for _, v := range vrs {
				out = append(out, hastate.Group(v))
			}
			return out, nil
		},
		OnChange: func(_, cur hastate.Status) {
			bus.Publish("ha.state", cur)
			changed()
		},
	})
}

// haSync is the configuration sync of an HA pair; the store's event hook kicks it.
var haSync atomic.Pointer[hasync.Node]

// agentStart is when the agent started: the preempt hold runs from it until the session sync
// starts (ADR-0147).
var agentStart = time.Now()

// haHold is the HA preempt hold (ADR-0147). Before the sync node exists it holds for the
// sync's default hold, so a first render does not preempt either.
func haHold() bool {
	if n := haSync.Load(); n != nil {
		return n.HoldPreempt()
	}
	return time.Since(agentStart) < time.Minute
}

// haSyncNode builds the configuration sync (ADR-0122 §4): it listens and dials in the
// data-plane namespace, where the sync link is.
func haSyncNode(cfg agentcfg.Config, log *slog.Logger, store *configstore.Store, dp *dataplaneLink) (*hasync.Node, error) {
	ns := dp.netns
	sec, err := openSecrets(cfg)
	if err != nil {
		return nil, err
	}
	id, err := deviceid.Load(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	return hasync.New(hasync.Options{Logger: log, DeviceID: id, StateFile: filepath.Join(cfg.DataDir, "ha-sync.json"),
		Sessions: v2Sessions{dp}, NAT: natSessions{dp},
		// The hold ended: the VRs take preempt back (ADR-0147).
		OnHoldEnd: func() {
			if dp.r == nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if _, err := dp.r.Resync(ctx); err != nil {
				log.Warn("turning VRRP preempt back on after the HA hold failed; the drift check retries", "err", err)
			}
		},
		HAState: func() string {
			if dp.ha == nil {
				return ""
			}
			return dp.ha.Status().State
		},
		Running: func() (*appconfig.Config, uint64) {
			doc, v := store.Running()
			return doc, v.N
		},
		Commit: func(ctx context.Context, doc *appconfig.Config, message string) (uint64, error) {
			v, err := store.CommitDocument(ctx, doc, configstore.CommitOptions{Author: "ha-peer", Source: "ha-sync", Message: message})
			return v.N, err
		},
		Secret: sec.Resolve,
		SetSecret: func(ref, value string) error {
			return sec.Set(strings.TrimPrefix(ref, secrets.Scheme), value)
		},
		// In the data-plane namespace; sockets opened by privd once the agent runs without root
		// (ADR-0158 B2).
		Listen: func(addr string) (net.Listener, error) { return netns.ListenTCP(context.Background(), ns, "tcp", addr) },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return netns.DialTCP(ctx, ns, network, addr)
		},
	}), nil
}

// v2Sessions is gfw v2's session table for the HA session sync (AGT-11, ADR-0141).
type v2Sessions struct{ dp *dataplaneLink }

// Export lists the established TCP and UDP connections gfw v2 allowed: one page from SFDP
// index start on, of those judged at or after since (ADR-0180).
func (s v2Sessions) Export(ctx context.Context, start uint32, max int, since time.Time) ([]hasync.Session, uint32, error) {
	g := s.dp.current.Load()
	if g == nil {
		return nil, 0, errors.New("data plane not connected")
	}
	ss, next, err := g.GfwV2SessionPage(ctx, start, max, since)
	if err != nil {
		return nil, 0, err
	}
	out := make([]hasync.Session, 0, len(ss))
	for _, x := range ss {
		allowed := x.Verdict == 1 || x.Verdict == 2 || x.Verdict == vpprender.GfwV2VerdictALG
		if x.State != 1 || !allowed || (x.Proto != 6 && x.Proto != 17) {
			continue
		}
		z := s.dp.r.GfwV2ZoneName(x.SrcZone)
		if z == "" {
			continue
		}
		out = append(out, hasync.Session{ID: x.SessionID, Judged: x.JudgedAt, Zone: z, Proto: x.Proto, Src: x.Src, Dst: x.Dst, SPort: x.SrcPort, DPort: x.DstPort})
	}
	return out, next, nil
}

// Import creates the peer's connections in gfw v2, by this node's zone indexes.
func (s v2Sessions) Import(ctx context.Context, in []hasync.Session) (hasync.ImportResult, error) {
	g := s.dp.current.Load()
	if g == nil {
		return hasync.ImportResult{}, errors.New("data plane not connected")
	}
	var res hasync.ImportResult
	batch := make([]vpprender.GfwV2Import, 0, len(in))
	for _, x := range in {
		z, ok := s.dp.r.GfwV2ZoneIndex(x.Zone)
		if !ok {
			res.Refused++
			continue
		}
		batch = append(batch, vpprender.GfwV2Import{Zone: z, Proto: x.Proto, Src: x.Src, Dst: x.Dst, SrcPort: x.SPort, DstPort: x.DPort})
	}
	i, r, f, err := g.GfwV2Import(ctx, batch)
	res.Imported, res.Refreshed, res.Refused = i, r, res.Refused+f
	return res, err
}

// gfwCounters reads gfw v2's counters for the Prometheus exporter (TEL-01).
func gfwCounters(dp *dataplaneLink) vppmetrics.GfwSource {
	return func(ctx context.Context) (vppmetrics.GfwCounters, error) {
		g := dp.current.Load()
		if g == nil {
			return vppmetrics.GfwCounters{}, errors.New("data plane not connected")
		}
		return g.GfwCounters(ctx)
	}
}

// natSessions is nat44-ed's session table for the HA session sync (AGT-11, ADR-0146).
type natSessions struct{ dp *dataplaneLink }

// ExportNAT lists the live TCP and UDP NAT sessions.
func (s natSessions) ExportNAT(ctx context.Context) ([]hasync.NATSession, error) {
	g := s.dp.current.Load()
	if g == nil {
		return nil, errors.New("data plane not connected")
	}
	ss, err := g.NATSyncSessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]hasync.NATSession, 0, len(ss))
	for _, x := range ss {
		out = append(out, hasync.NATSession{Proto: x.Proto, Inside: x.Inside, Outside: x.Outside, Remote: x.Remote, VRF: x.VRF,
			Established: x.Established})
	}
	return out, nil
}

// ExportNATPage lists a page of the live TCP and UDP NAT sessions created at or after since.
func (s natSessions) ExportNATPage(ctx context.Context, start uint64, max int, since time.Time) ([]hasync.NATSession, uint64, error) {
	g := s.dp.current.Load()
	if g == nil {
		return nil, 0, errors.New("data plane not connected")
	}
	ss, next, err := g.NATSyncPage(ctx, start, max, since)
	if errors.Is(err, vpprender.ErrNoNATPaging) {
		return nil, 0, hasync.ErrNoNATPaging
	}
	if err != nil {
		return nil, 0, err
	}
	out := make([]hasync.NATSession, 0, len(ss))
	for _, x := range ss {
		out = append(out, hasync.NATSession{Proto: x.Proto, Inside: x.Inside, Outside: x.Outside, Remote: x.Remote, VRF: x.VRF,
			Established: x.Established, Created: x.Created})
	}
	return out, next, nil
}

// ImportNAT creates the peer's NAT sessions from this node's NAT configuration.
func (s natSessions) ImportNAT(ctx context.Context, in []hasync.NATSession) (hasync.ImportResult, error) {
	g := s.dp.current.Load()
	if g == nil {
		return hasync.ImportResult{Refused: len(in)}, errors.New("data plane not connected")
	}
	batch := make([]vpprender.NATSyncSession, len(in))
	for k, x := range in {
		batch[k] = vpprender.NATSyncSession{Proto: x.Proto, Inside: x.Inside, Outside: x.Outside, Remote: x.Remote, VRF: x.VRF,
			Established: x.Established}
	}
	i, r, f, err := g.NATSyncImport(ctx, batch)
	return hasync.ImportResult{Imported: i, Refreshed: r, Refused: f}, err
}

// haHeartbeat is the HA state reported to Central (nil standalone).
func haHeartbeat(dp *dataplaneLink) *enroll.HAState {
	if dp == nil || dp.ha == nil {
		return nil
	}
	st := dp.ha.Status()
	if st.Mode == hastate.Standalone {
		return nil
	}
	out := &enroll.HAState{Role: st.Role, State: st.State, Peer: st.Peer, Since: st.Since}
	if dp.sync != nil {
		s := dp.sync.Status()
		out.InSync, out.SyncError = s.InSync && s.Error == "", s.Error
	}
	return out
}

// haFor reports the HA state and the configuration sync (ADR-0122).
func haFor(dp *dataplaneLink) func() api.HAStatus {
	if dp == nil {
		return nil
	}
	return func() api.HAStatus {
		out := api.HAStatus{Status: dp.ha.Status()}
		if dp.sync != nil && out.Mode != hastate.Standalone {
			st := dp.sync.Status()
			out.Sync = &st
			ss := dp.sync.SessionStatus()
			out.Sessions = &ss
		}
		return out
	}
}

// wanMonitor probes the multi-WAN links the renderer last applied (ADR-0073 §2). A link going
// down or up is an event; the renderer then moves the link's traffic, and on a failure the
// NAT sessions holding the link's address are removed, so their flows continue on another
// link with that link's address.
func wanMonitor(cfg agentcfg.Config, log *slog.Logger, bus *events.Bus, current *atomic.Pointer[vpprender.GoVPP], renderer func() *vpprender.Renderer) *wanmon.Monitor {
	ns := netnsPath(cfg)
	return wanmon.New(wanmon.Options{Logger: log,
		Links: func() []wanmon.Link {
			r := renderer()
			if r == nil {
				return nil
			}
			var out []wanmon.Link
			for _, w := range r.WANLinks() {
				out = append(out, wanmon.Link{Name: w.Name, Dev: w.Interface, Source: w.Source, Gateway: w.Gateway, Monitor: w.Monitor})
			}
			return out
		},
		Prober: func(l wanmon.Link) (wanmon.Prober, error) { return wanmon.NewICMPProber(ns, l) },
		OnChange: func(st wanmon.Status) {
			typ := "wan.link_up"
			if !st.Up {
				typ = "wan.link_down"
			}
			bus.Publish(typ, st)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			r := renderer()
			ops, err := r.Resync(ctx)
			if err != nil {
				log.Warn("moving traffic after a WAN link change failed", "link", st.Name, "up", st.Up, "err", err)
				return
			}
			closed := 0
			if g := current.Load(); g != nil && !st.Up {
				var addr netip.Addr
				for _, w := range r.WANLinks() {
					if w.Name == st.Name {
						addr = w.Source
					}
				}
				if ss, err := g.NATSessions(ctx); err == nil && addr.IsValid() {
					for _, s := range ss {
						if s.Outside.Addr() == addr && !s.Static && g.CloseNATSession(ctx, s.Proto, s.Inside, s.Remote) == nil {
							closed++
						}
					}
				}
			}
			log.Info("WAN link change applied", "link", st.Name, "up", st.Up, "operations", len(ops), "nat_sessions_removed", closed)
		},
	})
}

// netnsPath is the data-plane namespace the agent opens.
// ipsecFor serves the IPsec CA and client control (nil interface without a data plane).
func pppoeServerFor(dp *dataplaneLink) api.PPPoEServerControl {
	if dp == nil || dp.pppoe == nil {
		return nil
	}
	return dp.pppoe
}

func ipsecFor(dp *dataplaneLink) api.IPsecControl {
	if dp == nil || dp.ipsec == nil {
		return nil
	}
	return dp.ipsec
}

func netnsPath(cfg agentcfg.Config) string {
	if cfg.Dataplane.NetnsPath != "" {
		return cfg.Dataplane.NetnsPath
	}
	return "/run/netns/" + cfg.Dataplane.Netns
}

// lldpFor reports the LLDP neighbours (ENG-06, ADR-0076).
func lldpFor(dp *dataplaneLink) func(context.Context) (api.LLDPStatus, error) {
	if dp == nil {
		return nil
	}
	return func(ctx context.Context) (api.LLDPStatus, error) {
		g := dp.current.Load()
		if g == nil {
			return api.LLDPStatus{}, errors.New("VPP is not connected")
		}
		nbs, err := g.LLDPNeighbors(ctx)
		if err != nil {
			return api.LLDPStatus{}, err
		}
		var out api.LLDPStatus
		for _, n := range nbs {
			out.Neighbors = append(out.Neighbors, api.LLDPNeighbor{Interface: n.Interface, Chassis: n.Chassis, Port: n.Port, TTLSeconds: n.TTL, AgeSeconds: n.AgeSec})
		}
		return out, nil
	}
}

// wanLinksFor reports the multi-WAN links: as applied, with their health (ADR-0073).
func wanLinksFor(dp *dataplaneLink) func() api.WANLinksStatus {
	if dp == nil {
		return nil
	}
	return func() api.WANLinksStatus {
		health := map[string]wanmon.Status{}
		for _, st := range dp.wan.Status() {
			health[st.Name] = st
		}
		out := api.WANLinksStatus{Links: []api.WANLinkState{}}
		for _, w := range dp.r.WANLinks() {
			l := api.WANLinkState{Name: w.Name, Interface: w.Interface, Weight: w.Weight, Tier: w.Tier, PolicyRoutes: w.Rules, Pinned: w.Pinned,
				LossPercent: -1, LatencyMS: -1}
			if w.Source.IsValid() {
				l.Address = w.Source.String()
			}
			if w.Gateway.IsValid() {
				l.Gateway = w.Gateway.String()
			}
			if h, ok := health[w.Name]; ok {
				l.Up, l.Since, l.Probing, l.Reason, l.Targets, l.LossPercent, l.LatencyMS = h.Up, h.Since, h.Probing, h.Reason, h.Targets, h.LossPercent, h.LatencyMS
			} else {
				l.Up, l.Reason = true, "not probed yet"
			}
			if !w.Source.IsValid() || !w.Gateway.IsValid() {
				l.Up, l.Reason = false, "no address or gateway yet"
			}
			if w.Prefix6.IsValid() {
				v6 := &api.WANLinkIPv6{Carries: w.IPv6 && l.Up, Prefix: w.Prefix6.String(), Translated: w.Translated}
				if w.Source6.IsValid() {
					v6.Address = w.Source6.String()
				}
				if w.Gateway6.IsValid() {
					v6.Gateway = w.Gateway6.String()
				}
				switch {
				case w.NoNPT:
					v6.Reason = "the data plane has no NPTv6 (npt66 plugin)"
				case !w.Gateway6.IsValid():
					v6.Reason = "no IPv6 gateway: none configured and no router advertisement yet"
				case !l.Up:
					v6.Reason = "the link is down"
				case !w.IPv6:
					v6.Reason = "NPTv6 not applied yet"
				}
				l.IPv6 = v6
			}
			out.Links = append(out.Links, l)
		}
		return out
	}
}

// pppoeStatusFor reports the configured PPPoE interfaces with their live sessions.
func pppoeStatusFor(store *configstore.Store, sessions *pppoe.Watcher) func() api.PPPoEStatus {
	if sessions == nil {
		return nil
	}
	return func() api.PPPoEStatus {
		st := api.PPPoEStatus{Interfaces: []api.PPPoEInterface{}}
		c, _ := store.Running()
		if c == nil {
			return st
		}
		errs := sessions.Errors()
		for _, pp := range c.Network.PPPoE {
			i := api.PPPoEInterface{Name: pp.Name, Source: pp.Source, State: "connecting", Error: errs[pp.Name]}
			switch s, ok := sessions.Session(pp.Name); {
			case pp.Disabled:
				i.State = "disabled"
			case ok:
				i.State, i.Session = "connected", &s
			}
			st.Interfaces = append(st.Interfaces, i)
		}
		return st
	}
}

// newRenderPipeline builds the engine renderers in application order: routing, services, VPN.
// inspectionCollector exports gsteer's state at scrape time (ADR-0035).
type inspectionCollector struct {
	current *atomic.Pointer[vpprender.GoVPP]
}

var (
	inspectionHealthyDesc = prometheus.NewDesc("gencore_inspection_healthy",
		"1 while Suricata passes packets through gsteer; absent without gsteer or without inspected zones.", nil, nil)
	inspectionPacketsDesc = prometheus.NewDesc("gencore_inspection_packets_total",
		"gsteer packet outcomes since VPP started (ADR-0035).", []string{"result"}, nil)
)

func (inspectionCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- inspectionHealthyDesc
	ch <- inspectionPacketsDesc
}

func (c inspectionCollector) Collect(ch chan<- prometheus.Metric) {
	g := c.current.Load()
	if g == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	st, err := g.SteerStatus(ctx)
	if err != nil || st == nil || !st.Transport {
		return
	}
	healthy := 0.0
	if st.Healthy {
		healthy = 1
	}
	ch <- prometheus.MustNewConstMetric(inspectionHealthyDesc, prometheus.GaugeValue, healthy)
	n := st.Counters
	for result, v := range map[string]uint64{"sent": n.Sent, "released": n.Released, "dropped": n.Dropped,
		"released_unhealthy": n.ReleasedUnhealthy, "dropped_unhealthy": n.DroppedUnhealthy, "bypass_unhealthy": n.BypassUnhealthy,
		"overflow": n.Overflow, "duplicate": n.Duplicate, "gso": n.GSO, "copy_fail": n.CopyFail} {
		ch <- prometheus.MustNewConstMetric(inspectionPacketsDesc, prometheus.CounterValue, float64(v), result)
	}
}

// rulesetsFor adapts the ruleset manager to the API (nil keeps the interface nil).
// threatFeedsFor reports the IP feeds (ADR-0088); nil without a data plane.
func threatFeedsFor(dp *dataplaneLink) func() []api.ThreatFeed {
	if dp == nil || dp.feeds == nil {
		return nil
	}
	return func() []api.ThreatFeed {
		st := dp.feeds.Status()
		out := make([]api.ThreatFeed, len(st))
		for i, f := range st {
			out[i] = api.ThreatFeed{Name: f.Name, URL: f.URL, Source: f.Source, Networks: f.Networks, Updated: f.Updated, Checked: f.Checked, Error: f.Error}
		}
		return out
	}
}

// urlCategoriesFor reports the URL category lists (ADR-0089); nil without a data plane.
func urlCategoriesFor(dp *dataplaneLink) api.URLCategorySource {
	if dp == nil || dp.urlcats == nil {
		return nil
	}
	return func() ([]api.URLCategory, api.URLCategoryDB) {
		st, db := dp.urlcats.Status()
		out := make([]api.URLCategory, len(st))
		for i, c := range st {
			out[i] = api.URLCategory{Name: c.Name, Domains: c.Domains, Updated: c.Updated, Checked: c.Checked, Error: c.Error, DNS: c.DNS}
		}
		return out, api.URLCategoryDB{Domains: db.Domains, Categories: db.Categories, Built: db.Built, Bytes: db.Bytes, Error: db.Error}
	}
}

func rulesetsFor(m *rules.Manager) api.RulesetSource {
	if m == nil {
		return nil
	}
	return rulesetSource{m}
}

type rulesetSource struct{ m *rules.Manager }

func (r rulesetSource) Rulesets() []api.Ruleset {
	st := r.m.Status()
	out := make([]api.Ruleset, len(st))
	for i, s := range st {
		out[i] = api.Ruleset(s)
	}
	return out
}

func (r rulesetSource) Custom() api.CustomRules { return api.CustomRules(r.m.Custom()) }

// alertSpoolDir is where the agent-managed Suricata writes alerts for the agent to read with a
// cursor (ADR-0036); empty when the agent does not run Suricata (an operator's Suricata keeps
// sending alerts over the EVE socket).
func alertSpoolDir(cfg agentcfg.Config) string {
	if !cfg.Renderers.Enabled || cfg.Telemetry.EVESocket == "" {
		return ""
	}
	return filepath.Join(cfg.DataDir, "eve-alerts")
}

// idsHooks tie the Suricata engine to the VPP renderer (ADR-0035): which capture VPP uses, and
// whether VPP recreated the capture TAPs since Suricata last started.
type idsHooks struct {
	gsteer, recreated func() bool
	restarted         func()
	// The Zeek sensor's (ADR-0126): VPP recreated its TAP since it last started; it restarted.
	zeekRecreated func() bool
	zeekRestarted func()
}

func newRenderPipeline(cfg agentcfg.Config, log *slog.Logger, ids idsHooks, pppoeSrv *pppoeServerLink) (*render.Pipeline, error) {
	sec, err := openSecrets(cfg)
	if err != nil {
		return nil, err
	}
	ovpnKeys := func(o *appconfig.OpenVPNServer) (*render.OpenVPNKeys, error) { return openvpn.Keys(sec, o) }
	opts := render.Options{
		Engines: applianceEngines(cfg, ids, pppoeSrv.engine(), ovpnKeys, func() (string, string, error) { return tlsInspectionCA(sec) }),
		Root:    cfg.Renderers.Root,
		Runner:  render.ExecRunner{},
		Secret:  sec.Resolve,
		Strict:  cfg.Renderers.Strict,
		Logger:  log,
	}
	if cfg.Renderers.Privsep {
		// OS-06 step B1 (ADR-0158): privd writes the files and controls the units.
		c := privdClient(cfg)
		opts.Files, opts.Services = c, c
		// B2: sockets in the data-plane namespace too (RADIUS, WAN monitor, router
		// advertisements, PPPoE server, HA peer link, IPFIX collector).
		netns.SetOpener(c.Socket)
		// B4 (ADR-0165): the engines' control sockets, which keep their own owners and modes.
		ctlsock.SetDialer(c.DialControl)
		log.Info("engine files, units, namespace and control sockets go through privd", "socket", cfg.Renderers.PrivdSocket)
	}
	return render.New(opts)
}

// applianceEngines is the render engines in apply order. The agent renders with them, and
// privd builds its allow list from their declarations (ADR-0158), so both use this one list.
func applianceEngines(cfg agentcfg.Config, ids idsHooks, pppoeServer render.PPPoEServer, ovpnKeys func(*appconfig.OpenVPNServer) (*render.OpenVPNKeys, error), tlsCA func() (string, string, error)) []render.Engine {
	frr := render.FRR{}
	apiPort, sshPorts := cfg.HostFilterPorts()
	// Kea (_kea) and Unbound (unbound) keep their state in their packages' directories, which
	// Debian's AppArmor profiles allow.
	kea := render.Kea{HookDir: cfg.Renderers.KeaHookDir, Netns: cfg.Dataplane.Netns}
	kea6 := render.Kea6{HookDir: cfg.Renderers.KeaHookDir, Netns: cfg.Dataplane.Netns}
	unbound := render.Unbound{RPZDir: unboundRPZDir}
	ovpn := render.OpenVPN{Keys: ovpnKeys}
	suricata := render.Suricata{EVESocket: cfg.Telemetry.EVESocket, AlertDir: alertSpoolDir(cfg), Gsteer: ids.gsteer, Recreated: ids.recreated, Restarted: ids.restarted,
		Memif: cfg.Dataplane.IPS.Transport == "memif", WorkerCPUs: cfg.Dataplane.IPS.WorkerCPUs, ManagementCPU: cfg.Dataplane.IPS.ManagementCPU}
	return []render.Engine{
		// First: a service that is added is reachable when it starts, one that is removed is
		// closed before it stops (ADR-0068). Every engine serving the data-plane namespace is
		// listed here; one that is not is unreachable.
		render.DPFilter{Services: []render.Exposer{frr, kea, kea6, unbound, render.StrongSwan{}, render.Portal{}, ovpn, render.HASync{}}, IPFIXInterface: vpprender.ExportHostIf,
			TLSInterface: vpprender.TLSHostIf, TLSPort: vpprender.TLSProxyPort, TLSAddr6: vpprender.TLSHostAddr6.Addr()},
		// The host's own services (ADR-0070).
		render.MgmtFilter{Off: cfg.API.HostFilter == "off", APIPort: apiPort, SSHPorts: sshPorts},
		frr,
		kea,
		kea6,
		unbound,
		// The appliance's own time servers (ENG-06, ADR-0076).
		render.Timesyncd{},
		// The captive portal of network access control (FW-15, ADR-0112).
		render.Portal{},
		// The TLS inspection proxy, on its TAP's address (DPI-10, ADR-0181).
		render.TLSProxy{CA: tlsCA, Listen: netip.AddrPortFrom(vpprender.TLSHostAddr.Addr(), vpprender.TLSProxyPort).String(),
			Listen6: netip.AddrPortFrom(vpprender.TLSHostAddr6.Addr(), vpprender.TLSProxyPort).String(),
			// The decrypted copy goes to Suricata where its capture takes it (ADR-0182).
			IDSCopy: suricata.TakesTLSCopy},
		// Read-only SNMP in the host's namespace; IF-MIB comes from the agent (ADR-0080).
		render.SNMPD{Product: "Gencore NGFW " + version.Version, EngineSeed: machineID()},
		// pppd dials on the control tap the VPP renderer creates (ADR-0051).
		render.PPPoE{Device: vpprender.PPPoEHostIf},
		// pppoe-server on the server's control tap; pppd asks the agent (ADR-0092).
		pppoeServer,
		// IKE in strongSwan, ESP in VPP (ADR-0077): charon runs while IPsec is configured; the
		// agent's IPsec service loads it over VICI.
		render.StrongSwan{},
		// OpenVPN in the namespace on the agent's tun; the agent decides logins (ADR-0113).
		ovpn,
		suricata,
		// The optional Zeek sensor on its own VPP mirror (IDS-10, ADR-0126).
		render.Zeek{Recreated: ids.zeekRecreated, Restarted: ids.zeekRestarted},
	}
}

// setupTelemetry builds the ClickHouse writer, the disk buffer and the health source.
func setupTelemetry(cfg agentcfg.Config, log *slog.Logger, checks *health.Registry, reg *prometheus.Registry, stats *vppconn.Stats, store *configstore.Store, fwd *syslogfwd.Forwarder, dp *dataplaneLink, idsAlert func(severity int, signature, src, dst string), l2Alert func(l2guard.Alert), blocker *alertblock.Blocker, capTrigger *capture.Trigger, logins *radius.Table, zk *zeekLink, ipdrl *ipdrLink) (func(context.Context) error, error) {
	id, err := deviceid.Load(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	password := ""
	if cfg.Telemetry.PasswordFile != "" {
		b, err := os.ReadFile(cfg.Telemetry.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("telemetry password file: %w", err)
		}
		password = strings.TrimRight(string(b), "\r\n")
	}
	var sink telemetry.Sink
	if cfg.Telemetry.ViaCentral {
		cc, err := central.Open(cfg.DataDir, log)
		if err != nil {
			return nil, fmt.Errorf("telemetry.via_central needs an enrolled appliance: %w", err)
		}
		sink = cc.TelemetrySink()
		cfg.Telemetry.Correlate = false // Central correlates for gateway-fed devices (ADR-0020 §5)
		log.Info("telemetry goes through the Central ingest gateway")
	} else {
		ch, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{
			URL: cfg.Telemetry.ClickHouseURL, Database: cfg.Telemetry.Database, Username: cfg.Telemetry.Username, Password: password,
		})
		if err != nil {
			return nil, err
		}
		sink = ch
	}
	dir := ""
	if cfg.Telemetry.DiskQuotaBytes > 0 {
		dir = filepath.Join(cfg.DataDir, "telemetry")
	}
	p, err := telemetry.New(telemetry.Options{
		Sink: sink, Dir: dir, DiskQuota: cfg.Telemetry.DiskQuotaBytes, DeviceID: id, Logger: log, Registerer: reg,
	})
	if err != nil {
		return nil, err
	}
	policy := telemetry.Policy{MaxRows: cfg.Telemetry.BatchRows, MaxBytes: cfg.Telemetry.BatchBytes, FlushEvery: cfg.Telemetry.FlushInterval.Std(), DropNewest: true}
	for _, table := range []string{"flows", "session_ends", "device_health"} {
		if _, err := p.Table(table, policy); err != nil {
			return nil, err
		}
	}
	alerts := policy
	alerts.DropNewest = false
	for _, table := range []string{"ids_alerts", "dns_events", "tls_events", "http_events", "email_events", "file_events"} {
		if _, err := p.Table(table, alerts); err != nil {
			return nil, err
		}
	}
	checks.Register("telemetry", p.ReadyCheck)
	log.Info("telemetry pipeline ready", "clickhouse", cfg.Telemetry.ClickHouseURL, "device_id", id, "disk_buffer", dir)
	sources := []telemetry.Source{
		&telemetry.HealthSource{Counters: stats, Interval: cfg.Telemetry.HealthInterval.Std(), Policy: telemetry.Policy{MaxRows: 2000, FlushEvery: cfg.Telemetry.HealthInterval.Std(), DropNewest: true}},
	}
	if cfg.Telemetry.IPFIXListen != "" || dp != nil && dp.flows {
		opts := ipfix.Options{Listen: cfg.Telemetry.IPFIXListen, PEN: cfg.Telemetry.IPFIXPEN, Logger: log, Registerer: reg, Policy: policy,
			Geo: geoEnricher(cfg, log)}
		if dp != nil && dp.flows {
			// VPP exports over its export link into the dataplane netns (ADR-0029 §1).
			opts.Listen = netip.AddrPortFrom(vpprender.ExportCollector.Addr(), vpprender.ExportPort).String()
			opts.Netns = dp.netns
			opts.Resolver = func(idx uint32) string {
				if g := dp.current.Load(); g != nil {
					if n := g.Name(idx); n != "" {
						return n
					}
				}
				return fmt.Sprintf("if%d", idx)
			}
			opts.Observed = dp.r.Observed
			opts.Zone = dp.r.Zone
			// The URL categories of each flow's site (TEL-14, ADR-0089).
			opts.WebCategories = dp.urlcats.Categories
			opts.Rule = dp.r.MatchRule
			// Denied attempts name the ACL entry that denied them (ADR-0056).
			opts.DenyRule = func(acl, entry uint32) string {
				if g := dp.current.Load(); g != nil {
					return dp.r.DeniedRule(acl, entry, g.ACLIndex)
				}
				return ""
			}
		}
		// Who was logged in at the client address when the flow started (TEL-13, ADR-0055).
		opts.User = logins.UserAt
		opts.OnNAT = func(n ipfix.NATRow) {
			ts, _ := time.Parse("2006-01-02T15:04:05.000Z07:00", n.TS)
			fwd.Send(syslogfwd.NATMessage(ts, n.Event, n.Proto, unmapAddr(n.SrcAddr), n.SrcPort, unmapAddr(n.NATSrcAddr), n.NATSrcPort))
		}
		if ipdrl != nil {
			opts.Lost = ipdrl.lost
		}
		flows := ipfix.New(opts)
		if ipdrl != nil {
			ipdrl.flows = flows
		}
		sources = append(sources, flows)
	}
	if ipdrl != nil {
		sources = append(sources, ipdrl.feed)
		checks.Register("nat-log", ipdrl.feed.Health)
	}
	// DHCP leases → client_identity (TEL-05); harmless when Kea is not running.
	// Captured sessions → capture_index (CAP-03, ADR-0060 §5).
	sources = append(sources, &capture.Indexer{Store: capture.NewStore(captureDir(cfg)), Policy: policy,
		ProfileName: func(i uint8) string {
			c, _ := store.Running()
			if c == nil {
				return ""
			}
			for n, x := range vpprender.CaptureProfileIndex(c) {
				if x == i {
					return n
				}
			}
			return ""
		}})
	kea := identity.NewKeaLeases(identity.KeaOptions{
		Logger: log, Registerer: reg,
		Subnets: func() map[int]identity.Subnet { c, _ := store.Running(); return identity.SubnetsFromConfig(c) },
	})
	sources = append(sources, kea)
	if dp != nil {
		// The dynamic entries of the data plane's neighbor table.
		dynamic := func(ctx context.Context) ([]vpprender.Neighbor, error) {
			g := dp.current.Load()
			if g == nil {
				return nil, errors.New("data plane not connected")
			}
			ns, err := g.Neighbors(ctx)
			if err != nil {
				return nil, err
			}
			return slices.DeleteFunc(ns, func(n vpprender.Neighbor) bool { return n.Static }), nil
		}
		running := func() *appconfig.Config { c, _ := store.Running(); return c }
		// Clients that only the ARP and ND tables know: static addresses, IPv6 SLAAC (TEL-05).
		sources = append(sources, identity.NewNeighbors(identity.NeighborOptions{
			Logger: log, Registerer: reg, Leased: kea.Leased, Config: running,
			Neighbors: func(ctx context.Context) ([]identity.Neighbor, error) {
				ns, err := dynamic(ctx)
				out := make([]identity.Neighbor, 0, len(ns))
				for _, n := range ns {
					out = append(out, identity.Neighbor{Interface: n.Interface, Addr: n.Addr, MAC: n.MAC})
				}
				return out, err
			},
		}))
		// ARP spoofing, address conflicts and loops (FW-14, ADR-0103).
		guard := l2guard.Options{
			Logger: log, Registerer: reg, LeaseMAC: kea.LeaseMAC, Config: running, OnAlert: l2Alert,
			Internal: []netip.Prefix{vpprender.ExportSrc.Masked()},
			Neighbors: func(ctx context.Context) ([]l2guard.Neighbor, error) {
				ns, err := dynamic(ctx)
				out := make([]l2guard.Neighbor, 0, len(ns))
				for _, n := range ns {
					out = append(out, l2guard.Neighbor{Interface: n.Interface, Addr: n.Addr, MAC: n.MAC})
				}
				return out, err
			},
		}
		if stats != nil {
			guard.Errors = func(ctx context.Context) (map[string]uint64, error) {
				return stats.ErrorValues(ctx, l2guard.CounterOwnAddress, l2guard.CounterMACMoves)
			}
			// VPP counts broadcast only where detailed stats are on: the guard turns them on
			// for the LAN-side data ports, checked again every 30 s (re-created ports, VPP
			// restarts).
			var statsChecked time.Time
			var statsFor *vpprender.GoVPP
			guard.Ports = func(ctx context.Context) ([]l2guard.Port, error) {
				g := dp.current.Load()
				if g == nil {
					return nil, errors.New("data plane not connected")
				}
				watched := l2guard.StormPorts(running(), slices.Sorted(maps.Keys(cfg.Dataplane.Ports)))
				if statsFor != g || time.Since(statsChecked) > 30*time.Second {
					if err := g.EnsureDetailedStats(ctx, watched); err != nil {
						log.Debug("l2 guard: detailed interface stats", "err", err)
					} else {
						statsFor, statsChecked = g, time.Now()
					}
				}
				cs, err := stats.InterfaceCounters(ctx)
				out := make([]l2guard.Port, 0, len(cs))
				for _, c := range cs {
					if name := g.Name(c.Index); name != "" && slices.Contains(watched, name) {
						out = append(out, l2guard.Port{Name: name, RxBroadcast: c.RxBroadcast})
					}
				}
				return out, err
			}
		}
		sources = append(sources, l2guard.New(guard))
	}
	// What the resolver blocked, from Unbound's RPZ log lines (ADR-0153).
	sources = append(sources, dnsfilter.New(dnsfilter.Options{Logger: log.With("component", "dnsfilter"), Registerer: reg}))
	// The TLS inspection proxy's records (DPI-10, ADR-0181 §6).
	if dp != nil {
		web := tlsproxy.NewWebLog(reg)
		push := web.Push
		dp.tlsSink.Store(&push)
		sources = append(sources, web)
	}
	// The Zeek sensor's logs (IDS-10, ADR-0126): the collector reads nothing while Zeek is off.
	sources = append(sources, zk.newCollector(reg, policy))
	if cfg.Telemetry.EVESocket != "" {
		sources = append(sources, eve.New(eve.Options{Socket: cfg.Telemetry.EVESocket, Logger: log, Registerer: reg, AlertPolicy: alerts, EventPolicy: alerts,
			AlertDir: alertSpoolDir(cfg),
			// TLS inspection's choice applies to its decrypted copy's records too (ADR-0182).
			LogURLs: func() bool { c, _ := store.Running(); return c != nil && c.Security.TLSInspection.LogURLs },
			OnAlert: func(ev *eve.Event) {
				a := ev.Alert
				idsAlert(int(a.Severity), a.Signature, ev.SrcIP, ev.DestIP)
				if blocker != nil {
					blocker.OnAlert(ev)
				}
				if capTrigger != nil {
					capTrigger.OnAlert(ev)
				}
				fwd.Send(syslogfwd.Message{
					Severity: syslogfwd.IDSSeverity(a.Severity), Kind: "ids", ID: strconv.FormatUint(uint64(a.SignatureID), 10), Text: a.Signature,
					Fields: map[string]string{
						"src": ev.SrcIP, "sport": strconv.Itoa(int(ev.SrcPort)), "dst": ev.DestIP, "dport": strconv.Itoa(int(ev.DestPort)),
						"proto": ev.Proto, "app_proto": ev.AppProto, "category": a.Category, "action": a.Action,
						"gid": strconv.FormatUint(uint64(a.GID), 10), "rev": strconv.FormatUint(uint64(a.Rev), 10), "flow_id": strconv.FormatUint(ev.FlowID, 10),
					},
				})
			}}))
	}
	var engine *correlate.Engine
	if cfg.Telemetry.Correlate {
		engine, err = correlate.New(correlate.Options{
			URL: cfg.Telemetry.ClickHouseURL, Database: cfg.Telemetry.Database, Username: cfg.Telemetry.Username, Password: password,
			DeviceID: id, StateFile: filepath.Join(cfg.DataDir, "correlate.json"), Logger: log, Registerer: reg,
			Rules: func() map[string]string {
				c, _ := store.Running()
				out := map[string]string{}
				if c.Policy != nil {
					for _, r := range c.Policy.Rules {
						out[r.ID] = r.Name
					}
				}
				return out
			},
		})
		if err != nil {
			return nil, err
		}
	}
	return func(ctx context.Context) error {
		go p.RunSources(ctx, sources...)
		if engine != nil {
			go func() { _ = engine.Run(ctx) }()
		}
		return p.Run(ctx)
	}, nil
}

// deviceIDOrEmpty loads the appliance id, or "" when it cannot be created.
func deviceIDOrEmpty(dataDir string) string {
	id, err := deviceid.Load(dataDir)
	if err != nil {
		return ""
	}
	return id
}

// clickhouseCredentials returns the local analytics store's password (ok=false: no local store).
func clickhouseCredentials(cfg agentcfg.Config, log *slog.Logger) (string, bool) {
	if cfg.Telemetry.Disabled || cfg.Telemetry.ViaCentral {
		return "", false
	}
	if cfg.Telemetry.PasswordFile == "" {
		return "", true
	}
	b, err := os.ReadFile(cfg.Telemetry.PasswordFile)
	if err != nil {
		log.Warn("analytics disabled: cannot read password file", "err", err)
		return "", false
	}
	return strings.TrimRight(string(b), "\r\n"), true
}

// reportSource runs reports for the API and mails them on schedule (TEL-15, ADR-0111).
type reportSource struct {
	q     reports.Querier
	sched *reports.Scheduler
}

func (r *reportSource) Generate(ctx context.Context, cfg *appconfig.Config, rep appconfig.Report, p reports.Period) (*reports.Report, error) {
	return reports.Generate(ctx, r.q, cfg, rep, p, time.Now())
}

func (r *reportSource) SendNow(ctx context.Context, name string) (reports.Period, []string, error) {
	return r.sched.SendNow(ctx, name)
}

func (r *reportSource) Status() []reports.Status { return r.sched.Status() }

// api is r as the API's interface (nil without a local analytics store).
func (r *reportSource) api() api.ReportsSource {
	if r == nil {
		return nil
	}
	return r
}

// reportsFor builds the reports from the local analytics store (nil without one).
func reportsFor(cfg agentcfg.Config, log *slog.Logger, store *configstore.Store) *reportSource {
	pw, ok := clickhouseCredentials(cfg, log)
	if !ok || cfg.Telemetry.ClickHouseURL == "" {
		return nil
	}
	id, err := deviceid.Load(cfg.DataDir)
	if err != nil {
		return nil
	}
	// Reports read a month of hourly summaries at once: a longer timeout than the dashboards.
	q, err := analytics.New(analytics.Config{URL: cfg.Telemetry.ClickHouseURL, Database: cfg.Telemetry.Database, Username: cfg.Telemetry.Username,
		Password: pw, DeviceID: id, Timeout: time.Minute})
	if err != nil {
		log.Warn("reports disabled", "err", err)
		return nil
	}
	var secret func(string) (string, error)
	if sec, err := openSecrets(cfg); err == nil {
		secret = sec.Resolve
	}
	s := reports.NewScheduler(reports.Options{Query: q, Secret: secret, StateFile: filepath.Join(cfg.DataDir, "reports", "schedule.json"),
		Log: log.With("component", "reports"),
		Running: func() *appconfig.Config {
			c, _ := store.Running()
			return c
		}})
	return &reportSource{q: q, sched: s}
}

// retentionSource is retentionFor as the API's interface (a nil manager is a nil interface).
func retentionSource(cfg agentcfg.Config, log *slog.Logger) api.RetentionSource {
	if m := retentionFor(cfg, log); m != nil {
		return m
	}
	return nil
}

// retentionFor manages the local analytics store's retention (TEL-15; nil without one).
func retentionFor(cfg agentcfg.Config, log *slog.Logger) *retention.Manager {
	pw, ok := clickhouseCredentials(cfg, log)
	if !ok || cfg.Telemetry.ClickHouseURL == "" {
		return nil
	}
	return retention.New(retention.Config{URL: cfg.Telemetry.ClickHouseURL, Database: cfg.Telemetry.Database, Username: cfg.Telemetry.Username, Password: pw})
}

// analyticsClient builds the dashboard query client from the telemetry settings (nil when
// telemetry is disabled or misconfigured; the API then answers 503).
func analyticsClient(cfg agentcfg.Config, log *slog.Logger) api.AnalyticsSource {
	password, ok := clickhouseCredentials(cfg, log)
	if !ok {
		return nil // gateway-fed appliances have no local analytics store (ADR-0020 §5)
	}
	id, err := deviceid.Load(cfg.DataDir)
	if err != nil {
		log.Warn("analytics disabled: no device id", "err", err)
		return nil
	}
	c, err := analytics.New(analytics.Config{URL: cfg.Telemetry.ClickHouseURL, Database: cfg.Telemetry.Database, Username: cfg.Telemetry.Username, Password: password, DeviceID: id})
	if err != nil {
		log.Warn("analytics disabled", "err", err)
		return nil
	}
	return c
}

// publishVPPState turns connection-state changes into bus events for API subscribers. The
// manager reports each change as it happens: a VPP restart can be over within a second.
func publishVPPState(vpp *vppconn.Manager, bus *events.Bus) {
	vpp.OnState(func(st vppconn.State) {
		bus.Publish("vpp.state", map[string]string{"state": st.String()})
	})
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
	clearPW := fs.Bool("clear", false, "remove the user's password instead: with no admin password left, the web UI asks for one (initial setup)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: gencore-agent set-password [-config agent.json] [-password-file f | -clear] <user>")
		return exitConfig
	}
	user := fs.Arg(0)
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	if *clearPW {
		return clearPassword(cfg, fs.Arg(0), stdout, stderr)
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
	store, err := openStoreForCLI(cfg, false)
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
	sec, err := openSecrets(cfg)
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

// clearPassword removes user's stored password (GencoreOS first boot without an answer file sets
// a temporary one to commit the initial configuration, then clears it so the web UI's initial
// setup asks the operator; ADR-0063).
func clearPassword(cfg agentcfg.Config, user string, stdout, stderr *os.File) int {
	store, err := openStoreForCLI(cfg, false)
	if err != nil {
		fmt.Fprintf(stderr, "open configuration store: %v\n", err)
		return exitStartup
	}
	running, _ := store.Running()
	store.Close()
	for _, u := range running.System.AdminUsers {
		if u.Name != user {
			continue
		}
		id, ok := secrets.ParseRef(u.PasswordHash)
		if !ok {
			fmt.Fprintf(stderr, "user %q has an inline password_hash; nothing to clear\n", user)
			return 1
		}
		sec, err := openSecrets(cfg)
		if err == nil {
			err = sec.Delete(id)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if al, err := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{}); err == nil {
			_, _ = al.Append(audit.Entry{Actor: audit.Actor{Name: user, Method: "cli"}, Action: "auth.clear_password", Target: "secret://" + id})
			_ = al.Close()
		}
		fmt.Fprintf(stdout, "password for %q removed (secret://%s)\n", user, id)
		return exitOK
	}
	fmt.Fprintf(stderr, "user %q is not in the running configuration\n", user)
	return 1
}

// openStoreForCLI opens the store read-only (works while the agent runs; seeds nothing) or, for
// write access, exclusively (fails with ErrLocked while the agent runs).
func openStoreForCLI(cfg agentcfg.Config, write bool) (*configstore.Store, error) {
	dir := filepath.Join(cfg.DataDir, "config")
	log := slog.New(slog.DiscardHandler)
	if write {
		s, err := configstore.Open(configstore.Options{Dir: dir, Logger: log})
		if errors.Is(err, configstore.ErrLocked) {
			return nil, fmt.Errorf("%w (stop gencore-agent first, or use the API)", err)
		}
		return s, err
	}
	s, err := configstore.OpenReadOnly(dir, log)
	if errors.Is(err, configstore.ErrEmpty) {
		// First use on a fresh data dir: seed it, then reopen read-only.
		w, err := configstore.Open(configstore.Options{Dir: dir, Logger: log})
		if err != nil {
			return nil, err
		}
		_ = w.Close()
		return configstore.OpenReadOnly(dir, log)
	}
	return s, err
}

func readPassphrase(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// runGeoIPUpdate implements "gencore-agent geoip-update [-dir d]": it fetches this month's DB-IP
// Lite country and ASN files (TEL-08). The running agent picks them up within an hour.
func runGeoIPUpdate(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("geoip-update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "/var/lib/gencore/geoip", "directory for the GeoIP files (agent.json telemetry.geoip_*_file)")
	base := fs.String("base-url", geoip.DefaultBaseURL, "download location")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	month, err := geoip.Update(ctx, nil, *base, *dir, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitRunFailed
	}
	fmt.Fprintf(stdout, "GeoIP data for %s installed in %s (%s)\n", month, *dir, geoip.Attribution)
	return exitOK
}

// The DB-IP Lite data (TEL-08) is loaded once and shared by flow enrichment and country address
// objects (FW-04); it reloads hourly when the files change and then runs the reload hooks.
var (
	geoOnce  sync.Once
	geoH     *geoip.Holder
	geoMu    sync.Mutex
	geoHooks []func()
)

// geoHolder returns the shared GeoIP data, or nil when the country file does not exist.
func geoHolder(cfg agentcfg.Config, log *slog.Logger) *geoip.Holder {
	geoOnce.Do(func() {
		exists := func(p string) bool {
			if p == "" {
				return false
			}
			_, err := os.Stat(p)
			return err == nil
		}
		country, asn := cfg.Telemetry.GeoIPCountryFile, cfg.Telemetry.GeoIPASNFile
		if !exists(country) {
			country = ""
		}
		if !exists(asn) {
			asn = ""
		}
		if country == "" && asn == "" {
			log.Info("no GeoIP files: flows are not enriched and country objects are unavailable (gencore-agent geoip-update)")
			return
		}
		h := geoip.NewHolder(country, asn)
		if _, err := h.Reload(); err != nil {
			log.Warn("GeoIP load failed", "err", err)
			return
		}
		geoH = h
		go func() {
			for range time.Tick(time.Hour) {
				if ok, err := h.Reload(); err != nil {
					log.Warn("GeoIP reload failed; keeping the previous data", "err", err)
				} else if ok {
					log.Info("GeoIP data reloaded")
					geoMu.Lock()
					hooks := slices.Clone(geoHooks)
					geoMu.Unlock()
					for _, f := range hooks {
						f()
					}
				}
			}
		}()
	})
	return geoH
}

// onGeoReload registers a function run after new GeoIP data is installed.
func onGeoReload(f func()) {
	geoMu.Lock()
	geoHooks = append(geoHooks, f)
	geoMu.Unlock()
}

// geoEnricher enriches flows with country and ASN (TEL-08); nil without GeoIP data.
func geoEnricher(cfg agentcfg.Config, log *slog.Logger) func(netip.Addr) (string, uint32) {
	h := geoHolder(cfg, log)
	if h == nil {
		return nil
	}
	log.Info("flows are enriched with GeoIP data", "attribution", geoip.Attribution)
	return func(a netip.Addr) (string, uint32) {
		if !geoip.Public(a) {
			return "", 0
		}
		r := h.Lookup(a)
		return r.Country, r.ASN
	}
}

// setupUpdater builds the TUF updater for an enrolled device (AGT-08, ADR-0022 §6). Without the
// image's seed root it stays off: there is nothing to verify updates against. When it is off,
// the second result says why (shown on the appliance's updates page).
// updateSource is where the updater fetches from: Central's device channel, or an update
// server from the configuration (ADR-0085).
type updateSource struct {
	metaURL, targetsURL string
	urls                func() (string, string)
	http                *http.Client
	report              func(context.Context, enroll.UpdateStatus) error
}

func centralSource(cc *central.Client) updateSource {
	m, t := cc.TUFURLs()
	return updateSource{metaURL: m, targetsURL: t, http: cc.TransferClient(), report: cc.ReportUpdate}
}

// mirrorSettings reads system.updates of the running configuration.
func mirrorSettings(store *configstore.Store) func() (string, string) {
	return func() (string, string) {
		c, _ := store.Running()
		if u := c.System.Updates; u != nil {
			return u.Server, u.Channel
		}
		return "", ""
	}
}

func setupUpdater(cfg agentcfg.Config, log *slog.Logger, src updateSource, dp *dataplaneLink, ruleMgr *rules.Manager, gate func(string) error) (*updater.Updater, string) {
	uc := cfg.Updates
	if uc.Disabled {
		return nil, "updates are disabled in the agent configuration (updates.disabled)"
	}
	if _, err := os.Stat(uc.SeedRoot); err != nil {
		log.Info("no TUF seed root; signed updates are disabled", "seed_root", uc.SeedRoot)
		return nil, "no trusted update root at " + uc.SeedRoot + " (GencoreOS images ship it); updates cannot be verified"
	}
	installers := map[string]updater.Installer{
		tufrepo.ClassGeoIP: updater.GeoIP{Country: cfg.Telemetry.GeoIPCountryFile, ASN: cfg.Telemetry.GeoIPASNFile},
	}
	// IP feeds without a URL come from the update repository (ADR-0088 §3).
	feedsInst := updater.Feeds{Dir: filepath.Join(cfg.DataDir, "feeds", "update")}
	if dp != nil && dp.feeds != nil {
		feedsInst.OnInstalled = func(name string) { dp.feeds.Installed(name) }
	}
	// URL category lists with source update-repository (ADR-0089 §5) are feeds/urlcat/ targets.
	if dp != nil && dp.urlcats != nil {
		cats := dp.urlcats
		feedsInst.URLCategories = &updater.URLCategories{Dir: cats.UpdateDir(), Wants: cats.Wants,
			OnInstalled: cats.Installed}
	}
	installers[tufrepo.ClassFeeds] = feedsInst
	// Rule feeds without a URL come from the update repository (IDS-06, ADR-0037 addendum).
	if ruleMgr != nil {
		installers[tufrepo.ClassRulesets] = updater.Rulesets{Dir: ruleMgr.UpdateDir(), Want: ruleMgr.Wants, OnInstalled: ruleMgr.Installed}
	}
	compatible := uc.Compatible
	if compatible == "" {
		if c, err := updater.ReadCompatible(uc.RAUCSystemConf); err == nil {
			compatible = c
		}
	}
	if _, err := exec.LookPath(uc.RAUCCommand); err == nil && compatible != "" {
		installers[tufrepo.ClassOS] = updater.RAUC{Command: uc.RAUCCommand, Pending: osPendingFile(cfg), Exec: runnerFor(cfg),
			Encrypted: bootsec.Reader{}.Encrypted}
	} else {
		log.Info("RAUC not available; GencoreOS bundles will be refused", "rauc", uc.RAUCCommand, "compatible", compatible)
	}
	u, err := updater.New(updater.Options{
		Dir: filepath.Join(cfg.DataDir, "updater"), SeedRoot: uc.SeedRoot, MetadataURL: src.metaURL, TargetsURL: src.targetsURL, URLs: src.urls,
		HTTP: src.http, AgentVersion: version.Version, Compatible: compatible, Installers: installers,
		Report: src.report, RebootCommand: uc.RebootCommand, Exec: runnerFor(cfg), Log: log, Gate: gate,
	})
	if err != nil {
		log.Error("updater disabled", "err", err)
		return nil, "the updater could not start: " + err.Error()
	}
	log.Info("updater enabled", "compatible", compatible, "installed", u.Installed())
	return u, ""
}

func osPendingFile(cfg agentcfg.Config) string {
	return filepath.Join(cfg.DataDir, "updater", "os-pending.json")
}

// prepareOS settles the last GencoreOS update as far as this boot can tell (ADR-0081 §5) and
// returns the local update manager (uploads from the web UI, ADR-0081 §8), or nil on the
// software edition.
func prepareOS(cfg agentcfg.Config, log *slog.Logger) (*osslot.Manager, *osslot.Outcome) {
	if osslot.BootedSlot(osslot.DefaultCmdline) == "" {
		return nil, nil
	}
	m := &osslot.Manager{
		Command: cfg.Updates.RAUCCommand, Spool: filepath.Join(cfg.DataDir, "os-upload"), Pending: osPendingFile(cfg), Log: log,
		Exec: runnerFor(cfg), Encrypted: bootsec.Reader{}.Encrypted,
		Reboot: func(ctx context.Context) error {
			rc := cfg.Updates.RebootCommand
			if len(rc) == 0 {
				return errors.New("no reboot command configured (updates.reboot_command)")
			}
			_, err := runnerFor(cfg).CombinedOutput(ctx, rc[0], rc[1:]...)
			return err
		},
	}
	st := osslot.State{
		Dir:      cfg.DataDir,
		Snapshot: filepath.Join(filepath.Dir(filepath.Clean(cfg.DataDir)), "gencore-os", "update-snapshot"),
		// Spools, caches and captures are rebuilt or kept as they are; the audit log is
		// append-only and keeps the entries the failed release wrote.
		Skip: []string{"audit", "telemetry", "eve-alerts", "captures", "rulesets", "os-upload"},
	}
	o, err := osslot.PrepareBoot(osPendingFile(cfg), st, osslot.DefaultCmdline, osslot.DefaultBootID)
	switch {
	case err != nil:
		log.Error("GencoreOS update", "err", err)
	case o == nil:
	case o.Trying:
		log.Info("GencoreOS update starting; it is kept once the agent is ready", "version", o.Version, "slot", o.Booted, "state_saved", o.Snapshot != "")
	case o.RolledBack:
		log.Error("GencoreOS update rolled back: the new release did not become healthy, the previous one runs again",
			"failed_version", o.Version, "slot", o.Booted, "state_restored", o.Restored)
	}
	if o != nil && !o.Trying {
		m.SetOutcome(o)
	}
	return m, o
}

// storeApplier commits Central configuration (ADR-0018) with commit-confirmed so a push that
// cuts the device off from Central reverts by itself.
type storeApplier struct{ s *configstore.Store }

func (a storeApplier) RunningContentHash() string {
	c, _ := a.s.Running()
	h, _ := appconfig.ContentHash(c)
	return h
}

func (a storeApplier) Apply(ctx context.Context, doc *appconfig.Config, author, message string) (uint64, error) {
	if author == "" {
		author = "central"
	}
	v, err := a.s.CommitDocument(ctx, doc, configstore.CommitOptions{Author: author, Source: "central", Message: message, ConfirmTimeout: 10 * time.Minute})
	return v.N, err
}

func (a storeApplier) Confirm(n uint64) error { return a.s.ConfirmVersion(n) }

// Reapply commits the running document again, rendering it with changed secret values (ADR-0106).
func (a storeApplier) Reapply(ctx context.Context, message string) (uint64, error) {
	doc, _ := a.s.Running()
	v, err := a.s.CommitDocument(ctx, doc, configstore.CommitOptions{Author: "central", Source: "central", Message: message, ConfirmTimeout: 10 * time.Minute})
	return v.N, err
}

// runEnroll implements "gencore-agent enroll --central URL --token gce_… --ca-fingerprint sha256:…
// [--name n] [--serial s] [--wait 10m]". It enrols the appliance with Gencore Central; the running
// agent picks the device channel up on its next start.
func runEnroll(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "agent process config")
	url := fs.String("central", "", "Central device listener URL (https://host:8443)")
	token := fs.String("token", "", "enrolment token (gce_…)")
	tokenFile := fs.String("token-file", "", "read the enrolment token from a file instead")
	fp := fs.String("ca-fingerprint", "", "SHA-256 fingerprint of Central's device CA, as shown with the token")
	name := fs.String("name", "", "proposed device name (default: running hostname)")
	serial := fs.String("serial", "", "hardware serial (default: DMI product serial when readable)")
	wait := fs.Duration("wait", 10*time.Minute, "how long to wait for manual approval")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitConfig
		}
		*token = strings.TrimSpace(string(b))
	}
	if *url == "" || *token == "" || *fp == "" {
		fmt.Fprintln(stderr, "enroll: --central, --token (or --token-file) and --ca-fingerprint are required")
		return exitConfig
	}
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	id, err := deviceid.Load(cfg.DataDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitStartup
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	if *name == "" {
		if st, err := configstore.OpenReadOnly(filepath.Join(cfg.DataDir, "config"), log); err == nil {
			if c, _ := st.Running(); c != nil {
				*name = c.System.Hostname
			}
			_ = st.Close()
		}
	}
	if *serial == "" {
		if b, err := os.ReadFile("/sys/class/dmi/id/product_serial"); err == nil {
			*serial = strings.TrimSpace(string(b))
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = central.Enroll(ctx, central.EnrollOptions{DataDir: cfg.DataDir, URL: *url, Token: *token, CAFingerprint: *fp,
		DeviceID: id, Name: *name, Serial: *serial, Version: version.Version, Wait: *wait, Logger: log})
	if errors.Is(err, central.ErrPending) {
		fmt.Fprintln(stderr, "enrolment is awaiting approval in Central; approve it there and run this command again")
		return exitRunFailed
	}
	if err != nil {
		fmt.Fprintf(stderr, "enroll: %v\n", err)
		return exitRunFailed
	}
	fmt.Fprintf(stdout, "enrolled as device %s; restart gencore-agent to start the device channel\n", id)
	return exitOK
}

// runBackup implements "gencore-agent backup -out file [-include-secrets] [-include-history]
// [-passphrase-file f]". It reads the store read-only, so it works while the agent runs.
func runBackup(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gencore-agent backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "path to agent process config (JSON)")
	out := fs.String("out", "", "output file (default: stdout)")
	withSecrets := fs.Bool("include-secrets", false, "include secrets and API keys (requires -passphrase-file)")
	withHistory := fs.Bool("include-history", false, "include every stored version")
	ppFile := fs.String("passphrase-file", "", "encrypt the bundle with the passphrase in this file")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	pp, err := readPassphrase(*ppFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitConfig
	}
	store, err := openStoreForCLI(cfg, false)
	if err != nil {
		fmt.Fprintf(stderr, "open configuration store: %v\n", err)
		return exitStartup
	}
	defer store.Close()
	var sec *secrets.Store
	var keys *auth.APIKeys
	if *withSecrets {
		if sec, err = openSecrets(cfg); err != nil {
			fmt.Fprintln(stderr, err)
			return exitStartup
		}
		if keys, err = auth.OpenAPIKeys(filepath.Join(cfg.DataDir, "apikeys.json")); err != nil {
			fmt.Fprintln(stderr, err)
			return exitStartup
		}
	}
	data, m, err := backup.Create(store, sec, keys, backup.CreateOptions{IncludeSecrets: *withSecrets, IncludeHistory: *withHistory, Passphrase: pp, Author: "cli", AgentVersion: version.Version})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *out == "" {
		_, _ = stdout.Write(data)
	} else {
		if err := os.WriteFile(*out, data, 0o600); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "backup of %s (version %d, %d version(s), secrets=%v, encrypted=%v) written to %s\n", m.Hostname, m.Running.N, m.Versions, m.HasSecrets, m.Encrypted, *out)
	}
	return exitOK
}

// runRestore implements "gencore-agent restore [-mode candidate|commit] [-secrets] [-api-keys]
// [-passphrase-file f] <bundle>". It needs exclusive access: stop the agent first. In commit mode
// the document is recorded as a new version; engines are reconciled when the agent starts.
func runRestore(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gencore-agent restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/gencore/agent.json", "path to agent process config (JSON)")
	mode := fs.String("mode", "candidate", "candidate (review via API/UI) or commit")
	withSecrets := fs.Bool("secrets", false, "restore secrets from the bundle")
	withKeys := fs.Bool("api-keys", false, "restore API keys from the bundle")
	ppFile := fs.String("passphrase-file", "", "passphrase of an encrypted bundle")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: gencore-agent restore [-mode candidate|commit] [-secrets] [-api-keys] [-passphrase-file f] <bundle>")
		return exitConfig
	}
	cfg, err := agentcfg.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return exitConfig
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitConfig
	}
	pp, err := readPassphrase(*ppFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitConfig
	}
	payload, m, err := backup.Decode(data, pp)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	store, err := openStoreForCLI(cfg, true)
	if err != nil {
		fmt.Fprintf(stderr, "open configuration store: %v\n", err)
		return exitStartup
	}
	defer store.Close()
	sec, err := openSecrets(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitStartup
	}
	keys, err := auth.OpenAPIKeys(filepath.Join(cfg.DataDir, "apikeys.json"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitStartup
	}
	res, err := backup.Restore(context.Background(), store, sec, keys, payload, backup.RestoreOptions{
		Mode: backup.RestoreMode(*mode), RestoreSecrets: *withSecrets, RestoreAPIKeys: *withKeys, Author: "cli", Source: "cli",
		Message: fmt.Sprintf("restored from backup of %s (%s)", m.Hostname, m.CreatedAt.Format(time.RFC3339)),
	})
	if al, aerr := audit.Open(filepath.Join(cfg.DataDir, "audit"), audit.Options{}); aerr == nil {
		result := audit.ResultSuccess
		if err != nil {
			result = audit.ResultFailure
		}
		_, _ = al.Append(audit.Entry{Actor: audit.Actor{Method: "cli"}, Action: "system.restore", Target: fs.Arg(0), Result: result,
			Detail: audit.JSON(map[string]any{"bundle_host": m.Hostname, "bundle_created": m.CreatedAt, "mode": *mode, "secrets": *withSecrets})})
		_ = al.Close()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	switch {
	case res.Version != nil:
		fmt.Fprintf(stdout, "restored bundle of %s as version %d (%d secret(s), %d api key(s), %d snapshot(s))\n", m.Hostname, res.Version.N, res.SecretsRestored, res.APIKeysRestored, res.SnapshotsRestored)
	default:
		fmt.Fprintf(stdout, "restored bundle of %s as candidate with %d validation error(s); review and commit via the API or UI\n", m.Hostname, len(res.Problems.Errors()))
	}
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

// unmapAddr renders an IPv4-mapped column address (::ffff:a.b.c.d) as a.b.c.d.
func unmapAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// setupNotifier builds the e-mail notifier from the running configuration (AGT-12).
func setupNotifier(cfg agentcfg.Config, log *slog.Logger, store *configstore.Store, checks *health.Registry, fw api.FirewallSource, wan func() []wanmon.Status, lic *licensing.Manager, ipdrl *ipdrLink) *notify.Notifier {
	var secret func(string) (string, error)
	if sec, err := openSecrets(cfg); err == nil {
		secret = sec.Resolve
	} else {
		secret = func(string) (string, error) { return "", err }
	}
	o := notify.Options{
		Config: func() (appconfig.Notifications, string) {
			c, _ := store.Running()
			if c == nil {
				return appconfig.Notifications{}, ""
			}
			return c.System.Notifications, c.System.Hostname
		},
		Secret: secret,
		Health: func(ctx context.Context) []notify.Check {
			results, _ := checks.Run(ctx, 3*time.Second)
			out := make([]notify.Check, 0, len(results))
			for _, r := range results {
				out = append(out, notify.Check{Name: r.Name, OK: r.OK, Error: r.Error})
			}
			return out
		},
		Logger: log,
	}
	if ipdrl.service() != nil {
		o.Cases = ipdrl.reminders
	}
	if fw != nil {
		o.Tunnels = func(ctx context.Context) ([]notify.Tunnel, error) {
			st, err := fw.VPN(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]notify.Tunnel, 0, len(st.IPsec))
			for _, c := range st.IPsec {
				out = append(out, notify.Tunnel{Name: c.Name, Up: c.Up})
			}
			return out, nil
		}
		// Network events: the link of each enabled port and bond, each BGP session, and each
		// multi-WAN link's health (ADR-0073 §2).
		links, bgp := linksFor(fw), routingFor(cfg)
		o.Network = func(ctx context.Context) ([]notify.NetState, error) {
			c, _ := store.Running()
			if c == nil || links == nil {
				return nil, errors.New("no configuration or data plane")
			}
			ports := map[string]bool{}
			for _, i := range c.Network.Interfaces {
				if !i.Management && !i.Disabled {
					ports[i.Name] = true
				}
			}
			for _, b := range c.Network.Bonds {
				if !b.Disabled {
					ports[b.Name] = true
				}
			}
			ls, err := links(ctx)
			if err != nil {
				return nil, err
			}
			var out []notify.NetState
			for _, l := range ls {
				if ports[l.Name] && l.AdminUp { // a bond member is not owned; its bond is
					out = append(out, notify.NetState{Key: "link/" + l.Name, Name: fmt.Sprintf("link of interface %q", l.Name), Up: l.LinkUp})
				}
			}
			if bgp != nil {
				if st, err := bgp(ctx); err == nil && st.Running {
					for _, p := range st.BGP {
						name := "BGP session with " + p.Address
						if p.Description != "" {
							name += " (" + p.Description + ")"
						}
						out = append(out, notify.NetState{Key: "bgp/" + p.Family + "/" + p.Address, Name: name,
							Up: p.State == "Established", Detail: p.State})
					}
				}
			}
			if wan != nil {
				for _, w := range wan() {
					out = append(out, notify.NetState{Key: "wan/" + w.Name, Name: fmt.Sprintf("WAN link %q", w.Name), Up: w.Up, Detail: w.Reason})
				}
			}
			return out, nil
		}
	}
	if lic != nil {
		// Licence reminders (ADR-0173): ahead of expiry, in grace, at expiry, and as an
		// evaluation ends.
		o.License, o.LicenseReminded = lic.Reminder, lic.Reminded
	}
	return notify.New(o)
}

// diagnosticsSource runs troubleshooting tools in the data plane (DIAG-01, ADR-0045).
type diagnosticsSource struct {
	f     firewallSource
	netns string // name of the data-plane network namespace (ip netns)
	run   runner.Runner
}

func diagnosticsFor(dp *dataplaneLink, stats *vppconn.Stats, netns string, run runner.Runner) api.Diagnostics {
	if dp == nil {
		return nil
	}
	return diagnosticsSource{f: firewallSource{dp: dp, stats: stats}, netns: netns, run: run}
}

// inNetns runs a tool in the data-plane namespace with a deadline; the output is returned even
// when the tool exits non-zero (an unreachable host is a result, not an error).
func (d diagnosticsSource) inNetns(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := runner.Or(d.run).CombinedOutput(ctx, "ip", append([]string{"netns", "exec", d.netns, name}, args...)...)
	if len(out) > 64<<10 {
		out = out[:64<<10]
	}
	if errors.Is(err, exec.ErrNotFound) || (err != nil && len(out) == 0) {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return string(out), nil
}

func (d diagnosticsSource) Ping(ctx context.Context, host string, count int) (string, error) {
	return d.inNetns(ctx, time.Duration(count)*time.Second+5*time.Second, "ping", "-n", "-c", strconv.Itoa(count), "-W", "2", "--", host)
}

func (d diagnosticsSource) Traceroute(ctx context.Context, host string) (string, error) {
	return d.inNetns(ctx, 70*time.Second, "traceroute", "-n", "-q", "1", "-w", "2", "-m", "20", "--", host)
}

func (d diagnosticsSource) Capture(ctx context.Context, c api.CaptureRequest) ([]byte, error) {
	g, err := d.f.vpp()
	if err != nil {
		return nil, err
	}
	var host netip.Addr
	if c.Host != "" {
		host = netip.MustParseAddr(c.Host)
	}
	data, err := g.Capture(ctx, c.Interface, host, c.MaxPackets, time.Duration(c.Seconds)*time.Second)
	if errors.Is(err, vpprender.ErrCaptureBusy) {
		return nil, api.ErrCaptureBusy
	}
	return data, err
}

// netnsServices run in the data-plane namespace and bind its interfaces.
var netnsServices = []string{"kea-dhcp4-server.service", "kea-dhcp6-server.service", "unbound.service", "frr.service"}

func restartNetnsServices(log *slog.Logger, run runner.Runner) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, u := range netnsServices {
		if out, err := run.CombinedOutput(ctx, "systemctl", "try-restart", u); err != nil {
			log.Warn("restarting a data-plane service after VPP restart failed", "unit", u, "err", err, "output", strings.TrimSpace(string(out)))
		}
	}
	log.Info("data-plane services restarted on the new linux-cp interfaces", "units", netnsServices)
}

// routingFor reads FRR's state in the data-plane namespace; nil without a managed data plane.
func routingFor(cfg agentcfg.Config) func(context.Context) (*routestate.Status, error) {
	if !cfg.Dataplane.Enabled {
		return nil
	}
	rd := routestate.New(cfg.Dataplane.Netns)
	rd.Run = runnerFor(cfg).Output
	return func(ctx context.Context) (*routestate.Status, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return rd.Read(ctx)
	}
}

// bondsFor reads the bonds' state from VPP; nil without a managed data plane (the firewall
// source carries the data-plane link).
func bondsFor(fw api.FirewallSource) func(context.Context) ([]api.BondState, error) {
	src, ok := fw.(firewallSource)
	if !ok {
		return nil
	}
	dp := src.dp
	return func(ctx context.Context) ([]api.BondState, error) {
		g := dp.current.Load()
		if g == nil {
			return nil, vpprender.ErrUnavailable
		}
		bs, err := g.BondStatus(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]api.BondState, 0, len(bs))
		for _, b := range bs {
			s := api.BondState{Name: b.Name, Mode: b.Mode, ActiveMembers: b.ActiveMembers, Members: []api.BondMember{}}
			for _, m := range b.Members {
				s.Members = append(s.Members, api.BondMember{Port: m.Port, LinkUp: m.LinkUp, InUse: m.InUse, Partner: m.Partner, Defaulted: m.Defaulted})
			}
			out = append(out, s)
		}
		return out, nil
	}
}

// linksFor reads the interfaces' link state from VPP; nil without a managed data plane.
func linksFor(fw api.FirewallSource) func(context.Context) ([]api.Link, error) {
	src, ok := fw.(firewallSource)
	if !ok {
		return nil
	}
	dp := src.dp
	return func(ctx context.Context) ([]api.Link, error) {
		g := dp.current.Load()
		if g == nil {
			return nil, vpprender.ErrUnavailable
		}
		ls, err := g.LinkStatus(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]api.Link, 0, len(ls))
		for _, l := range ls {
			out = append(out, api.Link{Name: l.Name, AdminUp: l.AdminUp, LinkUp: l.LinkUp, SpeedMbps: l.SpeedMbps, MAC: l.MAC})
		}
		return out, nil
	}
}

func shapersFor(fw api.FirewallSource) func(context.Context) (api.ShapersStatus, error) {
	src, ok := fw.(firewallSource)
	if !ok {
		return nil
	}
	dp := src.dp
	return func(ctx context.Context) (api.ShapersStatus, error) {
		g := dp.current.Load()
		if g == nil {
			return api.ShapersStatus{}, vpprender.ErrUnavailable
		}
		ss, available, err := g.ShaperStats(ctx)
		if err != nil {
			return api.ShapersStatus{}, err
		}
		out := api.ShapersStatus{Available: available, Shapers: []api.ShaperState{}}
		for _, s := range ss {
			st := api.ShaperState{Interface: s.Interface, Direction: s.Direction, RateKbps: s.RateKbps, OverheadBytes: s.OverheadBytes,
				Thread: s.Thread, LimitBytes: s.LimitBytes, Classes: []api.ShaperClass{}}
			for _, t := range s.Tins {
				st.Classes = append(st.Classes, api.ShaperClass{Class: string(t.Class), SentPackets: t.SentPackets, SentBytes: t.SentBytes,
					CoDelDrops: t.CoDelDrops, OverflowDrops: t.OverflowDrops, ECNMarks: t.ECNMarks, BacklogPackets: t.BacklogPackets, BacklogBytes: t.BacklogBytes,
					MaxDelayMicros: t.MaxDelayMicros})
			}
			out.Shapers = append(out.Shapers, st)
		}
		return out, nil
	}
}

// radiusSettings reads the RADIUS accounting receiver from the running configuration, with the
// clients' shared secrets resolved; Port 0 when it is not configured.
func radiusSettings(store *configstore.Store, sec *secrets.Store, log *slog.Logger) radius.Settings {
	c, _ := store.Running()
	if c == nil || c.Identity == nil || c.Identity.RADIUSAccounting == nil {
		return radius.Settings{}
	}
	r := c.Identity.RADIUSAccounting
	out := radius.Settings{Port: r.Port, Timeout: r.SessionTimeout.Std()}
	if out.Port == 0 {
		out.Port = 1813
	}
	for _, cl := range r.Clients {
		p, err := appconfig.ParseAddrOrPrefix(cl.Address)
		if err != nil || sec == nil {
			continue
		}
		v, err := sec.Resolve(cl.Secret)
		if err != nil {
			log.Warn("RADIUS client secret not found; its accounting is dropped", "client", cl.Address, "secret", cl.Secret)
			continue
		}
		out.Clients = append(out.Clients, radius.Client{Prefix: p, Secret: []byte(v)})
	}
	return out
}

// dhcpLeases lists the leases of both DHCP servers (Kea v4 and v6); an error only when neither
// runs.
func dhcpLeases(log *slog.Logger, store *configstore.Store) func(context.Context) ([]identity.Lease, error) {
	v4 := identity.NewKeaLeases(identity.KeaOptions{Logger: log,
		Subnets: func() map[int]identity.Subnet { c, _ := store.Running(); return identity.SubnetsFromConfig(c) }})
	v6 := identity.NewKeaLeases(identity.KeaOptions{Logger: log, V6: true,
		Subnets: func() map[int]identity.Subnet { c, _ := store.Running(); return identity.SubnetsFromConfig6(c) }})
	return func(ctx context.Context) ([]identity.Lease, error) {
		a, err4 := v4.Leases(ctx)
		b, err6 := v6.Leases(ctx)
		if err4 != nil && err6 != nil {
			return nil, err4
		}
		return append(a, b...), nil
	}
}

// deviceTracker binds MAC addresses to the addresses their devices hold (FW-13, ADR-0072), from
// VPP's neighbor table and Kea's DHCPv4 and DHCPv6 leases.
func deviceTracker(log *slog.Logger, current *atomic.Pointer[vpprender.GoVPP]) *macmap.Tracker {
	kea := identity.NewKeaLeases(identity.KeaOptions{Logger: log})
	kea6 := identity.NewKeaLeases(identity.KeaOptions{Logger: log, V6: true})
	return macmap.New(macmap.Options{Logger: log,
		Neighbors: func(ctx context.Context) ([]macmap.Binding, error) {
			g := current.Load()
			if g == nil {
				return nil, errors.New("data plane not connected")
			}
			ns, err := g.Neighbors(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]macmap.Binding, 0, len(ns))
			for _, n := range ns {
				out = append(out, macmap.Binding{MAC: n.MAC, Addr: n.Addr})
			}
			return out, nil
		},
		Leases: func(ctx context.Context) ([]macmap.Binding, error) {
			ls, err := kea.Leases(ctx)
			// DHCPv6 leases bind a MAC when Kea learned the client's (ADR-0078).
			l6, err6 := kea6.Leases(ctx)
			if err != nil && err6 != nil {
				return nil, err
			}
			ls = append(ls, l6...)
			out := make([]macmap.Binding, 0, len(ls))
			for _, l := range ls {
				if l.MAC == "" {
					continue
				}
				if a, err := netip.ParseAddr(l.IP); err == nil {
					out = append(out, macmap.Binding{MAC: l.MAC, Addr: a, Until: l.Expires})
				}
			}
			return out, nil
		},
	})
}

// dataPortPCIs are the PCI addresses of the data ports in the agent configuration, sorted (the
// hardware plan, ADR-0084); ports given by host interface (development) have none.
func dataPortPCIs(cfg agentcfg.Config) []string {
	var out []string
	for _, p := range cfg.Dataplane.Ports {
		if strings.Count(p.Device, ":") == 2 && strings.Contains(p.Device, ".") {
			out = append(out, p.Device)
		}
	}
	sort.Strings(out)
	return out
}

// watchUserExpiry cuts off directory users whose expiry passed (ADR-0091): once a minute, if a
// user expired since the last look, the data plane is reconciled from the running document so
// the consumers' user lists drop them, and the IPsec service ends their sessions.
func watchUserExpiry(ctx context.Context, running func() *appconfig.Config, dp *dataplaneLink, log *slog.Logger) {
	last := time.Now()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		c := running()
		expired := 0
		if c != nil && c.Identity != nil {
			for _, u := range c.Identity.Users {
				if !u.ExpiredAt(last) && u.ExpiredAt(now) {
					expired++
				}
			}
		}
		last = now
		if expired == 0 {
			continue
		}
		log.Info("network users expired: updating their access", "users", expired)
		if _, err := dp.r.Resync(ctx); err != nil {
			log.Warn("reconcile after user expiry", "err", err)
		}
		if dp.ipsec != nil {
			dp.ipsec.Kick()
		}
	}
}

// unboundRPZDir holds Unbound's RPZ zones, downloaded and the agent's web category zones; Debian's
// AppArmor profile for unbound allows it.
const unboundRPZDir = "/var/lib/unbound/rpz"

// reloadUnboundZones reloads RPZ zones in the running resolver; a resolver that is not running
// reads them when it starts.
func reloadUnboundZones(log *slog.Logger, run runner.Runner) func(zones []string) {
	return func(zones []string) {
		for _, z := range zones {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			out, err := run.CombinedOutput(ctx, "unbound-control", "-c", "/etc/unbound/unbound.conf", "auth_zone_reload", z)
			cancel()
			if err != nil {
				log.Debug("resolver zone not reloaded", "zone", z, "err", err, "output", strings.TrimSpace(string(out)))
				continue
			}
			log.Info("resolver zone reloaded", "zone", z)
		}
	}
}

// CGNAT serves GET /api/v1/nat/cgnat from the running policy and det44 (FW-11, ADR-0140).
func (f firewallSource) CGNAT(ctx context.Context) (api.CGNATStatus, error) {
	var out api.CGNATStatus
	rules := vpprender.CGNATRules(f.dp.r.RunningConfig())
	held := map[netip.Prefix]vpprender.Det44Map{}
	if g, err := f.vpp(); err == nil {
		ms, ok, err := g.Det44Maps(ctx)
		if err != nil {
			return out, err
		}
		out.Available = ok
		for _, m := range ms {
			held[m.Inside] = m
		}
	}
	for _, r := range rules {
		m := r.Mapping
		h, ok := held[m.Inside]
		ok = ok && h.Outside == m.Outside
		out.Mappings = append(out.Mappings, api.CGNATMapping{Rule: r.Rule, RuleID: r.ID, Subscribers: m.Inside.String(), Pool: m.Outside.String(),
			SubscriberCount: m.Subscribers(), PerAddress: m.Ratio(), PortsPerSub: m.Ports(), FirstPort: policy.CGNATFirstPort, SessionLimit: r.SessionLimit,
			Installed: ok, Sessions: h.Sessions, SessionsPerSubMax: policy.CGNATMaxSessions})
	}
	return out, nil
}

// det44 session states (det44.h, snat_det_session_state).
var det44States = []string{"unknown", "udp-active", "tcp-syn-sent", "tcp-established", "tcp-fin-wait", "tcp-close-wait", "tcp-closing", "tcp-last-ack", "tcp-closed", "icmp-active"}

func (f firewallSource) CGNATSessions(ctx context.Context, sub netip.Addr) ([]api.CGNATSession, error) {
	g, err := f.vpp()
	if err != nil {
		return nil, err
	}
	ss, err := g.Det44Sessions(ctx, sub)
	if err != nil {
		return nil, err
	}
	out := make([]api.CGNATSession, 0, len(ss))
	for _, s := range ss {
		st := "unknown"
		if int(s.State) < len(det44States) {
			st = det44States[s.State]
		}
		out = append(out, api.CGNATSession{InsidePort: s.InsidePort, OutsidePort: s.OutsidePort, Remote: s.Remote.String(), State: st})
	}
	return out, nil
}

// wanDNS lists the DNS servers the WAN links learned: the DHCP leases VPP holds (as of its last
// read-back) and the PPPoE sessions (ADR-0151).
func wanDNS(r *vpprender.Renderer, sessions *pppoe.Watcher) []netip.Addr {
	var out []netip.Addr
	for _, n := range slices.Sorted(maps.Keys(r.DHCPDNS())) {
		out = append(out, r.DHCPDNS()[n]...)
	}
	if sessions != nil {
		ss := sessions.Sessions()
		for _, n := range slices.Sorted(maps.Keys(ss)) {
			out = append(out, ss[n].DNS...)
		}
	}
	return out
}
