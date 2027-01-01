// Command gencore-central runs Gencore Central (CEN-01).
//
//	gencore-central serve          migrate the database and serve the API
//	gencore-central migrate        apply pending migrations and exit
//	gencore-central create-token   issue an API token (bootstrap: the first admin token)
//	gencore-central init-ca        create the device CA in GENCORE_CENTRAL_CA_DIR (never overwrites)
//	gencore-central create-user    create a local user; the password is read from stdin
//	gencore-central openapi        print the OpenAPI document
//	gencore-central version
//
// Configuration comes from the environment (12-factor, for compose and Helm):
//
//	GENCORE_CENTRAL_DB_URL       PostgreSQL URL (or GENCORE_CENTRAL_DB_URL_FILE)
//	GENCORE_CENTRAL_LISTEN       listen address (default :8080)
//	GENCORE_CENTRAL_TLS_CERT/KEY serve HTTPS when both are set (otherwise TLS terminates at the ingress)
//	GENCORE_CENTRAL_LOG_LEVEL    debug | info | warn | error
//	GENCORE_CENTRAL_CA_DIR       device CA directory (ca.crt, ca.key); enables the device listener
//	GENCORE_CENTRAL_DEVICE_LISTEN    device listener address (default :8443, mTLS)
//	GENCORE_CENTRAL_DEVICE_HOSTNAMES comma-separated names/IPs agents use to reach Central
//	GENCORE_CENTRAL_SECRETS_KEY_FILE 64 hex chars (openssl rand -hex 32); seals TOTP and IdP secrets
//	GENCORE_CENTRAL_PUBLIC_URL   external base URL (https://central.example.com); enables OIDC login
//	GENCORE_CENTRAL_CLICKHOUSE_URL / _USER / _PASSWORD_FILE  telemetry store for the ingest gateway
//	GENCORE_CENTRAL_CLICKHOUSE_CLUSTER  ClickHouse cluster name: sharded, replicated schema (ADR-0107)
//	GENCORE_CENTRAL_CORRELATE    "false" disables session correlation for gateway-fed devices
//	GENCORE_CENTRAL_FLOW_LISTEN  UDP address of the third-party NetFlow v5/v9 and IPFIX collector
//	                             (for example :2055; needs ClickHouse; off when unset, ADR-0125)
//	GENCORE_CENTRAL_SFLOW_LISTEN UDP address of the sFlow v5 collector (for example :6343)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // maintenance windows name IANA zones; do not depend on the image's tzdata

	"github.com/gencore/ngfw/central/internal/alerting"
	"github.com/gencore/ngfw/central/internal/api"
	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/correlator"
	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/central/internal/flows"
	"github.com/gencore/ngfw/central/internal/ingest"
	"github.com/gencore/ngfw/central/internal/ipdrhost"
	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/central/internal/reporting"
	"github.com/gencore/ngfw/central/internal/routers"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/internal/wake"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/authn"
	"github.com/gencore/ngfw/pkg/chquery"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/license"
	"github.com/gencore/ngfw/pkg/syslogfwd"
	webui "github.com/gencore/ngfw/web"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// readPassword reads one line from r (a pipe or a terminal without echo control).
func readPassword(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("create-user: provide the password on stdin")
	}
	return line, nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: gencore-central serve|migrate|create-token|create-user|init-ca|init-release|export-mirror|openapi|version")
		return 2
	}
	log := newLogger(stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
	case "openapi":
		var doc []byte
		doc, err = api.New(api.Options{Logger: log, Version: version}).OpenAPI()
		if err == nil {
			_, err = stdout.Write(doc)
		}
	case "init-ca":
		dir := os.Getenv("GENCORE_CENTRAL_CA_DIR")
		if dir == "" {
			fmt.Fprintln(stderr, "GENCORE_CENTRAL_CA_DIR is required")
			return 2
		}
		var c *ca.CA
		if c, err = ca.Init(dir, "Gencore"); err == nil {
			fmt.Fprintln(stdout, enroll.Fingerprint(c.Cert))
		}
	case "init-release":
		// Creates Central's online snapshot/timestamp key and prints its TUF public key for the
		// release team's root metadata (ADR-0022 §1).
		var box *seal.Box
		f := os.Getenv("GENCORE_CENTRAL_SECRETS_KEY_FILE")
		if f == "" {
			fmt.Fprintln(stderr, "GENCORE_CENTRAL_SECRETS_KEY_FILE is required to seal the online key")
			return 2
		}
		if box, err = seal.LoadFile(f); err != nil {
			break
		}
		err = withDB(ctx, log, func(s *store.Store) error {
			ctx := tenancy.AllTenants(ctx)
			k, err := (&release.Service{St: s, Box: box}).Init(ctx)
			if err != nil {
				return err
			}
			b, err := release.KeyJSON(k)
			if err != nil {
				return err
			}
			_, _ = s.AppendAudit(ctx, store.AuditEntry{Actor: "cli", Method: "local", Action: "releases.init", Result: "success"})
			_, err = stdout.Write(append(b, '\n'))
			return err
		})
	case "export-mirror":
		// Writes the release repository as a static TUF mirror for appliances without Central
		// (ADR-0085); run it hourly (timestamps expire after a day).
		fs := flag.NewFlagSet("export-mirror", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "mirror directory, served as <server>/metadata and <server>/targets")
		copyTargets := fs.Bool("copy", false, "copy artefacts instead of hard-linking Central's blobs")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		blobs, where, berr := releaseBlobs()
		if berr != nil {
			fmt.Fprintln(stderr, "export-mirror:", berr)
			return 2
		}
		if *dir == "" || blobs == nil {
			fmt.Fprintln(stderr, "export-mirror: -dir and an artefact store (GENCORE_CENTRAL_RELEASE_DIR or GENCORE_CENTRAL_RELEASE_S3_BUCKET) are required")
			return 2
		}
		err = withDB(ctx, log, func(s *store.Store) error {
			log.Info("exporting from the artefact store", "store", where)
			rep, err := (&release.Service{St: s, Blobs: blobs, Log: log}).ExportMirror(ctx, *dir, *copyTargets)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "mirror %s: %d targets, %d metadata files written, %d old targets removed\n", *dir, rep.Targets, rep.Metadata, rep.Removed)
			return nil
		})
	case "migrate":
		err = withDB(ctx, log, func(*store.Store) error { return nil })
	case "create-token":
		fs := flag.NewFlagSet("create-token", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "bootstrap-admin", "token name")
		role := fs.String("role", "admin", "ipdr | auditor | operator | admin")
		ttl := fs.Duration("ttl", 0, "lifetime (0 = no expiry)")
		tenant := fs.String("tenant", "", "tenant id for a tenant token (default: a provider token, CEN-09)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		err = withDB(ctx, log, func(s *store.Store) error {
			ctx, err := cliScope(ctx, s, *tenant)
			if err != nil {
				return err
			}
			tok, secret, err := s.CreateToken(ctx, *name, *role, "cli", *ttl)
			if err != nil {
				return err
			}
			_, _ = s.AppendAudit(ctx, store.AuditEntry{Actor: "cli", Method: "local", Action: "tokens.create", Target: tok.ID, Result: "success"})
			fmt.Fprintln(stdout, secret)
			return nil
		})
	case "create-user":
		fs := flag.NewFlagSet("create-user", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "", "user name (lower case)")
		role := fs.String("role", "admin", "global role: ipdr | auditor | operator | admin")
		display := fs.String("display-name", "", "display name")
		tenant := fs.String("tenant", "", "tenant id for a tenant user (default: a provider user, CEN-09)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		password, rerr := readPassword(stdin)
		if rerr != nil {
			fmt.Fprintln(stderr, rerr)
			return 2
		}
		if perr := authn.CheckPasswordPolicy(password, *name); perr != nil {
			fmt.Fprintln(stderr, perr)
			return 2
		}
		err = withDB(ctx, log, func(s *store.Store) error {
			ctx, err := cliScope(ctx, s, *tenant)
			if err != nil {
				return err
			}
			hash, err := authn.HashPassword(password)
			if err != nil {
				return err
			}
			u, err := s.CreateUser(ctx, *name, *display, "", hash, "cli", []store.Binding{{Role: *role}})
			if err != nil {
				return err
			}
			_, _ = s.AppendAudit(ctx, store.AuditEntry{Actor: "cli", Method: "local", Action: "users.create", Target: u.ID, Result: "success"})
			fmt.Fprintln(stdout, u.ID)
			return nil
		})
	case "serve":
		var authority *ca.CA
		if dir := os.Getenv("GENCORE_CENTRAL_CA_DIR"); dir != "" {
			authority, err = ca.Load(dir)
			if errors.Is(err, fs.ErrNotExist) {
				// A fresh install has no CA yet: serve without enrolment until init-ca is run.
				log.Warn("no device CA in GENCORE_CENTRAL_CA_DIR; run `gencore-central init-ca` to enable enrolment", "dir", dir)
				authority, err = nil, nil
			}
			if err != nil {
				break
			}
		}
		var box *seal.Box
		if f := os.Getenv("GENCORE_CENTRAL_SECRETS_KEY_FILE"); f != "" {
			if box, err = seal.LoadFile(f); err != nil {
				break
			}
		}
		err = withDB(ctx, log, func(s *store.Store) error { return serve(ctx, log, s, authority, box) })
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		return 2
	}
	if err != nil {
		log.Error("gencore-central failed", "err", err)
		return 1
	}
	return 0
}

func newLogger(w io.Writer) *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(env("GENCORE_CENTRAL_LOG_LEVEL", "info"))); err != nil {
		level = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func dbURL() (string, error) {
	if f := os.Getenv("GENCORE_CENTRAL_DB_URL_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if u := os.Getenv("GENCORE_CENTRAL_DB_URL"); u != "" {
		return u, nil
	}
	return "", errors.New("GENCORE_CENTRAL_DB_URL or GENCORE_CENTRAL_DB_URL_FILE is required")
}

// cliScope scopes a command-line change: to the given tenant, else to the provider.
func cliScope(ctx context.Context, s *store.Store, tenant string) (context.Context, error) {
	all := tenancy.AllTenants(ctx)
	if tenant == "" {
		return all, nil
	}
	t, err := s.GetTenant(all, tenant)
	if err != nil {
		return nil, fmt.Errorf("tenant %q: %w", tenant, err)
	}
	return tenancy.Tenant(ctx, t.ID), nil
}

// withDB opens the pool, applies migrations and runs fn.
func withDB(ctx context.Context, log *slog.Logger, fn func(*store.Store) error) error {
	url, err := dbURL()
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	migs, err := db.Load(migrations.Postgres, "postgres")
	if err != nil {
		return err
	}
	if _, err := db.Migrate(ctx, pool, migs, log); err != nil {
		return err
	}
	return fn(store.New(pool))
}

func serve(ctx context.Context, log *slog.Logger, s *store.Store, authority *ca.CA, box *seal.Box) error {
	// Row-level security is the second tenant check; superusers and BYPASSRLS roles skip it.
	if bypass, err := s.BypassesRLS(ctx); err == nil && bypass {
		log.Warn("Central connects to PostgreSQL as a superuser or a BYPASSRLS role: row-level tenant isolation is not enforced by the database; connect as an ordinary owner role (Central guide, ADR-0136)")
	}
	if n, err := s.CountTokens(ctx); err == nil && n == 0 {
		if admins, err := s.CountGlobalAdmins(tenancy.AllTenants(ctx), ""); err == nil && admins == 0 {
			log.Warn("no API tokens or administrators exist; run `gencore-central create-user --name admin` or `create-token`")
		}
	}
	if box == nil {
		log.Warn("GENCORE_CENTRAL_SECRETS_KEY_FILE not set: TOTP enrolment is disabled")
	}
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := s.PurgeSessions(ctx); err == nil && n > 0 {
					log.Info("expired sessions purged", "count", n)
				}
			}
		}
	}()
	ui := webui.FS()
	if !api.HasCentralUI(ui) {
		log.Info("this build has no web UI (make central builds it); serving the API only")
	}
	var gw *ingest.Gateway
	chPassword := ""
	if u := os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_URL"); u != "" {
		ch, err := clickhouse()
		if err != nil {
			return err
		}
		pw, chUser := ch.Password, ch.Username
		chPassword = pw
		if _, err := chmigrate.Migrate(ctx, ch, migrations.ClickHouse, "clickhouse", log); err != nil {
			return fmt.Errorf("clickhouse schema: %w", err)
		}
		if gw, err = ingest.New(ingest.Config{URL: u, Username: chUser, Password: pw}); err != nil {
			return err
		}
		log.Info("telemetry ingest gateway enabled", "clickhouse", u)
		if n := os.Getenv("GENCORE_CENTRAL_INGEST_NATS_URL"); n != "" {
			bc, err := ingestBufferConfig(n)
			if err != nil {
				return err
			}
			bc.Logger = log
			if err := gw.EnableBuffer(ctx, bc); err != nil {
				return err
			}
			defer gw.Close()
			go gw.RunWriter(ctx)
			log.Info("telemetry ingest buffered in NATS JetStream", "nats", n, "stream", bc.Stream)
		}
		if os.Getenv("GENCORE_CENTRAL_CORRELATE") != "false" {
			r := correlator.New(correlator.Options{Store: s, URL: u, Username: chUser, Password: pw, Logger: log})
			go func() { _ = r.Run(ctx) }()
		}
	}
	fwd := syslogfwd.New(syslogfwd.Options{Version: version, Logger: log, AppName: "gencore-central", Product: "Central"})
	defer fwd.Close()
	alerts := &alerting.Engine{St: s, Box: box, Log: log, PublicURL: os.Getenv("GENCORE_CENTRAL_PUBLIC_URL")}
	if gw != nil {
		alerts.CH = &alerting.ClickHouse{URL: os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_URL"), Username: os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_USER"), Password: chPassword}
	}
	defer alerts.Close()
	go func() { _ = alerts.Run(ctx, time.Minute) }()
	// Fleet reports (ADR-0116): generated from ClickHouse, mailed by the replica holding the lock.
	rep := &reporting.Service{St: s, Box: box, Log: log}
	if u := os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_URL"); u != "" {
		rep.CH = &reporting.ClickHouse{URL: u, Username: os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_USER"), Password: chPassword}
		go rep.Run(ctx, time.Minute)
	}
	routerOpts, err := startRouters(ctx, s, gw, box, log)
	if err != nil {
		return err
	}
	flowOpts, err := startFlows(ctx, s, gw, box, rep.CH, routerOpts.Collector, log)
	if err != nil {
		return err
	}
	var rel *release.Service
	blobs, where, err := releaseBlobs()
	if err != nil {
		return err
	}
	if s3, ok := blobs.(*release.S3Store); ok {
		if err := s3.Check(ctx); err != nil {
			return err
		}
	}
	if blobs != nil {
		rel = &release.Service{St: s, Box: box, Blobs: blobs, Log: log}
		if v := os.Getenv("GENCORE_CENTRAL_RELEASE_MAX_BLOB"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return fmt.Errorf("GENCORE_CENTRAL_RELEASE_MAX_BLOB: %q is not a positive byte count", v)
			}
			rel.MaxBlob = n
		}
		go rel.Run(ctx, 5*time.Minute)
		every := time.Minute
		if v := os.Getenv("GENCORE_CENTRAL_ROLLOUT_INTERVAL"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < time.Second {
				return fmt.Errorf("GENCORE_CENTRAL_ROLLOUT_INTERVAL: %q is not a duration of at least 1s", v)
			}
			every = d
		}
		go rel.RunRollouts(ctx, every)
		log.Info("release service enabled", "store", where)
	} else {
		log.Info("neither GENCORE_CENTRAL_RELEASE_DIR nor GENCORE_CENTRAL_RELEASE_S3_BUCKET is set: the release service is disabled")
	}
	heartbeat := api.HeartbeatInterval
	if v := os.Getenv("GENCORE_CENTRAL_HEARTBEAT_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 10*time.Second || d > time.Hour {
			return fmt.Errorf("GENCORE_CENTRAL_HEARTBEAT_INTERVAL: %q must be a duration from 10s to 1h", v)
		}
		heartbeat = d
	}
	// Licence files are verified with Gencore's keys, plus development keys in labs (ADR-0132 §7).
	licKeys, err := license.TrustedKeys(os.Getenv("GENCORE_CENTRAL_LICENSE_DEV_KEYS_FILE"), version == "dev")
	if err != nil {
		log.Warn("licence keys", "err", err)
	}
	// Device wake (ADR-0157): database notifications wake the devices this replica holds.
	hub := wake.NewHub()
	go wake.Listen(ctx, s.Pool(), hub, log.With("component", "wake"))
	svc, err := startIPDR(ctx, s, box, log)
	if err != nil {
		return err
	}
	h := api.New(api.Options{IPDR: svc, Routers: routerOpts, Backend: s, CA: authority, Seal: box, Logger: log, Version: version, PublicURL: os.Getenv("GENCORE_CENTRAL_PUBLIC_URL"), UI: ui, Ingest: gw, Forwarder: fwd, Alerts: alerts, Release: rel, Reports: rep,
		HeartbeatInterval: heartbeat, FIDOMetadataURL: os.Getenv("GENCORE_CENTRAL_FIDO_MDS_URL"), Flows: flowOpts, LicenseKeys: licKeys, Wake: hub})
	// Staged configuration rollouts (ADR-0160), on the replica holding their leader lock.
	go h.RunConfigRollouts(ctx, 15*time.Second)
	// The FIDO metadata, when the attestation policy wants it downloaded (ADR-0115): at start and
	// daily; every replica tries, the store keeps the newest.
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			if err := h.RefreshFIDOMetadata(ctx); err != nil {
				log.Warn("FIDO metadata download failed; the stored copy stays in use", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	// Audit forwarding targets are a shared setting; every replica reloads them each minute.
	go func() {
		host, _ := os.Hostname()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			if err := h.LoadAuditForwarding(ctx, host); err != nil {
				log.Warn("load audit forwarding targets", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	srv := &http.Server{
		Addr:              env("GENCORE_CENTRAL_LISTEN", ":8080"),
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	cert, key := os.Getenv("GENCORE_CENTRAL_TLS_CERT"), os.Getenv("GENCORE_CENTRAL_TLS_KEY")
	servers := []*http.Server{srv}
	errc := make(chan error, 2)
	go func() {
		log.Info("serving operator API", "addr", srv.Addr, "tls", cert != "", "version", version)
		if cert != "" && key != "" {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			errc <- srv.ListenAndServeTLS(cert, key)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	if authority == nil {
		log.Warn("GENCORE_CENTRAL_CA_DIR not set: device enrolment and the device listener are disabled")
	} else {
		var hosts []string
		for _, h := range strings.Split(env("GENCORE_CENTRAL_DEVICE_HOSTNAMES", "localhost"), ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, h)
			}
		}
		tc, err := api.DeviceTLSConfig(authority, hosts)
		if err != nil {
			return err
		}
		dev := &http.Server{
			Addr: env("GENCORE_CENTRAL_DEVICE_LISTEN", ":8443"), Handler: h.DeviceHandler(), TLSConfig: tc,
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10,
		}
		servers = append(servers, dev)
		go func() {
			log.Info("serving device listener", "addr", dev.Addr, "hosts", hosts, "ca", enroll.Fingerprint(authority.Cert))
			errc <- dev.ListenAndServeTLS("", "")
		}()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var firstErr error
	for _, s := range servers {
		if err := s.Shutdown(shut); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// startIPDR starts subscriber lookups and cases (ADR-0183); nil without ClickHouse or a secrets key.
func startIPDR(ctx context.Context, s *store.Store, box *seal.Box, log *slog.Logger) (*ipdr.Service, error) {
	days, err := ipdrhost.ParseDays(os.Getenv("GENCORE_CENTRAL_IPDR_DAYS"))
	if err != nil {
		return nil, err
	}
	u, err := clickhouse()
	if err != nil || u.URL == "" {
		return nil, err
	}
	if box == nil {
		log.Warn("the IPDR portal is off: it needs GENCORE_CENTRAL_SECRETS_KEY_FILE")
		return nil, nil
	}
	q := &chquery.ClickHouse{URL: u.URL, Username: u.Username, Password: u.Password, Timeout: ipdrhost.QueryTimeout, MaxRows: 300000}
	if days > 0 {
		if err := ipdrhost.Retain(ctx, u, q, days); err != nil {
			return nil, err
		}
	}
	return ipdrhost.New(ctx, ipdrhost.Options{Store: s, Box: box, Query: q, Version: "Central " + version, Logger: log.With("component", "ipdr"),
		Attention: func(ctx context.Context) []ipdr.Attention { return routers.Attention(ctx, s, time.Now()) }})
}

// clickhouse is the telemetry store from the environment; its URL is "" when there is none.
func clickhouse() (chmigrate.Config, error) {
	c := chmigrate.Config{URL: os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_URL"), Username: os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_USER"), Cluster: os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_CLUSTER")}
	if f := os.Getenv("GENCORE_CENTRAL_CLICKHOUSE_PASSWORD_FILE"); c.URL != "" && f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return c, err
		}
		c.Password = strings.TrimSpace(string(b))
	}
	return c, nil
}

// startRouters starts the collection of routers' NAT logs and logins (ADR-0183 §10). Without
// listen addresses it still takes NAT events from the flow collector and asks MikroTik routers.
func startRouters(ctx context.Context, s *store.Store, gw *ingest.Gateway, box *seal.Box, log *slog.Logger) (api.RoutersOptions, error) {
	sys, rad, nf := os.Getenv("GENCORE_CENTRAL_SYSLOG_LISTEN"), os.Getenv("GENCORE_CENTRAL_RADIUS_LISTEN"), os.Getenv("GENCORE_CENTRAL_FLOW_LISTEN")
	o := api.RoutersOptions{NetFlow: nf}
	if gw == nil || box == nil {
		if sys != "" || rad != "" {
			return o, errors.New("GENCORE_CENTRAL_SYSLOG_LISTEN and _RADIUS_LISTEN need GENCORE_CENTRAL_CLICKHOUSE_URL and GENCORE_CENTRAL_SECRETS_KEY_FILE")
		}
		return o, nil
	}
	u, err := clickhouse()
	if err != nil {
		return o, err
	}
	o.Collector = routers.New(routers.Config{SyslogAddr: sys, RADIUSAddr: rad, NetFlow: nf != "", Store: s, Writer: gw, Open: api.OpenRouterSecret(box),
		Query: &chquery.ClickHouse{URL: u.URL, Username: u.Username, Password: u.Password, MaxRows: 300001}, Log: log.With("component", "routers")})
	go func() {
		if err := o.Collector.Run(ctx); err != nil {
			log.Error("router collector stopped", "err", err)
		}
	}()
	return o, nil
}

// startFlows starts the third-party flow collector and the SNMP poller (TEL-09, ADR-0125).
func startFlows(ctx context.Context, s *store.Store, gw *ingest.Gateway, box *seal.Box, ch flows.Querier, rs *routers.Service, log *slog.Logger) (api.FlowsOptions, error) {
	o := api.FlowsOptions{Query: ch}
	nf, sf := os.Getenv("GENCORE_CENTRAL_FLOW_LISTEN"), os.Getenv("GENCORE_CENTRAL_SFLOW_LISTEN")
	o.Listen = api.FlowCollectorListen{NetFlow: nf, SFlow: sf}
	if nf != "" || sf != "" {
		if gw == nil {
			return o, errors.New("GENCORE_CENTRAL_FLOW_LISTEN and _SFLOW_LISTEN need GENCORE_CENTRAL_CLICKHOUSE_URL")
		}
		fc := flows.Config{NetFlowAddr: nf, SFlowAddr: sf, Store: s, Writer: gw, Log: log.With("component", "flows")}
		if rs != nil {
			fc.NAT = rs.FlowNAT
		}
		c, err := flows.New(fc)
		if err != nil {
			return o, err
		}
		o.Collector = c
		go func() {
			if err := c.Run(ctx); err != nil {
				log.Error("third-party flow collector stopped", "err", err)
			}
		}()
	}
	if box != nil {
		p := flows.NewSNMPPoller(s, api.OpenSNMP(box), log.With("component", "snmp"))
		if o.Collector != nil {
			p.After = func(ctx context.Context) { _ = o.Collector.Reload(ctx) }
		}
		o.SNMP = p
		go p.Run(ctx)
	}
	return o, nil
}

// releaseBlobs is the release service's artefact store (ADR-0163): an S3-compatible bucket when
// GENCORE_CENTRAL_RELEASE_S3_BUCKET is set (GENCORE_CENTRAL_RELEASE_DIR, if set, then only
// spools uploads), else the shared directory GENCORE_CENTRAL_RELEASE_DIR; nil when neither is.
func releaseBlobs() (release.BlobStore, string, error) {
	dir := os.Getenv("GENCORE_CENTRAL_RELEASE_DIR")
	if bucket := os.Getenv("GENCORE_CENTRAL_RELEASE_S3_BUCKET"); bucket != "" {
		cfg := release.S3Config{
			Endpoint: os.Getenv("GENCORE_CENTRAL_RELEASE_S3_ENDPOINT"),
			Bucket:   bucket,
			Prefix:   os.Getenv("GENCORE_CENTRAL_RELEASE_S3_PREFIX"),
			Region:   os.Getenv("GENCORE_CENTRAL_RELEASE_S3_REGION"),
			SpoolDir: dir,
		}
		st, err := release.NewS3Store(cfg)
		if err != nil {
			return nil, "", fmt.Errorf("GENCORE_CENTRAL_RELEASE_S3_*: %w", err)
		}
		return st, "s3 " + cfg.Endpoint + "/" + bucket + "/" + cfg.Prefix, nil
	}
	if dir != "" {
		return release.FSStore{Dir: dir}, dir, nil
	}
	return nil, "", nil
}

// ingestBufferConfig reads the JetStream buffer's settings (ADR-0164).
func ingestBufferConfig(url string) (ingest.BufferConfig, error) {
	bc := ingest.BufferConfig{URL: url, CredsFile: os.Getenv("GENCORE_CENTRAL_INGEST_NATS_CREDS_FILE"), Stream: os.Getenv("GENCORE_CENTRAL_INGEST_NATS_STREAM")}
	if v := os.Getenv("GENCORE_CENTRAL_INGEST_NATS_REPLICAS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 5 {
			return bc, fmt.Errorf("GENCORE_CENTRAL_INGEST_NATS_REPLICAS: 1 to 5, got %q", v)
		}
		bc.Replicas = n
	}
	if v := os.Getenv("GENCORE_CENTRAL_INGEST_NATS_MAX_GB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return bc, fmt.Errorf("GENCORE_CENTRAL_INGEST_NATS_MAX_GB: a positive number of GiB, got %q", v)
		}
		bc.MaxBytes = int64(n) << 30
	}
	if v := os.Getenv("GENCORE_CENTRAL_INGEST_NATS_MAX_AGE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Hour {
			return bc, fmt.Errorf("GENCORE_CENTRAL_INGEST_NATS_MAX_AGE: a duration of 1h or more, got %q", v)
		}
		bc.MaxAge = d
	}
	return bc, nil
}
