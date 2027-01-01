// Package api is the gencore-agent local management API (AGT-06).
//
// It exposes the configuration store, authentication, audit log and a live event stream over
// HTTPS (REST + WebSocket) with local users and API keys, role-based authorization and an
// append-only audit log. Every route is declared once in routes.go with its permission; the
// OpenAPI 3.1 document is generated from that table. Design: docs/plan/07-config-store-design.md
// (API surface) and docs/adr/0009-local-api-auth.md.
package api

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/keyring"
	"github.com/gencore/ngfw/agent/internal/ldapdir"
	"github.com/gencore/ngfw/agent/internal/livestats"
	"github.com/gencore/ngfw/agent/internal/prefs"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/routestate"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/agent/internal/support"
	"github.com/gencore/ngfw/agent/internal/sysinfo"
	"github.com/gencore/ngfw/agent/internal/updater"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/ipdr"
)

// Options wires the server to its collaborators.
type Options struct {
	Store   *configstore.Store
	Secrets *secrets.Store
	// KeyStatus reports how the key-encryption key is kept (SEC-05); nil: not reported.
	KeyStatus func() keyring.Status
	Sessions  *auth.Sessions
	APIKeys   *auth.APIKeys
	// Views keeps each administrator's saved explorer views (ADR-0155); nil: not offered.
	Views   *prefs.Views
	Lockout *auth.Lockout   // nil → auth.NewLockout(5, 15m)
	TOTP    *auth.TOTPGuard // nil → auth.NewTOTPGuard()
	Audit   *audit.Log
	Bus     *events.Bus
	Health  *health.Registry // optional; GET /system/health reports "no checks" without it
	Logger  *slog.Logger
	Now     func() time.Time

	// MaxBodyBytes limits request bodies (default 4 MiB; configuration documents are ~100 KiB).
	MaxBodyBytes int64
	// RequestTimeout bounds handler execution for non-streaming routes (default 2 min: commits
	// include engine dry-runs).
	RequestTimeout time.Duration
	// InsecureCookies drops the Secure cookie flag and HSTS; only for plaintext development
	// listeners on loopback (enforced by agentcfg).
	InsecureCookies bool
	// UI is the built single-page app to serve at / (nil = API only).
	UI fs.FS
	// Dataplane supplies VPP stats-segment snapshots for GET /system/dataplane (nil = 503).
	Dataplane DataplaneSource
	// LiveRates supplies the once-a-second interface rates for GET /system/dataplane/rates
	// (ADR-0064; nil = 503).
	LiveRates LiveRatesSource
	// LiveApps supplies the live per-application traffic (ADR-0104); nil: not available.
	LiveApps LiveAppsSource
	// LiveClients supplies per-client rates for GET /analytics/live/clients (ADR-0064 §2;
	// nil = 503).
	LiveClients LiveClientsSource
	// Analytics answers dashboard queries from ClickHouse (nil = 503).
	Analytics AnalyticsSource
	// Retention reports the analytics store's data sets, sizes and disk (TEL-15; nil = 503).
	Retention RetentionSource
	// Reports runs and mails reports (TEL-15, ADR-0111; nil = 503).
	Reports ReportsSource
	// Access is network access control's approvals and portal sessions (FW-15, ADR-0112); nil:
	// no data plane.
	Access AccessSource
	// DeviceID identifies the appliance in support bundles.
	DeviceID string
	// NoticesFile is the bundle's third-party notices (DOC-02); default
	// /usr/share/doc/gencore/THIRD-PARTY-NOTICES.txt.
	NoticesFile string
	// EngineRoot prefixes engine config paths read into support bundles (default "/").
	EngineRoot string
	// HWRoot is the sysfs/procfs root for hardware detection (default "/").
	HWRoot string
	// DataPorts are the PCI addresses of the data ports (agent configuration), for the
	// hardware plan (ADR-0084).
	DataPorts []string
	// Runner executes diagnostic commands for support bundles (nil = no command output).
	Runner support.Runner
	// Updates is the TUF updater (AGT-08) or why it is off.
	Updates Updates
	// OS installs uploaded GencoreOS bundles (ADR-0081 §8); nil on the software edition.
	OS OSSource
	// BootSecurity reports Secure Boot, the TPM and the data partition (ADR-0131); nil reads
	// the running system (bootsec.Reader).
	BootSecurity BootSecuritySource
	// Firewall is the live firewall state (FW-05); nil when the data-plane renderer is off.
	Firewall FirewallSource
	// IPDR is the subscriber lookup and case service (ADR-0183); nil: no records here.
	IPDR *ipdr.Service
	// CGNAT is the deterministic CGNAT state (FW-11, ADR-0140); nil when the renderer is off.
	CGNAT CGNATSource
	// Blocks is alert-driven blocking (IDS-12, ADR-0054); nil when the data-plane renderer is off.
	Blocks BlockSource
	// Logins returns who is logged in at which address (RADIUS accounting, ADR-0050).
	Logins func() []radius.Login
	// Directory is the LDAP directory's state (ADR-0152); nil or a nil result: none configured.
	Directory func() *ldapdir.Status
	// LDAPLookup looks a user up with LDAP settings that need not be committed (ADR-0152 §7).
	LDAPLookup func(ctx context.Context, l *appconfig.LDAP, user string) (ldapdir.Result, error)
	// DHCPLeases returns the DHCP server's active leases; nil: no DHCP server on this agent.
	DHCPLeases func(ctx context.Context) ([]identity.Lease, error)
	// Links reports admin and link state of the data-plane interfaces; nil: unavailable.
	Links func(ctx context.Context) ([]Link, error)
	// Shapers reports the shaped interfaces and their classes (ADR-0059); nil: unavailable.
	Shapers func(ctx context.Context) (ShapersStatus, error)
	// Captures lists and serves captured sessions (CAP-01..04, ADR-0060); nil without a data
	// plane. CaptureProfileNames numbers the running configuration's capture profiles.
	Captures            CaptureSource
	CaptureProfileNames func() map[string]uint8
	// Bonds reports the live state of the bonds' ports (DP-05); nil: unavailable.
	Bonds func(ctx context.Context) ([]BondState, error)
	// Routing reports BGP sessions and OSPF adjacencies (ADR-0048); nil: unavailable.
	Routing func(ctx context.Context) (*routestate.Status, error)
	// PPPoE reports the PPPoE WAN client (ADR-0051); nil: unavailable.
	PPPoE func() PPPoEStatus
	// PPPoEServer is the PPPoE server's live side (ADR-0092); nil: unavailable.
	PPPoEServer PPPoEServerControl
	// HA reports this node's part in an HA pair (AGT-10, ADR-0122); nil: unavailable.
	HA func() HAStatus
	// WANLinks reports the multi-WAN links (ADR-0073); nil: unavailable.
	WANLinks func() WANLinksStatus
	// IPsec manages strongSwan's remote-access CA and clients (ADR-0077); nil: unavailable.
	IPsec IPsecControl
	// TLSInspection manages the TLS inspection CA (ADR-0181); nil: unavailable.
	TLSInspection TLSInspectionControl
	// OpenVPN is the OpenVPN server (ADR-0113); nil: unavailable.
	OpenVPN OpenVPNControl
	// LLDP reports the LLDP neighbours (ENG-06); nil: unavailable.
	LLDP func(context.Context) (LLDPStatus, error)
	// Resources reports host resources (uptime, load, memory, disks); nil: unavailable.
	Resources func() (*sysinfo.Resources, error)
	// Diagnostics runs ping, traceroute and packet capture in the data plane (nil: unavailable).
	Diagnostics Diagnostics
	// Notifier sends test notification mail (nil: the test endpoint answers unavailable).
	Notifier NotificationTester
	// Rulesets is the ruleset manager's state (IDS-06); nil when the engine renderers are off.
	Rulesets RulesetSource
	// ThreatFeeds reports the IP feeds (ADR-0088); nil: the data plane is off.
	ThreatFeeds func() []ThreatFeed
	// Zeek reports the Zeek sensor (IDS-10, ADR-0126); nil: not managed by this agent.
	Zeek func() ZeekStatus
	// URLCategories reports the URL category lists in use (ADR-0089); nil: the data plane is
	// off.
	URLCategories URLCategorySource
	// Central is the device channel when the appliance is enrolled (nil = not enrolled).
	Central CentralLink
	// License is the appliance's licence (DOC-04, ADR-0132); nil: the routes answer 503.
	License LicenseSource
}

// UpdatesSource is the updater as the API sees it; *updater.Updater implements it.
type UpdatesSource interface {
	Status() updater.Status
	Reboot(ctx context.Context) error
}

// MirrorSource is the update server checks of an appliance Central does not manage
// (ADR-0085); *updater.Mirror implements it.
type MirrorSource interface {
	Status() updater.MirrorStatus
	Check(ctx context.Context) updater.MirrorStatus
	Install(target string) error
}

// Updates is the updater, or (Source nil) the reason updates are off on this appliance. Mirror
// is set when the updates come from the configured update server rather than Central.
type Updates struct {
	Source UpdatesSource
	Mirror MirrorSource
	Off    string
}

// AnalyticsSource runs the fixed dashboard query set; *analytics.Client implements it.
type AnalyticsSource interface {
	Dashboard(ctx context.Context, window string) (*analytics.Dashboard, error)
	Sessions(ctx context.Context, f analytics.Filter) ([]analytics.Session, error)
	Alerts(ctx context.Context, f analytics.Filter) ([]analytics.AlertDetail, error)
	Clients(ctx context.Context, f analytics.Filter) ([]analytics.ClientStat, error)
	Users(ctx context.Context, f analytics.Filter) ([]analytics.UserStat, error)
	ClientDetail(ctx context.Context, ip, window string) (*analytics.ClientDetail, error)
	UserDetail(ctx context.Context, user, window string) (*analytics.UserDetail, error)
	Flows(ctx context.Context, f analytics.Filter, session uint64) ([]analytics.FlowRecord, error)
	L2Events(ctx context.Context, f analytics.Filter, severity string) ([]analytics.L2Event, error)
	DHCPDevices(ctx context.Context, f analytics.Filter) ([]analytics.DHCPDevice, error)
	DNSAnswers(ctx context.Context, f analytics.Filter) ([]analytics.DNSAnswer, error)
	ZeekLogs(ctx context.Context, f analytics.Filter, log, uid string) ([]analytics.ZeekRecord, error)
	Signatures(ctx context.Context, window string, limit int) ([]analytics.SignatureStat, error)
	ClientWeb(ctx context.Context, ip, window, text, category string, limit int) (*analytics.WebActivity, error)
	ClientEmail(ctx context.Context, ip, window, text string, limit int) (*analytics.EmailActivity, error)
	ClientFiles(ctx context.Context, ip, window, text string, limit int) (*analytics.FileActivity, error)
	DNSBlocks(ctx context.Context, ip, window, text string, limit int) (*analytics.DNSBlocks, error)
	WebRequests(ctx context.Context, ip, window, text string, limit int) (*analytics.WebRequests, error)
	WebReport(ctx context.Context, f analytics.WebReportFilter) (*analytics.WebReport, error)
	Applications(ctx context.Context, window string) (*analytics.Applications, error)
	RuleHits(ctx context.Context, window string) (*analytics.RuleHistory, error)
	NATLog(ctx context.Context, f analytics.NATFilter) ([]analytics.NATTranslation, error)
}

// DataplaneSource returns a (cached) VPP stats snapshot; *vppmetrics.Exporter implements it.
type DataplaneSource interface {
	Snapshot(ctx context.Context) (*vppconn.Snapshot, error)
}

// LiveRatesSource returns the live interface rates; *livestats.Sampler implements it.
type LiveRatesSource interface {
	Up() bool
	Rates(afterMs int64) livestats.Rates
}

// LiveAppsSource returns the live per-application traffic; *livestats.AppSampler implements it.
type LiveAppsSource interface {
	Apps() livestats.AppsLive
}

// Server is the API HTTP server.
type Server struct {
	opts   Options
	log    *slog.Logger
	mux    *http.ServeMux
	routes []Route
	// largeBody: "METHOD path" of routes with their own body limit (Route.MaxBody).
	largeBody map[string]bool

	viewMu sync.Mutex
	cached *view

	leaseMu  sync.Mutex
	leases   map[string]identity.Lease
	leasesAt time.Time

	mfaMu       sync.Mutex
	enrollments map[string]pendingEnrollment

	srv *http.Server
}

// New validates options and builds the router.
func New(opts Options) (*Server, error) {
	switch {
	case opts.Store == nil:
		return nil, errors.New("api: Store is required")
	case opts.Secrets == nil:
		return nil, errors.New("api: Secrets is required")
	case opts.Sessions == nil:
		return nil, errors.New("api: Sessions is required")
	case opts.APIKeys == nil:
		return nil, errors.New("api: APIKeys is required")
	case opts.Audit == nil:
		return nil, errors.New("api: Audit is required")
	case opts.Bus == nil:
		return nil, errors.New("api: Bus is required")
	}
	if opts.Lockout == nil {
		opts.Lockout = auth.NewLockout(5, 15*time.Minute)
	}
	if opts.TOTP == nil {
		opts.TOTP = auth.NewTOTPGuard()
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.EngineRoot == "" {
		opts.EngineRoot = "/"
	}
	if opts.HWRoot == "" {
		opts.HWRoot = "/"
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 4 << 20
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 2 * time.Minute
	}
	s := &Server{opts: opts, log: opts.Logger.With("component", "api"), mux: http.NewServeMux(), enrollments: map[string]pendingEnrollment{}}
	s.routes = s.allRoutes()
	s.largeBody = map[string]bool{}
	for _, rt := range s.routes {
		s.mux.Handle(rt.Method+" "+rt.Path, s.wrap(rt))
		if rt.MaxBody > 0 {
			s.largeBody[rt.Method+" "+rt.Path] = true
		}
	}
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		s.writeError(w, r, errf(http.StatusNotFound, "not_found", "no such endpoint"))
	})
	if opts.UI != nil {
		s.mux.Handle("/", uiHandler(opts.UI))
	} else {
		s.mux.Handle("/", noUIHandler())
	}
	s.srv = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: WebSocket streams are long-lived; handler contexts carry RequestTimeout.
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	return s, nil
}

// Routes returns the route table (for the OpenAPI generator and tests).
func (s *Server) Routes() []Route { return s.routes }

// Handler returns the fully wrapped HTTP handler (middleware + router).
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = s.bodyLimit(h)
	h = s.sourceFilter(h)
	h = s.securityHeaders(h)
	h = s.requestLog(h)
	h = s.recoverer(h)
	return h
}

// Serve accepts connections on ln until ctx is cancelled. With tlsConf != nil the listener is
// upgraded to TLS (HTTP/2 enabled).
func (s *Server) Serve(ctx context.Context, ln net.Listener, tlsConf *tls.Config) error {
	errCh := make(chan error, 1)
	if tlsConf != nil {
		s.srv.TLSConfig = tlsConf
		go func() { errCh <- s.srv.ServeTLS(ln, "", "") }()
		s.log.Info("api listening", "addr", ln.Addr().String(), "tls", true)
	} else {
		go func() { errCh <- s.srv.Serve(ln) }()
		s.log.Warn("api listening without TLS (development mode)", "addr", ln.Addr().String())
	}
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// ---------------------------------------------------------------------------------------------
// Middleware

type ctxKey int

const reqInfoKey ctxKey = iota

// reqInfo is per-request state shared between middleware, handlers and the audit writer.
type reqInfo struct {
	id     string
	detail map[string]any
}

func info(r *http.Request) *reqInfo {
	if ri, ok := r.Context().Value(reqInfoKey).(*reqInfo); ok {
		return ri
	}
	return &reqInfo{detail: map[string]any{}}
}

// auditDetail records a key/value pair in the audit entry of the current request.
func auditDetail(r *http.Request, key string, v any) { info(r).detail[key] = v }

var reRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
				s.writeError(w, r, errf(http.StatusInternalServerError, "internal", "internal server error"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach Hijack/Flush for WebSocket upgrades.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !reRequestID.MatchString(id) {
			id = newRequestID()
		}
		ri := &reqInfo{id: id, detail: map[string]any{}}
		r = r.WithContext(context.WithValue(r.Context(), reqInfoKey, ri))
		w.Header().Set("X-Request-ID", id)
		sw := &statusWriter{ResponseWriter: w}
		start := s.opts.Now()
		next.ServeHTTP(sw, r)
		lvl := slog.LevelDebug
		if sw.status >= 500 {
			lvl = slog.LevelWarn
		}
		s.log.Log(r.Context(), lvl, "request", "id", id, "method", r.Method, "path", r.URL.Path, "status", sw.status,
			"bytes", sw.bytes, "ms", s.opts.Now().Sub(start).Milliseconds(), "src", clientIP(r))
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			h.Set("Cache-Control", "no-store")
		}
		if !s.opts.InsecureCookies {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sourceFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.view().sourceAllowed(clientIP(r)) {
			s.log.Warn("request from disallowed source", "src", clientIP(r), "path", r.URL.Path)
			s.writeError(w, r, errf(http.StatusForbidden, "auth.source_not_allowed", "management access from this address is not allowed"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && !s.largeBody[r.Method+" "+r.URL.Path] {
			r.Body = http.MaxBytesReader(w, r.Body, s.opts.MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}
