package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/livestats"
	"github.com/gencore/ngfw/agent/internal/retention"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// HealthResponse mirrors /readyz on the operational port for authenticated API clients.
type HealthResponse struct {
	Status string          `json:"status" jsonschema:"enum=ready,enum=not_ready"`
	Checks []health.Result `json:"checks"`
}

// AuditPage is a page of audit entries, newest first.
type AuditPage struct {
	Entries    []audit.Entry `json:"entries"`
	NextBefore uint64        `json:"next_before,omitempty" jsonschema:"description=Pass as ?before= to fetch the next (older) page; absent on the last page"`
}

// AuditVerifyResponse is the result of re-hashing the whole audit chain.
type AuditVerifyResponse struct {
	OK      bool   `json:"ok"`
	Entries int    `json:"entries"`
	Error   string `json:"error,omitempty"`
}

func (s *Server) handleVersion(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	return version.Get(), nil
}

// DefaultNoticesFile is where the installer puts the bundle's third-party notices.
const DefaultNoticesFile = "/usr/share/doc/gencore/THIRD-PARTY-NOTICES.txt"

// handleNotices serves the third-party notices of the installed release (DOC-02).
func (s *Server) handleNotices(w http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	path := s.opts.NoticesFile
	if path == "" {
		path = DefaultNoticesFile
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errf(http.StatusNotFound, "system.no_notices", "the third-party notices are not installed (%s)", path)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
	return responded, nil
}

func (s *Server) handleHealth(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	out := HealthResponse{Status: "ready", Checks: []health.Result{}}
	if s.opts.Health == nil {
		return out, nil
	}
	results, ok := s.opts.Health.Run(r.Context(), 2*time.Second)
	if results != nil {
		out.Checks = results
	}
	if !ok {
		out.Status = "not_ready"
	}
	return out, nil
}

func (s *Server) handleDataplane(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Dataplane == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "data-plane statistics are not available in this build")
	}
	snap, err := s.opts.Dataplane.Snapshot(r.Context())
	if err != nil || snap == nil {
		detail := "the VPP stats segment cannot be read"
		if err != nil {
			detail += ": " + err.Error()
		}
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%s", detail)
	}
	return snap, nil
}

// handleAppsLive returns the live per-application traffic (DPI-03, ADR-0104).
func (s *Server) handleAppsLive(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.LiveApps == nil {
		return livestats.AppsLive{Applications: []livestats.AppRate{}}, nil
	}
	return s.opts.LiveApps.Apps(), nil
}

func (s *Server) handleDataplaneRates(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	var after int64
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, errf(http.StatusBadRequest, "request.bad_query", "after must be a time in Unix milliseconds")
		}
		after = n
	}
	if s.opts.LiveRates == nil || !s.opts.LiveRates.Up() {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not running")
	}
	return s.opts.LiveRates.Rates(after), nil
}

func (s *Server) handleAnalyticsDashboard(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	window := r.URL.Query().Get("window")
	if window == "" {
		window = "1h"
	}
	if _, ok := analytics.Windows[window]; !ok {
		return nil, errf(http.StatusBadRequest, "request.bad_query", "window must be one of 15m, 1h, 6h, 24h, 7d")
	}
	if s.opts.Analytics == nil {
		return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "analytics are not configured (telemetry disabled)")
	}
	d, err := s.opts.Analytics.Dashboard(r.Context(), window)
	if err != nil {
		s.log.Warn("analytics query failed", "window", window, "err", err)
		return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "the analytics store cannot answer right now")
	}
	return d, nil
}

// SessionPage, AlertPage and ClientPage wrap explorer results (next_before pages backwards).
type SessionPage struct {
	Sessions   []analytics.Session `json:"sessions"`
	NextBefore int64               `json:"next_before,omitempty"`
}

// FlowPage is a page of flow records, newest first (UI-06).
type FlowPage struct {
	Flows      []analytics.FlowRecord `json:"flows"`
	NextBefore int64                  `json:"next_before,omitempty"`
}

// L2EventPage is a page of L2 guard alerts, newest first (FW-14).
type L2EventPage struct {
	Events     []analytics.L2Event `json:"events"`
	NextBefore int64               `json:"next_before,omitempty"`
}

// DHCPDevicePage is a page of DHCP identities per MAC, most recently seen first (ADR-0129).
type DHCPDevicePage struct {
	Devices    []analytics.DHCPDevice `json:"devices"`
	NextBefore int64                  `json:"next_before,omitempty"`
}

// DNSAnswerPage is a page of DNS answers, newest first (ADR-0129).
type DNSAnswerPage struct {
	Answers    []analytics.DNSAnswer `json:"answers"`
	NextBefore int64                 `json:"next_before,omitempty"`
}

// NATLogPage is the NAT translations active in the requested range, newest first (ADR-0039).
type NATLogPage struct {
	Translations []analytics.NATTranslation `json:"translations"`
	From         int64                      `json:"from"`
	To           int64                      `json:"to"`
	// CGNAT names the subscriber behind a searched public address and port from the CGNAT
	// mappings in force then; deterministic NAT logs no sessions (ADR-0140 §6).
	CGNAT *CGNATHistory `json:"cgnat,omitempty"`
}

// AlertPage is a page of IDS alerts, newest first.
type AlertPage struct {
	Alerts     []analytics.AlertDetail `json:"alerts"`
	NextBefore int64                   `json:"next_before,omitempty"`
}

// ClientPage lists clients by traffic.
type ClientPage struct {
	Clients []analytics.ClientStat `json:"clients"`
}

func explorerFilter(r *http.Request) (analytics.Filter, error) {
	q := r.URL.Query()
	f := analytics.Filter{Window: q.Get("window"), IP: q.Get("ip"), App: q.Get("app"), Zone: q.Get("zone"), Verdict: q.Get("verdict"), Text: q.Get("q"), User: q.Get("user")}
	num := func(name string, bits int) (uint64, error) {
		v := q.Get(name)
		if v == "" {
			return 0, nil
		}
		n, err := strconv.ParseUint(v, 10, bits)
		if err != nil {
			return 0, errf(http.StatusBadRequest, "request.bad_query", "%s must be a number", name)
		}
		return n, nil
	}
	port, err := num("port", 16)
	if err != nil {
		return f, err
	}
	sev, err := num("severity", 8)
	if err != nil {
		return f, err
	}
	limit, err := num("limit", 16)
	if err != nil {
		return f, err
	}
	before, err := num("before", 63)
	if err != nil {
		return f, err
	}
	f.Port, f.Severity, f.Limit, f.Before = uint16(port), uint8(sev), int(limit), int64(before)
	return f, nil
}

func (s *Server) explore(r *http.Request, run func(analytics.Filter) (any, error)) (any, error) {
	if s.opts.Analytics == nil {
		return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "analytics are not configured (telemetry disabled)")
	}
	f, err := explorerFilter(r)
	if err != nil {
		return nil, err
	}
	out, err := run(f)
	var apiErr *Error
	switch {
	case err == nil:
		return out, nil
	case errors.As(err, &apiErr):
		return nil, err
	case errors.Is(err, analytics.ErrBadFilter), errors.Is(err, analytics.ErrBadWindow):
		return nil, errf(http.StatusBadRequest, "request.bad_query", "%s", strings.TrimPrefix(err.Error(), "analytics: "))
	default:
		s.log.Warn("analytics query failed", "path", r.URL.Path, "err", err)
		return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "the analytics store cannot answer right now")
	}
}

func (s *Server) handleSessionsExplorer(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		f.Long = f.IP != "" // one client's sessions: as far back as they are kept
		rows, err := s.opts.Analytics.Sessions(r.Context(), f)
		if err != nil {
			return nil, err
		}
		page := SessionPage{Sessions: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].Start
		}
		return page, nil
	})
}

// handleFlowsExplorer lists raw flow records (UI-06), optionally one session's, with the rule
// names of the running policy.
func (s *Server) handleFlowsExplorer(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		var session uint64
		if v := r.URL.Query().Get("session"); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return nil, errf(http.StatusBadRequest, "request.bad_query", "session must be a session id")
			}
			session = n
		}
		rows, err := s.opts.Analytics.Flows(r.Context(), f, session)
		if err != nil {
			return nil, err
		}
		names := map[string]string{}
		if cfg, _ := s.opts.Store.Running(); cfg != nil && cfg.Policy != nil {
			for _, ru := range cfg.Policy.Rules {
				names[ru.ID] = ru.Name
			}
		}
		for i := range rows {
			rows[i].RuleName = names[rows[i].RuleID]
		}
		page := FlowPage{Flows: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].TS
		}
		return page, nil
	})
}

// handleL2Events lists the L2 guard's alerts (FW-14, ADR-0103).
func (s *Server) handleL2Events(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		rows, err := s.opts.Analytics.L2Events(r.Context(), f, r.URL.Query().Get("level"))
		if err != nil {
			return nil, err
		}
		page := L2EventPage{Events: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].TS
		}
		return page, nil
	})
}

// handleDHCPDevices lists the DHCP identities gdpi saw, per MAC (TEL-07, ADR-0129).
func (s *Server) handleDHCPDevices(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		rows, err := s.opts.Analytics.DHCPDevices(r.Context(), f)
		if err != nil {
			return nil, err
		}
		page := DHCPDevicePage{Devices: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].LastSeen
		}
		return page, nil
	})
}

// handleDNSAnswers lists the DNS answers gdpi saw (ADR-0129).
func (s *Server) handleDNSAnswers(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		rows, err := s.opts.Analytics.DNSAnswers(r.Context(), f)
		if err != nil {
			return nil, err
		}
		page := DNSAnswerPage{Answers: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].TS
		}
		return page, nil
	})
}

// natTime reads a time parameter given as unix milliseconds or RFC 3339.
func natTime(q url.Values, name string) (int64, error) {
	v := strings.TrimSpace(q.Get(name))
	if v == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
		return n, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return 0, errf(http.StatusBadRequest, "request.bad_query", "%s must be unix milliseconds or an RFC 3339 time", name)
	}
	return t.UnixMilli(), nil
}

func (s *Server) handleNATLog(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Analytics == nil {
		// Without the analytics store, CGNAT still answers from its mappings (ADR-0140 §6).
		f, err := explorerFilter(r)
		if err != nil {
			return nil, err
		}
		nf, err := natFilter(r, f)
		if err != nil {
			return nil, err
		}
		page := NATLogPage{Translations: []analytics.NATTranslation{}, From: nf.From, To: nf.To}
		if err := s.addCGNAT(r, nf, &page); err != nil {
			return nil, err
		}
		if page.CGNAT == nil {
			return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "analytics are not configured (telemetry disabled)")
		}
		return page, nil
	}
	return s.explore(r, func(f analytics.Filter) (any, error) {
		nf, err := natFilter(r, f)
		if err != nil {
			return nil, err
		}
		rows, err := s.opts.Analytics.NATLog(r.Context(), nf)
		if err != nil {
			return nil, err
		}
		page := NATLogPage{Translations: rows, From: nf.From, To: nf.To}
		if err := s.addCGNAT(r, nf, &page); err != nil {
			return nil, err
		}
		return page, nil
	})
}

// natFilter reads a NAT log search's parameters.
func natFilter(r *http.Request, f analytics.Filter) (analytics.NATFilter, error) {
	q := r.URL.Query()
	nf := analytics.NATFilter{Public: q.Get("public"), Inside: q.Get("inside"), Port: f.Port, Limit: f.Limit}
	var err error
	if nf.From, err = natTime(q, "from"); err != nil {
		return nf, err
	}
	if nf.To, err = natTime(q, "to"); err != nil {
		return nf, err
	}
	if v := q.Get("public_port"); v != "" {
		p, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return nf, errf(http.StatusBadRequest, "request.bad_query", "public_port must be a number")
		}
		nf.PublicPort = uint16(p)
	}
	// "at" is the usual request: one moment, searched with two minutes either side.
	if at, err := natTime(q, "at"); err != nil {
		return nf, err
	} else if at > 0 {
		nf.From, nf.To = at-2*60_000, at+2*60_000
	}
	if nf.To == 0 {
		nf.To = time.Now().UnixMilli()
	}
	if nf.From == 0 {
		nf.From = nf.To - 24*3600_000
	}
	return nf, nil
}

// addCGNAT adds the CGNAT subscriber behind a searched public address and port: deterministic
// NAT logs no sessions (FW-11, ADR-0140 §6).
func (s *Server) addCGNAT(r *http.Request, nf analytics.NATFilter, page *NATLogPage) error {
	a, err := netip.ParseAddr(nf.Public)
	if err != nil || nf.PublicPort == 0 {
		return nil
	}
	h, err := s.cgnatHistory(r.Context(), a, nf.PublicPort, nf.From, nf.To)
	if err != nil {
		s.log.Warn("CGNAT mapping history unavailable", "err", err)
		return nil
	}
	if h != nil && len(h.Answers) > 0 {
		page.CGNAT = h
	}
	return nil
}

func (s *Server) handleAlertsExplorer(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		rows, err := s.opts.Analytics.Alerts(r.Context(), f)
		if err != nil {
			return nil, err
		}
		page := AlertPage{Alerts: rows}
		if n := len(rows); n > 0 && n == limitOr(f.Limit) {
			page.NextBefore = rows[n-1].TS
		}
		return page, nil
	})
}

func (s *Server) handleClientsExplorer(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		rows, err := s.opts.Analytics.Clients(r.Context(), f)
		if err != nil {
			return nil, err
		}
		return ClientPage{Clients: rows}, nil
	})
}

// UserPage lists users by traffic (ADR-0055).
type UserPage struct {
	Users []analytics.UserStat `json:"users"`
}

func (s *Server) handleUsersExplorer(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		rows, err := s.opts.Analytics.Users(r.Context(), f)
		if err != nil {
			return nil, err
		}
		return UserPage{Users: rows}, nil
	})
}

// SignaturePage is the window's IDS signatures by alert count (UI-07 rule tuning).
type SignaturePage struct {
	Signatures []analytics.SignatureStat `json:"signatures"`
}

// handleSignatures lists the noisiest IDS signatures, for tuning (ADR-0105).
func (s *Server) handleSignatures(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		window := f.Window
		if window == "" {
			window = "24h"
		}
		rows, err := s.opts.Analytics.Signatures(r.Context(), window, f.Limit)
		if err != nil {
			return nil, err
		}
		return SignaturePage{Signatures: rows}, nil
	})
}

func (s *Server) handleApplications(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.Applications(r.Context(), f.Window)
	})
}

// handleRuleHitHistory is the rules' use over a window (FW-05).
func (s *Server) handleRuleHitHistory(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.RuleHits(r.Context(), r.URL.Query().Get("window"))
	})
}

func (s *Server) handleClientDetail(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.ClientDetail(r.Context(), r.PathValue("ip"), f.Window)
	})
}

// handleUserDetail is one user's traffic over all their addresses (TEL-07).
func (s *Server) handleUserDetail(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.UserDetail(r.Context(), r.PathValue("user"), f.Window)
	})
}

// handleClientWeb is one client's web activity (TEL-14): sites by name with URL categories.
func (s *Server) handleClientWeb(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.ClientWeb(r.Context(), r.PathValue("ip"), f.Window, f.Text, r.URL.Query().Get("category"), f.Limit)
	})
}

func (s *Server) handleClientFiles(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.ClientFiles(r.Context(), r.PathValue("ip"), f.Window, f.Text, f.Limit)
	})
}

func (s *Server) handleDNSBlocks(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.DNSBlocks(r.Context(), f.IP, f.Window, f.Text, f.Limit)
	})
}

func (s *Server) handleWebRequests(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.WebRequests(r.Context(), f.IP, f.Window, f.Text, f.Limit)
	})
}

// handleWebReport is the web activity of all clients (TEL-14) from the hourly site summary.
func (s *Server) handleWebReport(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		q := r.URL.Query()
		return s.opts.Analytics.WebReport(r.Context(), analytics.WebReportFilter{Window: f.Window, Text: f.Text,
			Category: q.Get("category"), Zone: f.Zone, User: f.User, Site: q.Get("site"), Limit: f.Limit})
	})
}

func (s *Server) handleClientEmail(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	return s.explore(r, func(f analytics.Filter) (any, error) {
		return s.opts.Analytics.ClientEmail(r.Context(), r.PathValue("ip"), f.Window, f.Text, f.Limit)
	})
}

func limitOr(n int) int {
	switch {
	case n <= 0:
		return 100
	case n > 1000:
		return 1000
	}
	return n
}

func (s *Server) handleAudit(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	limit, err := queryUint(r, "limit", 100)
	if err != nil {
		return nil, err
	}
	before, err := queryUint(r, "before", 0)
	if err != nil {
		return nil, err
	}
	if limit == 0 || limit > 1000 {
		limit = 1000
	}
	entries, err := s.opts.Audit.Tail(int(limit), before)
	if err != nil {
		return nil, err
	}
	out := AuditPage{Entries: entries}
	if out.Entries == nil {
		out.Entries = []audit.Entry{}
	}
	if uint64(len(entries)) == limit && entries[len(entries)-1].Seq > 1 {
		out.NextBefore = entries[len(entries)-1].Seq
	}
	return out, nil
}

func (s *Server) handleAuditVerify(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	n, err := s.opts.Audit.Verify()
	out := AuditVerifyResponse{OK: err == nil, Entries: n}
	if err != nil {
		out.Error = err.Error()
	}
	return out, nil
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	doc, err := s.OpenAPI()
	if err != nil {
		return nil, err
	}
	w.Header().Set("Content-Type", "application/vnd.oai.openapi+json;version=3.1")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
	return responded, nil
}

// RetentionSource reports the analytics store's retention (agent/internal/retention).
type RetentionSource interface {
	Status(ctx context.Context, r appconfig.Retention) (retention.Status, error)
}

func (s *Server) handleRetention(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Retention == nil {
		return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "this appliance has no local analytics store")
	}
	var want appconfig.Retention
	if cfg, _ := s.opts.Store.Running(); cfg != nil {
		want = cfg.Telemetry.Retention
	}
	st, err := s.opts.Retention.Status(r.Context(), want)
	if err != nil {
		return nil, errf(http.StatusBadGateway, "analytics.query_failed", "%v", err)
	}
	return st, nil
}
