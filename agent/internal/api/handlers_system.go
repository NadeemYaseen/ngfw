package api

import (
	"net/http"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/version"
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
