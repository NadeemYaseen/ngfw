package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/openapi"
	"github.com/gencore/ngfw/pkg/syslogfwd"
)

var auditFilterParams = []openapi.Param{
	{Name: "from", In: "query", Description: "Entries at or after this time (RFC 3339)", Schema: map[string]any{"type": "string", "format": "date-time"}},
	{Name: "to", In: "query", Description: "Entries before this time (RFC 3339)", Schema: map[string]any{"type": "string", "format": "date-time"}},
	{Name: "actor", In: "query", Description: "Exact actor name", Schema: map[string]any{"type": "string"}},
	{Name: "action", In: "query", Description: "Action prefix, e.g. devices. or auth.login", Schema: map[string]any{"type": "string"}},
	{Name: "result", In: "query", Description: "success | failure | denied", Schema: map[string]any{"type": "string", "enum": []string{"success", "failure", "denied"}}},
}

func auditFilter(r *http.Request) (store.AuditFilter, error) {
	q := r.URL.Query()
	var f store.AuditFilter
	var err error
	if f.Before, err = queryInt(r, "before"); err != nil {
		return f, err
	}
	limit, err := queryInt(r, "limit")
	if err != nil {
		return f, err
	}
	f.Limit = int(limit)
	for name, dst := range map[string]*time.Time{"from": &f.From, "to": &f.To} {
		if v := q.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return f, errf(http.StatusBadRequest, "request.bad_query", "%s must be an RFC 3339 time", name)
			}
			*dst = t
		}
	}
	f.Actor, f.ActionPrefix, f.Result = q.Get("actor"), q.Get("action"), q.Get("result")
	if f.Result != "" && f.Result != "success" && f.Result != "failure" && f.Result != "denied" {
		return f, errf(http.StatusBadRequest, "request.bad_query", "result must be success, failure or denied")
	}
	if len(f.Actor) > 128 || len(f.ActionPrefix) > 128 {
		return f, errf(http.StatusBadRequest, "request.bad_query", "filter too long")
	}
	return f, nil
}

// AuditForwarding lists SIEM targets for the Central audit log.
type AuditForwarding struct {
	Targets []appconfig.SyslogTarget `json:"targets"`
}

const auditForwardingKey = "audit_forwarding"

// LoadAuditForwarding applies the stored targets to the forwarder (startup and periodic reload).
func (s *Server) LoadAuditForwarding(ctx context.Context, hostname string) error {
	if s.fwd == nil {
		return nil
	}
	var af AuditForwarding
	if _, err := s.b.SettingJSON(ctx, auditForwardingKey, &af); err != nil {
		return err
	}
	s.fwd.Configure(hostname, af.Targets)
	return nil
}

func (s *Server) forwardAudit(e store.AuditEntry) {
	if s.fwd == nil {
		return
	}
	text := fmt.Sprintf("%s %s by %s (%s): %s", e.Action, e.Target, e.Actor, e.Method, e.Result)
	// Sequence numbers count per chain (ADR-0136 §8): name the chain the entry belongs to.
	if e.TenantID == nil {
		text = "[provider] " + text
	} else if *e.TenantID != tenancy.DefaultID {
		text = "[tenant " + *e.TenantID + "] " + text
	}
	s.fwd.Send(syslogfwd.AuditMessage(e.Time, uint64(e.Seq), e.Action, e.Result, e.Actor, "", e.Method, e.SourceIP, e.Target, e.Status, text))
}

func validTargets(ts []appconfig.SyslogTarget) error {
	if len(ts) > 8 {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "at most 8 targets")
	}
	for _, t := range ts {
		if h, p, err := net.SplitHostPort(t.Address); err != nil || h == "" || p == "" {
			return errf(http.StatusUnprocessableEntity, "resource.invalid", "address %q must be host:port", t.Address)
		}
		if t.Protocol != "" && t.Protocol != "udp" && t.Protocol != "tcp" && t.Protocol != "tls" {
			return errf(http.StatusUnprocessableEntity, "resource.invalid", "protocol must be udp, tcp or tls")
		}
		if t.Format != "" && t.Format != "rfc5424" && t.Format != "cef" && t.Format != "json" {
			return errf(http.StatusUnprocessableEntity, "resource.invalid", "format must be rfc5424, cef or json")
		}
	}
	return nil
}

func (s *Server) auditRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/audit/export", ID: "audit.export", Tag: "audit", Summary: "Export filtered audit entries, oldest first, as CSV or NDJSON (includes hashes for offline verification)", MinRole: RoleAuditor, Audit: true,
			Params: append([]openapi.Param{{Name: "format", In: "query", Description: "csv (default) | ndjson", Schema: map[string]any{"type": "string", "enum": []string{"csv", "ndjson"}}}}, auditFilterParams...),
			RawSuccess: map[string]any{"description": "Export", "content": map[string]any{
				"text/csv":             map[string]any{"schema": map[string]any{"type": "string"}},
				"application/x-ndjson": map[string]any{"schema": map[string]any{"type": "string"}},
			}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				f, err := auditFilter(r)
				if err != nil {
					return nil, err
				}
				format := r.URL.Query().Get("format")
				if format == "" {
					format = "csv"
				}
				if format != "csv" && format != "ndjson" {
					return nil, errf(http.StatusBadRequest, "request.bad_query", "format must be csv or ndjson")
				}
				stamp := time.Now().UTC().Format("20060102T150405Z")
				if format == "csv" {
					w.Header().Set("Content-Type", "text/csv; charset=utf-8")
					w.Header().Set("Content-Disposition", `attachment; filename="gencore-central-audit-`+stamp+`.csv"`)
					cw := csv.NewWriter(w)
					_ = cw.Write([]string{"seq", "ts", "actor", "method", "action", "target", "result", "status", "src_ip", "detail", "prev_hash", "hash", "tenant_id"})
					err = s.b.EachAudit(r.Context(), f, func(e store.AuditEntry) error {
						tenant := ""
						if e.TenantID != nil {
							tenant = *e.TenantID
						}
						return cw.Write([]string{strconv.FormatInt(e.Seq, 10), e.Time.UTC().Format(time.RFC3339Nano), csvSafe(e.Actor), e.Method, e.Action, csvSafe(e.Target), e.Result,
							strconv.Itoa(e.Status), e.SourceIP, csvSafe(string(e.Detail)), e.PrevHash, e.Hash, tenant})
					})
					cw.Flush()
				} else {
					w.Header().Set("Content-Type", "application/x-ndjson")
					w.Header().Set("Content-Disposition", `attachment; filename="gencore-central-audit-`+stamp+`.ndjson"`)
					enc := json.NewEncoder(w)
					err = s.b.EachAudit(r.Context(), f, func(e store.AuditEntry) error { return enc.Encode(e) })
				}
				if err != nil {
					s.log.Error("audit export interrupted", "err", err)
				}
				return nil, nil
			}},
		{Method: "GET", Path: "/api/v1/compliance", ID: "compliance.summary", Tag: "audit", Summary: "Access hygiene and fleet state for compliance reviews", MinRole: RoleAuditor, Response: store.Compliance{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.compliance(r.Context()) }},
		{Method: "GET", Path: "/api/v1/settings/audit-forwarding", ID: "settings.audit_forwarding_get", Tag: "audit", Summary: "SIEM targets that receive every Central audit entry", MinRole: RoleAdmin, Response: AuditForwarding{}, Provider: true,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				af := AuditForwarding{Targets: []appconfig.SyslogTarget{}}
				_, err := s.b.SettingJSON(r.Context(), auditForwardingKey, &af)
				return af, err
			}},
		{Method: "PUT", Path: "/api/v1/settings/audit-forwarding", ID: "settings.audit_forwarding_put", Tag: "audit", Summary: "Replace the audit SIEM targets (RFC 5424, CEF or JSON over UDP, TCP or TLS)", MinRole: RoleAdmin, Audit: true, Provider: true,
			Request: AuditForwarding{}, Response: AuditForwarding{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in AuditForwarding
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.Targets == nil {
					in.Targets = []appconfig.SyslogTarget{}
				}
				if err := validTargets(in.Targets); err != nil {
					return nil, err
				}
				if err := s.b.SetSettingJSON(r.Context(), auditForwardingKey, in); err != nil {
					return nil, err
				}
				if s.fwd != nil {
					s.fwd.Configure("", in.Targets)
				}
				return in, nil
			}},
	}
}

// csvSafe neutralises spreadsheet formula injection in free-text fields.
func csvSafe(v string) string {
	if v != "" && (v[0] == '=' || v[0] == '+' || v[0] == '-' || v[0] == '@') {
		return "'" + v
	}
	return v
}

// providerAuditRoutes serve the provider's own audit chain (ADR-0136 §8): provider-only routes
// and provider sign-ins. Tenant chains are read with /api/v1/audit in the tenant's scope.
func (s *Server) providerAuditRoutes() []Route {
	var out []Route
	for _, rt := range append(s.routeTable(), s.auditRoutes()...) {
		switch rt.ID {
		case "audit.list", "audit.verify", "audit.export":
			rt.ID = "provider_" + rt.ID
			rt.Path = strings.Replace(rt.Path, "/api/v1/audit", "/api/v1/provider/audit", 1)
			rt.Summary += " (the provider's chain)"
			rt.Provider = true
			out = append(out, rt)
		}
	}
	return out
}
