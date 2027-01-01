package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/policy"
)

// ipdrPrefix is where the IPDR operations are, on the appliance and in Central (ADR-0183 §1).
const ipdrPrefix = "/api/v1/ipdr"

// ipdrRoutes mounts the IPDR core's operations.
func (s *Server) ipdrRoutes() []Route {
	svc := s.opts.IPDR
	off := svc == nil
	if off {
		svc = ipdr.New(ipdr.Host{Engine: &ipdr.Engine{}}) // for the documentation
	}
	var out []Route
	for _, op := range svc.Ops() {
		rt := Route{Method: op.Method, Path: ipdrPrefix + op.Path, OperationID: op.ID, Tag: "ipdr", Permission: PermIPDR, Audit: op.Audit,
			Summary: op.Summary, Description: op.Description, Request: op.Request, Response: op.Response, MaxBody: op.MaxBody, Timeout: op.Timeout}
		switch {
		case op.Admin:
			rt.Permission = PermIPDRManage
		case op.Public:
			rt.Permission = PermNone
		}
		if op.File {
			rt.RawSuccess = ipdr.FileResponse()
		}
		for _, p := range op.Params {
			rt.Params = append(rt.Params, Param(p))
		}
		rt.Handler = func(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
			if off {
				return nil, errf(http.StatusServiceUnavailable, "ipdr.unavailable", "this appliance keeps no records of its own; use the IPDR portal of Gencore Central")
			}
			var a ipdr.Actor
			if p != nil {
				a = ipdr.Actor{Name: p.User, Admin: p.Role == appconfig.RoleAdmin}
			}
			v, err := op.Handle(r.Context(), &ipdr.Call{Actor: a, HTTP: r, Detail: info(r).detail})
			if err != nil {
				var e *ipdr.Error
				if errors.As(err, &e) {
					return nil, errf(e.Status, e.Code, "%s", e.Detail)
				}
				return nil, err
			}
			if f, ok := v.(*ipdr.File); ok {
				w.Header().Set("Content-Type", f.Type)
				w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(f.Name, `"`, "")+`"`)
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(f.Data)
				return responded, nil
			}
			return v, nil
		}
		out = append(out, rt)
	}
	return out
}

// CGNATSpan is a deterministic mapping with the time it was in force.
type CGNATSpan struct {
	policy.CGNATMapping
	From, To time.Time
}

// CGNATSpans reconstructs every mapping the audit log knows of, oldest state to now (ADR-0140).
func CGNATSpans(current []policy.CGNATMapping, now time.Time, walk func(func(audit.Entry) bool) error) ([]CGNATSpan, error) {
	oldest := now
	spans, _, err := cgnatMappingsDuring(current, 0, now.UnixMilli(), now, func(f func(audit.Entry) bool) error {
		return walk(func(e audit.Entry) bool { oldest = e.Time; return f(e) })
	})
	if err != nil {
		return nil, err
	}
	out := make([]CGNATSpan, 0, len(spans))
	for _, sp := range spans {
		from := time.UnixMilli(sp.from)
		if sp.from == 0 {
			from = oldest // in force since then at least; the log does not go back further
		}
		out = append(out, CGNATSpan{sp.m, from, time.UnixMilli(sp.to)})
	}
	return out, nil
}
