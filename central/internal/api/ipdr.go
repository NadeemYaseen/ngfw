package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/ipdr"
)

// RoleIPDR may use the IPDR operations and its own account, nothing else (ADR-0183 §2). It is
// outside the auditor < operator < admin order; administrators have its rights too.
const RoleIPDR = "ipdr"

// ipdrAllowed reports whether p may use the IPDR operations.
func ipdrAllowed(p Principal) bool { return p.Role == RoleIPDR || p.Role == RoleAdmin }

// ipdrRoutes mounts the IPDR core's operations.
func (s *Server) ipdrRoutes() []Route {
	svc := s.ipdr
	off := svc == nil
	if off {
		svc = ipdr.New(ipdr.Host{Engine: &ipdr.Engine{}}) // for the documentation
	}
	var out []Route
	for _, op := range svc.Ops() {
		rt := Route{Method: op.Method, Path: "/api/v1/ipdr" + op.Path, ID: op.ID, Tag: "ipdr", MinRole: RoleIPDR, Audit: op.Audit, Summary: op.Summary,
			Description: op.Description, Request: op.Request, Response: op.Response, MaxBody: op.MaxBody}
		switch {
		case op.Admin:
			rt.MinRole = RoleAdmin
		case op.Public:
			rt.MinRole = RolePublic
		}
		if op.File {
			rt.RawSuccess = ipdr.FileResponse()
		}
		rt.Params = op.Params
		rt.Handler = func(w http.ResponseWriter, r *http.Request) (any, error) {
			if off {
				return nil, errf(http.StatusServiceUnavailable, "ipdr.unavailable", "IPDR needs Central's ClickHouse store and its secrets key")
			}
			p, ctx := principal(r.Context()), r.Context()
			if op.Public {
				ctx = s.publicTenant(r)
			}
			if op.Timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, op.Timeout)
				defer cancel()
				rc := http.NewResponseController(w)
				end := time.Now().Add(op.Timeout + 10*time.Second)
				_, _ = rc.SetReadDeadline(end), rc.SetWriteDeadline(end)
			}
			name := p.Name
			if p.Kind == KindToken {
				name = "token:" + name // never taken for a user of the same name
			}
			c := &ipdr.Call{Actor: ipdr.Actor{Name: name, Admin: p.Role == RoleAdmin}, HTTP: r.WithContext(ctx), Detail: map[string]any{}}
			v, err := op.Handle(ctx, c)
			if pp, ok := r.Context().Value(ctxKey{}).(*Principal); ok {
				pp.detail = c.Detail
			}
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
				_, _ = w.Write(f.Data)
				return nil, nil
			}
			return v, nil
		}
		out = append(out, rt)
	}
	return out
}

// publicTenant scopes a request without a sign-in to the tenant it names, or the default one:
// each tenant's portal shows its own name and logo before anybody signed in.
func (s *Server) publicTenant(r *http.Request) context.Context {
	t := strings.ToLower(strings.TrimSpace(r.Header.Get(TenantHeader)))
	if !reUUID.MatchString(t) {
		t = tenancy.DefaultID
	}
	return tenancy.Tenant(r.Context(), t)
}
