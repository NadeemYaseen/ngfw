package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/openapi"
)

// TenantHeader selects the tenant a provider principal works in (CEN-09, ADR-0136 §4). Without
// it a provider principal works in the default tenant; tenant principals may only name their own.
const TenantHeader = "X-Gencore-Tenant"

// TenantBackend manages tenants (provider routes).
type TenantBackend interface {
	ListTenants(ctx context.Context) ([]store.Tenant, error)
	GetTenant(ctx context.Context, id string) (store.Tenant, error)
	CreateTenant(ctx context.Context, in store.TenantInput, by string) (store.Tenant, error)
	UpdateTenant(ctx context.Context, id string, in store.TenantInput) (store.Tenant, error)
	DeleteTenant(ctx context.Context, id string) error
	GroupTenants(ctx context.Context, groupIDs []string) ([]string, error)
}

// TenantRef names a tenant the caller may work in (the UI's tenant switcher).
type TenantRef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Default  bool   `json:"default"`
	Disabled bool   `json:"disabled"`
}

// provider reports whether the caller is a provider principal (not bound to one tenant).
func (p Principal) provider() bool { return p.Tenant == "" && p.Kind != KindDevice }

// selectTenant scopes the request (ADR-0136 §1, §4, §5): devices and tenant principals to their
// own tenant, provider principals to the tenant of the X-Gencore-Tenant header (default: the
// default tenant), and provider-only routes to every tenant. Public routes get no scope, so a
// store call that needs one fails closed.
func (s *Server) selectTenant(r *http.Request, rt Route, p *Principal) (*http.Request, error) {
	if rt.MinRole == RolePublic {
		return r, nil
	}
	ctx := r.Context()
	hdr := strings.ToLower(strings.TrimSpace(r.Header.Get(TenantHeader)))
	var sc tenancy.Scope
	switch {
	case p.Kind == KindDevice:
		sc = tenancy.Scope{Tenant: p.Tenant}
	case p.Tenant != "":
		if rt.Provider {
			return r, errf(http.StatusForbidden, "auth.provider_only", "%s is for the provider operating Central, not for tenant %s", rt.ID, p.Tenant)
		}
		if hdr != "" && hdr != p.Tenant {
			return r, errf(http.StatusForbidden, "tenant.forbidden", "%s may only work in its own tenant", p.Name)
		}
		sc = tenancy.Scope{Tenant: p.Tenant}
	case rt.Provider:
		sc = tenancy.Scope{Provider: true}
	default:
		t := tenancy.DefaultID
		if hdr != "" {
			if !reUUID.MatchString(hdr) {
				return r, errf(http.StatusBadRequest, "request.bad_tenant", "%s must be a tenant id (UUID)", TenantHeader)
			}
			t = hdr
			if _, err := s.b.GetTenant(tenancy.AllTenants(ctx), t); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return r, errf(http.StatusNotFound, "tenant.not_found", "no tenant %s", t)
				}
				return r, err
			}
			if p.Role == "" {
				ok, err := s.groupTenant(ctx, *p, t)
				if err != nil {
					return r, err
				}
				if !ok {
					return r, errf(http.StatusForbidden, "tenant.forbidden", "%s holds no role in tenant %s", p.Name, t)
				}
			}
		}
		sc = tenancy.Scope{Tenant: t, Provider: true}
	}
	p.Scope, p.scoped = sc, true
	return r.WithContext(tenancy.WithScope(ctx, sc)), nil
}

// groupTenant reports whether a provider principal with group bindings only holds a group in
// tenant t.
func (s *Server) groupTenant(ctx context.Context, p Principal, t string) (bool, error) {
	ts, err := s.groupTenants(ctx, p)
	return slices.Contains(ts, t), err
}

func (s *Server) groupTenants(ctx context.Context, p Principal) ([]string, error) {
	groups := make([]string, 0, len(p.Groups))
	for g := range p.Groups {
		groups = append(groups, g)
	}
	if len(groups) == 0 {
		return nil, nil
	}
	return s.b.GroupTenants(tenancy.AllTenants(ctx), groups)
}

// auditScope is the chain a request's audit entry goes to (ADR-0136 §8): the request's tenant,
// else the principal's own tenant, else the provider's chain.
func auditScope(ctx context.Context, p Principal) context.Context {
	switch {
	case p.scoped:
		return tenancy.WithScope(ctx, p.Scope)
	case p.Tenant != "":
		return tenancy.Tenant(ctx, p.Tenant)
	default:
		return tenancy.AllTenants(ctx)
	}
}

// setTenant records the tenant of a principal found by a public route (sign-in) for its audit entry.
func setTenant(r *http.Request, tenant *string) {
	if p, ok := r.Context().Value(ctxKey{}).(*Principal); ok && tenant != nil {
		p.Tenant = *tenant
	}
}

// availableTenants lists the tenants a principal may work in.
func (s *Server) availableTenants(ctx context.Context, p Principal) ([]TenantRef, error) {
	all, err := s.b.ListTenants(tenancy.AllTenants(ctx))
	if err != nil {
		return nil, err
	}
	var allowed []string
	if p.provider() && p.Role == "" {
		if allowed, err = s.groupTenants(ctx, p); err != nil {
			return nil, err
		}
	}
	out := []TenantRef{}
	for _, t := range all {
		switch {
		case !p.provider() && t.ID != p.Tenant:
			continue
		case p.provider() && p.Role == "" && !slices.Contains(allowed, t.ID) && !t.Default:
			continue
		}
		out = append(out, TenantRef{ID: t.ID, Name: t.Name, Default: t.Default, Disabled: t.Disabled})
	}
	return out, nil
}

func (s *Server) tenantRoutes() []Route {
	provider := func(rt Route) Route { rt.Provider = true; return rt }
	return []Route{
		provider(Route{Method: "GET", Path: "/api/v1/tenants", ID: "tenants.list", Tag: "tenants", Summary: "List the tenants with their device and user counts (provider)", MinRole: RoleAuditor,
			Response: []store.Tenant{},
			Handler:  func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListTenants(r.Context()) }}),
		provider(Route{Method: "POST", Path: "/api/v1/tenants", ID: "tenants.create", Tag: "tenants", Summary: "Create a tenant (provider)", MinRole: RoleAdmin, Audit: true,
			Request: store.TenantInput{}, Response: store.Tenant{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in store.TenantInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				return s.b.CreateTenant(r.Context(), in, principal(r.Context()).Name)
			}}),
		provider(Route{Method: "GET", Path: "/api/v1/tenants/{id}", ID: "tenants.get", Tag: "tenants", Summary: "Get a tenant (provider)", MinRole: RoleAuditor,
			Params: []openapi.Param{idParam}, Response: store.Tenant{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return s.b.GetTenant(r.Context(), id)
			}}),
		provider(Route{Method: "PUT", Path: "/api/v1/tenants/{id}", ID: "tenants.update", Tag: "tenants", Summary: "Rename, describe, disable or enable a tenant (provider; disabling signs its users out)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.TenantInput{}, Response: store.Tenant{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var in store.TenantInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				return s.b.UpdateTenant(r.Context(), id, in)
			}}),
		provider(Route{Method: "DELETE", Path: "/api/v1/tenants/{id}", ID: "tenants.delete", Tag: "tenants", Summary: "Delete an empty tenant: no devices, users, API tokens or identity providers (provider)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteTenant(r.Context(), id)
			}}),
	}
}
