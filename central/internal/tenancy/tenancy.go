// Package tenancy carries the tenant scope of a request or job through context (CEN-09,
// ADR-0136). The API gateway sets it once from the authenticated principal; background jobs set
// it per object they work on. The store reads it in every query of tenant data and refuses to
// run without one, and the pool hook mirrors it into PostgreSQL settings that the row-level
// security policies of migration 025 check as a second line of defence.
package tenancy

import (
	"context"
	"errors"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultID is the tenant that every installation has and that data from before multi-tenancy
// belongs to (migration 025). It cannot be deleted.
const DefaultID = "00000000-0000-0000-0000-000000000001"

// ErrNoScope is returned by the store when a context carries no tenant scope: a missing scope is
// an error, never "everything".
var ErrNoScope = errors.New("tenancy: no tenant scope in context")

// Scope is what a caller may see.
type Scope struct {
	// Tenant is the one tenant whose data the caller works on; empty means every tenant (provider
	// routes and background jobs).
	Tenant string
	// Provider is true for provider principals (MSSP operators) and provider-wide jobs: provider
	// rows (provider users, provider API tokens, provider audit entries) are visible too.
	Provider bool
}

// All reports whether the scope spans every tenant.
func (s Scope) All() bool { return s.Tenant == "" }

type ctxKey struct{}

// WithScope returns ctx carrying s.
func WithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

// Tenant scopes ctx to one tenant, as a tenant principal.
func Tenant(ctx context.Context, id string) context.Context {
	return WithScope(ctx, Scope{Tenant: id})
}

// ProviderIn scopes ctx to one tenant as a provider principal (provider rows stay visible).
func ProviderIn(ctx context.Context, id string) context.Context {
	return WithScope(ctx, Scope{Tenant: id, Provider: true})
}

// AllTenants scopes ctx to every tenant (provider routes, background jobs, device lookups
// before the device is known).
func AllTenants(ctx context.Context) context.Context {
	return WithScope(ctx, Scope{Provider: true})
}

// Default scopes ctx to the default tenant as a provider (tests and single-tenant tools).
func Default(ctx context.Context) context.Context { return ProviderIn(ctx, DefaultID) }

// From returns the scope of ctx.
func From(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(ctxKey{}).(Scope)
	return s, ok
}

// Session settings the row-level security policies read (migration 025).
const (
	SettingTenant   = "gencore.tenant"
	SettingProvider = "gencore.provider"
)

// Configure installs the hook that mirrors the context's scope into the connection's session
// settings before every acquire: gencore.tenant is the scope's tenant (” for every tenant or no
// scope) and gencore.provider is 'on' for provider scopes. A connection is only written to when
// its settings change.
func Configure(cfg *pgxpool.Config) {
	var mu sync.Mutex
	cur := map[*pgx.Conn][2]string{}
	prev := cfg.PrepareConn
	cfg.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		if prev != nil {
			if ok, err := prev(ctx, c); !ok || err != nil {
				return ok, err
			}
		}
		want := [2]string{"", ""}
		if s, ok := From(ctx); ok {
			want[0] = s.Tenant
			if s.Provider {
				want[1] = "on"
			}
		}
		mu.Lock()
		have, known := cur[c]
		mu.Unlock()
		if known && have == want {
			return true, nil
		}
		if _, err := c.Exec(context.WithoutCancel(ctx), `SELECT set_config($1, $2, false), set_config($3, $4, false)`,
			SettingTenant, want[0], SettingProvider, want[1]); err != nil {
			return false, err
		}
		mu.Lock()
		cur[c] = want
		mu.Unlock()
		return true, nil
	}
	prevClose := cfg.BeforeClose
	cfg.BeforeClose = func(c *pgx.Conn) {
		mu.Lock()
		delete(cur, c)
		mu.Unlock()
		if prevClose != nil {
			prevClose(c)
		}
	}
}
