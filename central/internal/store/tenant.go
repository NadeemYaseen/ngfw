package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/gencore/ngfw/central/internal/tenancy"
)

// Tenant isolation (CEN-09, ADR-0136). Every function that reads or writes tenant data takes
// the tenant from the context's scope (tenancy.Scope): one tenant, or every tenant for provider
// routes and background jobs. A context without a scope is refused with tenancy.ErrNoScope, so
// a forgotten scope is an error and never all data. Row-level security (migration 025) checks
// the same scope again in PostgreSQL.

// ErrNoScope re-exports tenancy.ErrNoScope.
var ErrNoScope = tenancy.ErrNoScope

// ErrProviderOnly is returned when a tenant scope asks for something only the provider may do.
var ErrProviderOnly = errors.New("store: only the provider may do this")

func scopeOf(ctx context.Context) (tenancy.Scope, error) {
	sc, ok := tenancy.From(ctx)
	if !ok {
		return sc, ErrNoScope
	}
	return sc, nil
}

// tenantArg is the tenant filter argument: the scope's tenant, or nil for every tenant. Use it
// with tenantCond.
func tenantArg(ctx context.Context) (any, error) {
	sc, err := scopeOf(ctx)
	if err != nil {
		return nil, err
	}
	if sc.All() {
		return nil, nil
	}
	return sc.Tenant, nil
}

// tenantCond is the SQL condition for column col against bind parameter $n (a tenantArg).
func tenantCond(col string, n int) string {
	return fmt.Sprintf("($%[1]d::uuid IS NULL OR %[2]s = $%[1]d::uuid)", n, col)
}

// ErrTenantRequired is returned when a write needs one tenant and the scope spans every tenant.
var ErrTenantRequired = fmt.Errorf("%w: choose a tenant (X-Gencore-Tenant) for this change", ErrInvalid)

// writeTenant is the tenant new rows of tenant tables get: the scope's one tenant.
func writeTenant(ctx context.Context) (string, error) {
	sc, err := scopeOf(ctx)
	if err != nil {
		return "", err
	}
	if sc.All() {
		return "", ErrTenantRequired
	}
	return sc.Tenant, nil
}

// ownerArg is the owner of provider-or-tenant rows (users, API tokens, audit chains) for the
// scope: the scope's tenant, or nil (the provider) for the all-tenant scope.
func ownerArg(ctx context.Context) (*string, error) {
	sc, err := scopeOf(ctx)
	if err != nil {
		return nil, err
	}
	if sc.All() {
		if !sc.Provider {
			return nil, ErrProviderOnly
		}
		return nil, nil
	}
	t := sc.Tenant
	return &t, nil
}

// ownerCond matches rows owned exactly by the ownerArg bound at $n.
func ownerCond(col string, n int) string {
	return fmt.Sprintf("%[2]s IS NOT DISTINCT FROM $%[1]d::uuid", n, col)
}

// visibleArgs are the two arguments of visibleCond: the scope's tenant (nil for every tenant)
// and whether provider rows are visible.
func visibleArgs(ctx context.Context) (any, bool, error) {
	sc, err := scopeOf(ctx)
	if err != nil {
		return nil, false, err
	}
	if sc.All() {
		return nil, sc.Provider, nil
	}
	return sc.Tenant, sc.Provider, nil
}

// visibleCond is the store's copy of the row-level security rule for provider-or-tenant rows:
// every row for the all-tenant scope, else the tenant's rows and, for provider scopes, provider
// rows. $n is the tenant (visibleArgs), $m the provider flag.
func visibleCond(col string, n, m int) string {
	return fmt.Sprintf("($%[1]d::uuid IS NULL OR %[3]s = $%[1]d::uuid OR (%[3]s IS NULL AND $%[2]d::bool))", n, m, col)
}

// deviceInScope is a condition that device id column col belongs to the tenant bound at $n.
func deviceInScope(col string, n int) string {
	return fmt.Sprintf("EXISTS (SELECT 1 FROM devices sd WHERE sd.id = %s AND %s)", col, tenantCond("sd.tenant_id", n))
}

// Tenant is a customer organisation served by this Central (MSSP model).
type Tenant struct {
	ID          string    `json:"id"`
	Name        string    `json:"name" jsonschema:"required"`
	Description string    `json:"description"`
	Disabled    bool      `json:"disabled" jsonschema:"description=A disabled tenant's users and API tokens cannot sign in; its appliances stay managed"`
	Default     bool      `json:"default" jsonschema:"description=The tenant of a single-tenant installation; it cannot be deleted"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Counts for the provider's overview.
	Devices int `json:"devices"`
	Users   int `json:"users"`
}

// TenantInput creates or changes a tenant.
type TenantInput struct {
	Name        string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9][A-Za-z0-9 ._-]{0\\,63}$"`
	Description string `json:"description,omitempty" jsonschema:"maxLength=256"`
	Disabled    bool   `json:"disabled,omitempty"`
}

const tenantCols = `t.id::text, t.name, t.description, t.disabled, t.created_by, t.created_at, t.updated_at,
	(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id), (SELECT count(*) FROM users u WHERE u.tenant_id = t.id)`

func scanTenant(r pgx.Row) (Tenant, error) {
	var t Tenant
	err := r.Scan(&t.ID, &t.Name, &t.Description, &t.Disabled, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &t.Devices, &t.Users)
	t.Default = t.ID == tenancy.DefaultID
	return t, mapErr(err)
}

// ListTenants lists the tenants in scope by name: every tenant for the provider, the own one
// for a tenant scope.
func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+tenantCols+` FROM tenants t WHERE `+tenantCond("t.id", 1)+` ORDER BY lower(t.name)`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Tenant{}
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTenant returns one tenant in scope.
func (s *Store) GetTenant(ctx context.Context, id string) (Tenant, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Tenant{}, err
	}
	return scanTenant(s.pool.QueryRow(ctx, `SELECT `+tenantCols+` FROM tenants t WHERE t.id::text = $2 AND `+tenantCond("t.id", 1), ta, id))
}

// providerScope refuses scopes that are not provider-wide (tenant management).
func providerScope(ctx context.Context) error {
	sc, err := scopeOf(ctx)
	if err != nil {
		return err
	}
	if !sc.All() || !sc.Provider {
		return ErrProviderOnly
	}
	return nil
}

// CreateTenant adds a tenant (provider scope only).
func (s *Store) CreateTenant(ctx context.Context, in TenantInput, by string) (Tenant, error) {
	if err := providerScope(ctx); err != nil {
		return Tenant{}, err
	}
	var id string
	if err := s.pool.QueryRow(ctx, `INSERT INTO tenants (name, description, disabled, created_by) VALUES ($1, $2, $3, $4) RETURNING id::text`,
		in.Name, in.Description, in.Disabled, by).Scan(&id); err != nil {
		return Tenant{}, mapErr(err)
	}
	return s.GetTenant(ctx, id)
}

// UpdateTenant renames, describes, disables or enables a tenant (provider scope only). The
// default tenant cannot be disabled. Disabling ends the tenant users' sessions.
func (s *Store) UpdateTenant(ctx context.Context, id string, in TenantInput) (Tenant, error) {
	if err := providerScope(ctx); err != nil {
		return Tenant{}, err
	}
	if id == tenancy.DefaultID && in.Disabled {
		return Tenant{}, fmt.Errorf("%w: the default tenant cannot be disabled", ErrConflict)
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tenants SET name = $2, description = $3, disabled = $4, updated_at = now() WHERE id::text = $1`,
			id, in.Name, in.Description, in.Disabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if in.Disabled {
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE tenant_id::text = $1)`, id)
		}
		return err
	})
	if err != nil {
		return Tenant{}, mapErr(err)
	}
	return s.GetTenant(ctx, id)
}

// DeleteTenant removes an empty tenant (provider scope only): one without devices, users, API
// tokens or identity providers. Its remaining configuration objects (groups, templates,
// packages, alerting, reports, rollouts, secrets, flow sources, licences, enrolment tokens) go
// with it; its audit entries are kept.
func (s *Store) DeleteTenant(ctx context.Context, id string) error {
	if err := providerScope(ctx); err != nil {
		return err
	}
	if id == tenancy.DefaultID {
		return fmt.Errorf("%w: the default tenant cannot be deleted", ErrConflict)
	}
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var locked string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id::text = $1 FOR UPDATE`, id).Scan(&locked); err != nil {
			return err
		}
		var devices, users, tokens, idps int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM devices WHERE tenant_id::text = $1),
			(SELECT count(*) FROM users WHERE tenant_id::text = $1),
			(SELECT count(*) FROM api_tokens WHERE tenant_id::text = $1 AND revoked_at IS NULL),
			(SELECT count(*) FROM oidc_providers WHERE tenant_id::text = $1) + (SELECT count(*) FROM saml_providers WHERE tenant_id::text = $1)`, id).
			Scan(&devices, &users, &tokens, &idps); err != nil {
			return err
		}
		if devices+users+tokens+idps > 0 {
			return fmt.Errorf("%w: the tenant still has %d devices, %d users, %d API tokens and %d identity providers", ErrConflict, devices, users, tokens, idps)
		}
		var cases, searches int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM ipdr_cases WHERE tenant_id::text = $1), (SELECT count(*) FROM ipdr_searches WHERE tenant_id::text = $1)`, id).
			Scan(&cases, &searches); err != nil {
			return err
		}
		if cases+searches > 0 {
			return fmt.Errorf("%w: the tenant has %d IPDR cases and %d searches, which are never deleted; disable the tenant instead", ErrConflict, cases, searches)
		}
		for _, table := range []string{"ipdr_contacts", "ipdr_settings", "license_assignments", "licenses", "rollouts", "report_templates", "alert_rules", "alert_events", "alert_channels",
			"flow_sources", "central_secrets", "enrollment_tokens", "device_groups", "config_templates", "policy_packages", "api_tokens"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE tenant_id::text = $1`, id); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM tenants WHERE id::text = $1`, id)
		return err
	}))
}

// TenantDisabled reports whether a tenant is disabled (sign-in checks; no scope needed).
func (s *Store) TenantDisabled(ctx context.Context, id string) (bool, error) {
	var d bool
	err := s.pool.QueryRow(ctx, `SELECT disabled FROM tenants WHERE id::text = $1`, id).Scan(&d)
	return d, mapErr(err)
}

// GroupTenants lists the tenants of the given device groups (a provider user with only group
// bindings sees those tenants).
func (s *Store) GroupTenants(ctx context.Context, groupIDs []string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT tenant_id::text FROM device_groups WHERE id = ANY($1::uuid[]) ORDER BY 1`, groupIDs)
	if err != nil {
		return nil, mapErr(err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// BypassesRLS reports whether Central's database role skips row-level security (a superuser or
// a BYPASSRLS role): the store's own tenant filter is then the only check (ADR-0136 §3).
func (s *Store) BypassesRLS(ctx context.Context) (bool, error) {
	var b bool
	err := s.pool.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&b)
	return b, err
}

// TenantIDs lists every tenant id (background jobs work tenant by tenant).
func (s *Store) TenantIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM tenants ORDER BY created_at, id`)
	if err != nil {
		return nil, mapErr(err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ForEachTenant runs fn once per tenant with ctx scoped to that tenant (background jobs, ADR-0136
// §10). It goes on after a failing tenant and returns the first error.
func (s *Store) ForEachTenant(ctx context.Context, fn func(ctx context.Context, tenantID string) error) error {
	ids, err := s.TenantIDs(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := fn(tenancy.Tenant(ctx, id), id); err != nil && first == nil {
			first = err
		}
	}
	return first
}
