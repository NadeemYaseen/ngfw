package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/migrations"
)

// TestMigrationMovesDataToDefaultTenant applies migrations up to 024, writes data the way an
// installation before CEN-09 has it, then applies 025: every row belongs to the default
// tenant, users and API tokens become the provider's, and the audit chain still verifies.
func TestMigrationMovesDataToDefaultTenant(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := db.Load(migrations.Postgres, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	var before, rest []db.Migration
	for _, m := range migs {
		if m.Version < 25 {
			before = append(before, m)
		} else {
			rest = append(rest, m)
		}
	}
	if _, err := db.Migrate(ctx, pool, before, nil); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO device_groups (id, name) VALUES ('11111111-1111-1111-1111-111111111111', 'hq')`,
		`INSERT INTO devices (id, name, group_id) VALUES ('22222222-2222-2222-2222-222222222222', 'fw1', '11111111-1111-1111-1111-111111111111')`,
		`INSERT INTO config_templates (name, document, updated_by) VALUES ('base', '{}', 'x')`,
		`INSERT INTO users (username, created_by) VALUES ('admin', 'x')`,
		`INSERT INTO api_tokens (name, role, token_hash, created_by) VALUES ('ci', 'admin', '\x01', 'x')`,
		`INSERT INTO central_secrets (name, sealed) VALUES ('psk', 'sealed')`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s := New(pool)
	// An audit entry as the code before CEN-09 wrote it (no tenant column, no tenant hashed).
	def := tenancy.DefaultID
	old := AuditEntry{Time: time.Now().UTC().Truncate(time.Microsecond), Actor: "admin", Method: "user", Action: "devices.create", Result: "success",
		Detail: json.RawMessage(`{}`), TenantID: &def}
	old.Hash = chainHash("", old)
	if _, err := pool.Exec(ctx, `INSERT INTO audit_log (ts, actor, method, action, target, result, status, src_ip, detail, prev_hash, hash)
		VALUES ($1, $2, $3, $4, '', $5, 0, '', '{}', '', $6)`, old.Time, old.Actor, old.Method, old.Action, old.Result, old.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, pool, rest, nil); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"device_groups": 1, "devices": 1, "config_templates": 1, "central_secrets": 1, "audit_log": 1} {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, tenancy.DefaultID).Scan(&n); err != nil || n != want {
			t.Fatalf("%s in the default tenant: %d %v", table, n, err)
		}
	}
	for _, table := range []string{"users", "api_tokens"} {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id IS NULL`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s of the provider: %d %v", table, n, err)
		}
	}
	inDefault := tenancy.Default(ctx)
	if n, err := s.VerifyAudit(inDefault); err != nil || n != 1 {
		t.Fatalf("audit chain after the migration: %d %v", n, err)
	}
	// The default tenant's chain continues from the old entry with the old hash.
	e, err := s.AppendAudit(inDefault, AuditEntry{Actor: "admin", Method: "user", Action: "devices.update", Result: "success"})
	if err != nil || e.PrevHash != old.Hash {
		t.Fatalf("append after the migration: %+v %v", e, err)
	}
	if n, err := s.VerifyAudit(inDefault); err != nil || n != 2 {
		t.Fatalf("audit chain continued: %d %v", n, err)
	}
	// Migration 026 dropped the defaults: an insert without a tenant fails.
	if _, err := pool.Exec(ctx, `INSERT INTO device_groups (name) VALUES ('nodefault')`); err == nil {
		t.Fatal("insert without a tenant succeeded")
	}
	ts, err := s.ListTenants(tenancy.AllTenants(ctx))
	if err != nil || len(ts) != 1 || !ts[0].Default || ts[0].Devices != 1 {
		t.Fatalf("tenants: %+v %v", ts, err)
	}
}

func TestTenantsAndScopes(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	all := tenancy.AllTenants(ctx)
	if _, err := s.ListTenants(ctx); !errors.Is(err, ErrNoScope) {
		t.Fatalf("no scope must fail: %v", err)
	}
	a, err := s.CreateTenant(all, TenantInput{Name: "Acme"}, "op")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateTenant(all, TenantInput{Name: "Globex"}, "op")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateTenant(all, TenantInput{Name: "acme"}, "op"); !errors.Is(err, ErrConflict) {
		t.Fatalf("names are unique without case: %v", err)
	}
	// A tenant scope may neither manage tenants nor see other tenants.
	inA := tenancy.Tenant(ctx, a.ID)
	if _, err := s.CreateTenant(inA, TenantInput{Name: "Evil"}, "x"); !errors.Is(err, ErrProviderOnly) {
		t.Fatalf("tenant scope created a tenant: %v", err)
	}
	if _, err := s.UpdateTenant(inA, b.ID, TenantInput{Name: "Globex", Disabled: true}); !errors.Is(err, ErrProviderOnly) {
		t.Fatalf("tenant scope changed a tenant: %v", err)
	}
	if err := s.DeleteTenant(inA, b.ID); !errors.Is(err, ErrProviderOnly) {
		t.Fatalf("tenant scope deleted a tenant: %v", err)
	}
	if ts, err := s.ListTenants(inA); err != nil || len(ts) != 1 || ts[0].ID != a.ID {
		t.Fatalf("tenant A sees: %+v %v", ts, err)
	}
	if _, err := s.GetTenant(inA, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tenant A read tenant B: %v", err)
	}
	if ts, err := s.ListTenants(all); err != nil || len(ts) != 3 {
		t.Fatalf("provider sees: %+v %v", ts, err)
	}
	// The default tenant stays.
	if err := s.DeleteTenant(all, tenancy.DefaultID); !errors.Is(err, ErrConflict) {
		t.Fatalf("default deleted: %v", err)
	}
	if _, err := s.UpdateTenant(all, tenancy.DefaultID, TenantInput{Name: "default", Disabled: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("default disabled: %v", err)
	}
	// Disable, then delete only when empty.
	if u, err := s.UpdateTenant(all, b.ID, TenantInput{Name: "Globex Corp", Disabled: true}); err != nil || !u.Disabled || u.Name != "Globex Corp" {
		t.Fatalf("update: %+v %v", u, err)
	}
	if d, err := s.TenantDisabled(ctx, b.ID); err != nil || !d {
		t.Fatalf("disabled: %v %v", d, err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO devices (id, name, tenant_id) VALUES ('33333333-3333-3333-3333-333333333333', 'fw', $1)`, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTenant(all, b.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("tenant with a device deleted: %v", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM devices WHERE tenant_id = $1`, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO device_groups (name, tenant_id) VALUES ('left-over', $1)`, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTenant(all, b.ID); err != nil {
		t.Fatalf("delete empty tenant: %v", err)
	}
	if _, err := s.GetTenant(all, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted tenant still there: %v", err)
	}
}

// TestCrossTenantReferencesRefused checks the composite foreign keys: an object of tenant A
// cannot use a group, template or package of tenant B, and names are unique per tenant only.
func TestCrossTenantReferencesRefused(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	all := tenancy.AllTenants(ctx)
	a, _ := s.CreateTenant(all, TenantInput{Name: "A"}, "op")
	b, _ := s.CreateTenant(all, TenantInput{Name: "B"}, "op")
	var gB, tplB string
	if err := s.pool.QueryRow(ctx, `INSERT INTO device_groups (name, tenant_id) VALUES ('hq', $1) RETURNING id::text`, b.ID).Scan(&gB); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(ctx, `INSERT INTO config_templates (name, document, updated_by, tenant_id) VALUES ('base', '{}', 'x', $1) RETURNING id::text`, b.ID).Scan(&tplB); err != nil {
		t.Fatal(err)
	}
	// The same names in tenant A are fine.
	if _, err := s.pool.Exec(ctx, `INSERT INTO device_groups (name, tenant_id) VALUES ('hq', $1)`, a.ID); err != nil {
		t.Fatalf("same group name in another tenant: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO devices (id, name, tenant_id, group_id) VALUES ('44444444-4444-4444-4444-444444444444', 'fw', $1, $2)`,
		`INSERT INTO devices (id, name, tenant_id, template_id) VALUES ('44444444-4444-4444-4444-444444444444', 'fw', $1, $2)`,
		`INSERT INTO enrollment_tokens (name, token_hash, expires_at, created_by, tenant_id, group_id) VALUES ('t', '\x02', now(), 'x', $1, $2)`,
		`INSERT INTO alert_rules (name, kind, tenant_id, group_id) VALUES ('r', 'config_failed', $1, $2)`,
	} {
		ref := gB
		if strings.Contains(q, "template_id") {
			ref = tplB
		}
		_, err := s.pool.Exec(ctx, q, a.ID, ref)
		if !errors.Is(mapErr(err), ErrInvalid) {
			t.Fatalf("%s: cross-tenant reference accepted: %v", q, err)
		}
	}
}

// TestRowLevelSecurity runs queries without any tenant filter as an ordinary role (row-level
// security does not apply to superusers): the policies alone keep tenant B's rows away from a
// connection scoped to tenant A, provider rows away from tenant scopes, and refuse writes into
// another tenant.
func TestRowLevelSecurity(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	all := tenancy.AllTenants(ctx)
	a, _ := s.CreateTenant(all, TenantInput{Name: "A"}, "op")
	b, _ := s.CreateTenant(all, TenantInput{Name: "B"}, "op")
	for _, q := range []string{
		`INSERT INTO devices (id, name, tenant_id) VALUES ('55555555-5555-5555-5555-555555555555', 'a1', '` + a.ID + `')`,
		`INSERT INTO devices (id, name, tenant_id) VALUES ('66666666-6666-6666-6666-666666666666', 'b1', '` + b.ID + `')`,
		`INSERT INTO device_configs (device_id, version, document, content_hash, author) VALUES ('66666666-6666-6666-6666-666666666666', 1, '{}', 'h', 'x')`,
		`INSERT INTO users (username, created_by, tenant_id) VALUES ('alice', 'x', '` + a.ID + `')`,
		`INSERT INTO users (username, created_by) VALUES ('mssp-admin', 'x')`,
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gencore_rls_test') THEN CREATE ROLE gencore_rls_test NOLOGIN; END IF; END $$`,
		`GRANT USAGE ON SCHEMA public TO gencore_rls_test`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO gencore_rls_test`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `RESET ROLE`)
		conn.Release()
	}()
	scope := func(tenant, provider string) {
		t.Helper()
		if _, err := conn.Exec(ctx, `SELECT set_config('gencore.tenant', $1, false), set_config('gencore.provider', $2, false)`, tenant, provider); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := conn.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	if _, err := conn.Exec(ctx, `SET ROLE gencore_rls_test`); err != nil {
		t.Fatal(err)
	}
	scope(a.ID, "")
	if n := count(`SELECT count(*) FROM devices`); n != 1 {
		t.Fatalf("tenant A sees %d devices", n)
	}
	if n := count(`SELECT count(*) FROM device_configs`); n != 0 {
		t.Fatalf("tenant A sees tenant B's configurations: %d", n)
	}
	if n := count(`SELECT count(*) FROM users`); n != 1 {
		t.Fatalf("tenant A sees %d users (provider users must be hidden)", n)
	}
	if tag, err := conn.Exec(ctx, `UPDATE devices SET name = 'pwned' WHERE id = '66666666-6666-6666-6666-666666666666'`); err != nil || tag.RowsAffected() != 0 {
		t.Fatalf("tenant A changed tenant B's device: %v %v", tag, err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO devices (id, name, tenant_id) VALUES ('77777777-7777-7777-7777-777777777777', 'x', '`+b.ID+`')`); err == nil {
		t.Fatal("tenant A inserted into tenant B")
	}
	scope(a.ID, "on")
	if n := count(`SELECT count(*) FROM users`); n != 2 {
		t.Fatalf("provider in tenant A sees %d users", n)
	}
	if n := count(`SELECT count(*) FROM devices`); n != 1 {
		t.Fatalf("provider in tenant A sees %d devices", n)
	}
	scope("", "on")
	if n := count(`SELECT count(*) FROM devices`); n != 2 {
		t.Fatalf("all-tenant scope sees %d devices", n)
	}
}
