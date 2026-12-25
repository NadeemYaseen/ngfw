package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
)

// TestStoreScopes checks the store's own tenant filter (the first check; row-level security is
// the second): reads and writes stay in the scope's tenant, a missing scope is refused, the
// all-tenant scope may read but not create tenant rows, users and tokens split into tenant and
// provider ones, and every tenant has its own audit chain.
func TestStoreScopes(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	all := tenancy.AllTenants(ctx)
	a, err := s.CreateTenant(all, TenantInput{Name: "A"}, "op")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.CreateTenant(all, TenantInput{Name: "B"}, "op")
	inA, inB := tenancy.Tenant(ctx, a.ID), tenancy.Tenant(ctx, b.ID)

	if _, err := s.ListDevices(ctx, DeviceFilter{}); !errors.Is(err, ErrNoScope) {
		t.Fatalf("no scope: %v", err)
	}
	if _, err := s.CreateGroup(all, "g", ""); !errors.Is(err, ErrTenantRequired) {
		t.Fatalf("all-tenant create: %v", err)
	}
	gA, err := s.CreateGroup(inA, "hq", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGroup(inB, "hq", ""); err != nil {
		t.Fatalf("same name in B: %v", err)
	}
	dA, err := s.CreateDevice(inA, DeviceInput{ID: "aaaaaaaa-0000-0000-0000-000000000001", Name: "fw", GroupID: &gA.ID})
	if err != nil || dA.TenantID != a.ID {
		t.Fatalf("device in A: %+v %v", dA, err)
	}
	// B cannot use A's group, see, change or delete A's device.
	if _, err := s.CreateDevice(inB, DeviceInput{ID: "bbbbbbbb-0000-0000-0000-000000000001", Name: "fw", GroupID: &gA.ID}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("B used A's group: %v", err)
	}
	if _, err := s.GetDevice(inB, dA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B read A's device: %v", err)
	}
	name := "pwned"
	if _, err := s.UpdateDevice(inB, dA.ID, DevicePatch{Name: &name}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B changed A's device: %v", err)
	}
	if err := s.DeleteDevice(inB, dA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B deleted A's device: %v", err)
	}
	if err := s.DeleteGroup(inB, gA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B deleted A's group: %v", err)
	}
	if ds, _ := s.ListDevices(inB, DeviceFilter{}); len(ds) != 0 {
		t.Fatalf("B lists %d devices", len(ds))
	}
	if ds, _ := s.ListDevices(all, DeviceFilter{}); len(ds) != 1 {
		t.Fatalf("provider lists %d devices", len(ds))
	}
	if gs, _ := s.ListGroups(inA); len(gs) != 1 || gs[0].Devices != 1 {
		t.Fatalf("A's groups: %+v", gs)
	}
	// Secrets with the same name per tenant.
	if _, err := s.PutSecret(inA, "psk", "sa", "", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutSecret(inB, "psk", "sb", "", "x"); err != nil {
		t.Fatalf("same secret name in B: %v", err)
	}
	if x, err := s.PutSecret(inA, "psk", "sa2", "", "x"); err != nil || x.Version != 2 {
		t.Fatalf("A's secret replaced: %+v %v", x, err)
	}
	if err := s.DeleteSecret(inB, "psk"); err != nil {
		t.Fatal(err)
	}
	if xs, _ := s.ListSecrets(inA); len(xs) != 1 {
		t.Fatalf("A's secrets after B deleted its own: %+v", xs)
	}
	// Users and tokens: tenant ones in a tenant scope, provider ones in the all-tenant scope.
	ua, err := s.CreateUser(inA, "alice", "", "", "h", "op", []Binding{{Role: "admin"}})
	if err != nil || ua.TenantID == nil || *ua.TenantID != a.ID {
		t.Fatalf("tenant user: %+v %v", ua, err)
	}
	gB, _ := s.ListGroups(inB)
	if _, err := s.CreateUser(inA, "bob", "", "", "h", "op", []Binding{{Role: "admin", GroupID: &gB[0].ID}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tenant user bound to another tenant's group: %v", err)
	}
	up, err := s.CreateUser(all, "mssp", "", "", "h", "op", []Binding{{Role: "admin", GroupID: &gB[0].ID}})
	if err != nil || up.TenantID != nil {
		t.Fatalf("provider user: %+v %v", up, err)
	}
	if us, _ := s.ListUsers(inA); len(us) != 1 || us[0].Username != "alice" {
		t.Fatalf("A's users: %+v", us)
	}
	if us, _ := s.ListUsers(all); len(us) != 1 || us[0].Username != "mssp" {
		t.Fatalf("provider users: %+v", us)
	}
	if _, err := s.GetUser(inB, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B read A's user: %v", err)
	}
	if _, err := s.GetUser(inB, up.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tenant scope read a provider user: %v", err)
	}
	if _, err := s.GetUser(tenancy.ProviderIn(ctx, b.ID), up.ID); err != nil {
		t.Fatalf("provider scope reads provider users: %v", err)
	}
	if err := s.DeleteUser(inB, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B deleted A's user: %v", err)
	}
	_, secretA, err := s.CreateToken(inA, "ci", "admin", "op", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := s.Authenticate(ctx, secretA)
	if err != nil || tk.TenantID == nil || *tk.TenantID != a.ID {
		t.Fatalf("authenticate A's token: %+v %v", tk, err)
	}
	if err := s.RevokeToken(inB, tk.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B revoked A's token: %v", err)
	}
	if ts, _ := s.ListTokens(all); len(ts) != 0 {
		t.Fatalf("provider tokens: %+v", ts)
	}
	// A disabled tenant's tokens no longer authenticate.
	if _, err := s.UpdateTenant(all, a.ID, TenantInput{Name: "A", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, secretA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled tenant's token: %v", err)
	}
	if _, err := s.UpdateTenant(all, a.ID, TenantInput{Name: "A"}); err != nil {
		t.Fatal(err)
	}
	// Audit: one chain per tenant and one for the provider, each verifying on its own.
	for _, c := range []context.Context{inA, inB, inA, all, tenancy.Default(ctx)} {
		if _, err := s.AppendAudit(c, AuditEntry{Actor: "x", Method: "user", Action: "a", Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	for c, want := range map[context.Context]int64{inA: 2, inB: 1, all: 1, tenancy.Default(ctx): 1} {
		if n, err := s.VerifyAudit(c); err != nil || n != want {
			t.Fatalf("chain: %d %v (want %d)", n, err, want)
		}
	}
	if es, _ := s.QueryAudit(inB, AuditFilter{}); len(es) != 1 || es[0].TenantID == nil || *es[0].TenantID != b.ID {
		t.Fatalf("B's audit: %+v", es)
	}
	// An entry's hash binds it to its chain: moved into another chain it would not verify.
	es, _ := s.QueryAudit(inB, AuditFilter{})
	moved := es[0]
	moved.TenantID = &a.ID
	if chainHash(moved.PrevHash, moved) == es[0].Hash {
		t.Fatal("the hash does not cover the chain")
	}
	// Licence capacity counts a tenant's own devices.
	if n, err := s.ManagedDevices(inB); err != nil || n != 0 {
		t.Fatalf("B's managed devices: %d %v", n, err)
	}
	// Alert rules cannot name another tenant's channel.
	chB, err := s.SaveChannel(inB, "", AlertChannel{Name: "mail", Kind: "webhook", Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRule(inA, "", AlertRule{Name: "r", Kind: "config_failed", Severity: "warning", ChannelIDs: []string{chB.ID}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rule with another tenant's channel: %v", err)
	}
	if err := s.DeleteChannel(inA, chB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A deleted B's channel: %v", err)
	}
}
