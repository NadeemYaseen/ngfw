package store

import (
	"context"
	"errors"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

// newTestStore returns a store on a freshly migrated database of its own, or skips.
func newTestStore(t *testing.T) *Store { return New(pgtest.Migrated(t)) }

func TestInventory(t *testing.T) {
	s := newTestStore(t)
	ctx := tenancy.Default(context.Background())
	g, err := s.CreateGroup(ctx, "branch-offices", "all branches")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGroup(ctx, "branch-offices", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate group: %v", err)
	}
	if _, err := s.CreateGroup(ctx, "bad;name", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad group name: %v", err)
	}
	id := "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"
	d, err := s.CreateDevice(ctx, DeviceInput{ID: id, Name: "bo-fw-1", GroupID: &g.ID, Labels: map[string]string{"site": "lhr"}})
	if err != nil || d.Status != "pending" || *d.GroupID != g.ID {
		t.Fatalf("create device: %+v %v", d, err)
	}
	if _, err := s.CreateDevice(ctx, DeviceInput{ID: "not-a-uuid", Name: "x"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
	list, err := s.ListDevices(ctx, DeviceFilter{Label: "site=lhr"})
	if err != nil || len(list) != 1 {
		t.Fatalf("label filter: %v %v", list, err)
	}
	if list, _ := s.ListDevices(ctx, DeviceFilter{Label: "site=khi"}); len(list) != 0 {
		t.Fatal("label filter matched wrong site")
	}
	groups, _ := s.ListGroups(ctx)
	if len(groups) != 1 || groups[0].Devices != 1 {
		t.Fatalf("groups: %+v", groups)
	}
	empty, active := "", "active"
	d, err = s.UpdateDevice(ctx, id, DevicePatch{GroupID: &empty, Status: &active})
	if err != nil || d.GroupID != nil || d.Status != "active" || d.Labels["site"] != "lhr" {
		t.Fatalf("update: %+v %v", d, err)
	}
	if _, err := s.UpdateDevice(ctx, "6f1c2a3e-1b2c-4d5e-8f90-000000000000", DevicePatch{Status: &active}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if err := s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDevice(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted: %v", err)
	}
}

func TestTokensAndAudit(t *testing.T) {
	s := newTestStore(t)
	ctx := tenancy.Default(context.Background())
	tok, secret, err := s.CreateToken(ctx, "ci", "operator", "bootstrap", 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Authenticate(ctx, secret)
	if err != nil || got.ID != tok.ID || got.Role != "operator" || got.LastUsedAt == nil {
		t.Fatalf("authenticate: %+v %v", got, err)
	}
	if _, err := s.Authenticate(ctx, secret[:len(secret)-1]+"0"); !errors.Is(err, ErrNotFound) && secret[len(secret)-1] != '0' {
		t.Fatalf("wrong secret: %v", err)
	}
	if _, _, err := s.CreateToken(ctx, "x", "root", "b", 0); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad role accepted")
	}
	if err := s.RevokeToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, secret); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked token accepted")
	}
	for i, d := range []string{`{"b": 2,  "a": 1}`, ``, `{"x":"y"}`} {
		e, err := s.AppendAudit(ctx, AuditEntry{Actor: "ci", Method: "token", Action: "device.create", Result: "success", Detail: []byte(d)})
		if err != nil || e.Seq != int64(i+1) {
			t.Fatalf("append %d: %+v %v", i, e, err)
		}
	}
	if n, err := s.VerifyAudit(ctx); err != nil || n != 3 {
		t.Fatalf("verify: %d %v", n, err)
	}
	page, _ := s.ListAudit(ctx, 3, 10)
	if len(page) != 2 || page[0].Seq != 2 {
		t.Fatalf("audit page: %+v", page)
	}
}
