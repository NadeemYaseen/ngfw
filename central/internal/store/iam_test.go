package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
)

func TestUsersSessionsAndLockout(t *testing.T) {
	s := newTestStore(t)
	ctx := tenancy.Default(context.Background())
	g, _ := s.CreateGroup(ctx, "emea", "")
	u, err := s.CreateUser(ctx, "alice", "Alice", "a@example.com", "$argon2id$x", "cli",
		[]Binding{{Role: "auditor"}, {Role: "operator", GroupID: &g.ID}})
	if err != nil || len(u.Bindings) != 2 || u.Bindings[0].GroupID != nil {
		t.Fatalf("create: %+v %v", u, err)
	}
	if _, err := s.CreateUser(ctx, "Alice", "", "", "h", "cli", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("upper-case name: %v", err)
	}
	if _, err := s.CreateUser(ctx, "bob", "", "", "h", "cli", []Binding{{Role: "admin"}, {Role: "auditor"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("two global bindings: %v", err)
	}
	if _, err := s.CreateUser(ctx, "alice", "", "", "h", "cli", nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}

	// Lockout after MaxFailedLogins.
	for i := 0; i < MaxFailedLogins; i++ {
		_ = s.RecordLoginFailure(ctx, u.ID)
	}
	got, creds, _ := s.UserByName(ctx, "alice")
	if got.LockedUntil == nil || creds.FailedLogins != MaxFailedLogins || creds.PasswordHash != "$argon2id$x" {
		t.Fatalf("lockout: %+v %+v", got, creds)
	}
	if got, _ := s.UpdateUser(ctx, u.ID, UserPatch{Unlock: true}); got.LockedUntil != nil {
		t.Fatal("unlock failed")
	}

	// Sessions: lookup, CSRF, password change revokes the others, disable revokes all.
	s1, tok1, csrf1, err := s.CreateSession(ctx, u.ID, false, "192.0.2.1", "test", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, _, _ := s.CreateSession(ctx, u.ID, true, "192.0.2.2", "test", time.Time{})
	sess, owner, err := s.SessionByToken(ctx, tok1)
	if err != nil || sess.ID != s1.ID || owner.Username != "alice" || !sess.CSRFMatches(csrf1) || sess.CSRFMatches("nope") {
		t.Fatalf("session lookup: %+v %v", sess, err)
	}
	if list, _ := s.ListSessions(ctx, u.ID); len(list) != 2 {
		t.Fatalf("sessions: %d", len(list))
	}
	if err := s.SetPassword(ctx, u.ID, "$argon2id$y", s1.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SessionByToken(ctx, tok2); !errors.Is(err, ErrNotFound) {
		t.Fatal("other session survived a password change")
	}
	if _, _, err := s.SessionByToken(ctx, tok1); err != nil {
		t.Fatal("current session lost on password change")
	}
	disabled := true
	if _, err := s.UpdateUser(ctx, u.ID, UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SessionByToken(ctx, tok1); !errors.Is(err, ErrNotFound) {
		t.Fatal("session of a disabled user accepted")
	}

	// TOTP replay guard and enrolment state.
	if ok, _ := s.UseTOTPStep(ctx, u.ID, 100); !ok {
		t.Fatal("first step refused")
	}
	if ok, _ := s.UseTOTPStep(ctx, u.ID, 100); ok {
		t.Fatal("replayed step accepted")
	}
	if err := s.ActivateTOTP(ctx, u.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("activate without pending: %v", err)
	}
	_ = s.SetPendingTOTP(ctx, u.ID, "sealed")
	if err := s.ActivateTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUser(ctx, u.ID); !got.MFAEnabled {
		t.Fatal("MFA not active")
	}

	// Last-admin protection data and settings.
	_, _ = s.CreateUser(ctx, "root", "", "", "h", "cli", []Binding{{Role: "admin"}})
	if n, _ := s.CountGlobalAdmins(ctx, ""); n != 1 {
		t.Fatalf("admins = %d", n)
	}
	if v, _ := s.Setting(ctx, "require_admin_mfa"); v {
		t.Fatal("default setting")
	}
	_ = s.SetSetting(ctx, "require_admin_mfa", true)
	if v, _ := s.Setting(ctx, "require_admin_mfa"); !v {
		t.Fatal("setting not stored")
	}
	// Deleting a group drops its bindings.
	_ = s.DeleteGroup(ctx, g.ID)
	if got, _ := s.GetUser(ctx, u.ID); len(got.Bindings) != 1 {
		t.Fatalf("bindings after group delete: %+v", got.Bindings)
	}
}
