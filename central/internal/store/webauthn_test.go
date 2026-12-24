package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
)

func TestWebAuthnChallengesAndKeys(t *testing.T) {
	pool := pgtest.Migrated(t)
	s := New(pool)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, "alice", "", "", "x", "test", []Binding{{Role: "auditor"}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.SaveWebAuthnChallenge(ctx, u.ID, "login", json.RawMessage(`{"challenge":"c"}`))
	if err != nil {
		t.Fatal(err)
	}
	// Wrong purpose does not consume it; the right one does, once.
	if _, _, err := s.TakeWebAuthnChallenge(ctx, id, "register"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong purpose: %v", err)
	}
	if uid, sess, err := s.TakeWebAuthnChallenge(ctx, id, "login"); err != nil || uid != u.ID || string(sess) != `{"challenge": "c"}` {
		t.Fatalf("take: %q %s %v", uid, sess, err)
	}
	if _, _, err := s.TakeWebAuthnChallenge(ctx, id, "login"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second take: %v", err)
	}
	// An expired challenge is refused (and consumed).
	id, _ = s.SaveWebAuthnChallenge(ctx, u.ID, "login", json.RawMessage(`{}`))
	if _, err := pool.Exec(ctx, `UPDATE webauthn_challenges SET expires_at = now() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TakeWebAuthnChallenge(ctx, id, "login"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}

	// Keys: MFA follows them; credential ids are unique; deletion is per owner.
	k, err := s.AddWebAuthnCredential(ctx, u.ID, "key", []byte{1, 2, 3}, json.RawMessage(`{"id":"AQID"}`), false)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUser(ctx, u.ID); !got.MFAEnabled || got.TOTPEnabled || got.SecurityKeys != 1 {
		t.Fatalf("user with a key: %+v", got)
	}
	if _, err := s.AddWebAuthnCredential(ctx, u.ID, "dup", []byte{1, 2, 3}, json.RawMessage(`{}`), false); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate credential id: %v", err)
	}
	other, _ := s.CreateUser(ctx, "bob", "", "", "x", "test", []Binding{{Role: "auditor"}})
	if err := s.DeleteWebAuthnCredential(ctx, other.ID, k.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete someone else's key: %v", err)
	}
	if err := s.DeleteWebAuthnCredential(ctx, u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUser(ctx, u.ID); got.MFAEnabled || got.SecurityKeys != 0 {
		t.Fatalf("after delete: %+v", got)
	}
}
