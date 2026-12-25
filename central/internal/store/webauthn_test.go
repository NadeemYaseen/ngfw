package store

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
)

func TestWebAuthnChallengesAndKeys(t *testing.T) {
	pool := pgtest.Migrated(t)
	s := New(pool)
	ctx := tenancy.Default(context.Background())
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
	k, err := s.AddWebAuthnCredential(ctx, u.ID, "key", []byte{1, 2, 3}, json.RawMessage(`{"id":"AQID"}`), false, WebAuthnAttestation{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUser(ctx, u.ID); !got.MFAEnabled || got.TOTPEnabled || got.SecurityKeys != 1 {
		t.Fatalf("user with a key: %+v", got)
	}
	if _, err := s.AddWebAuthnCredential(ctx, u.ID, "dup", []byte{1, 2, 3}, json.RawMessage(`{}`), false, WebAuthnAttestation{}); !errors.Is(err, ErrConflict) {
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

// TestSAMLKeyRotationStore covers the rotation steps' conditions and the automatic retirement
// of the previous key (ADR-0114).
func TestSAMLKeyRotationStore(t *testing.T) {
	pool := pgtest.Migrated(t)
	s := New(pool)
	ctx := tenancy.Default(context.Background())
	gen := func() (string, string, error) { return "sealed-1", "cert-1", nil }
	k, err := s.SAMLServiceKeys(ctx, gen)
	if err != nil || k.Certificate != "cert-1" || k.Generation != 1 {
		t.Fatalf("first key: %+v %v", k, err)
	}
	if _, err := s.ActivateSAMLKey(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("activate with nothing prepared: %v", err)
	}
	if _, err := s.PrepareSAMLKey(ctx, "sealed-2", "cert-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PrepareSAMLKey(ctx, "sealed-3", "cert-3"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second prepare: %v", err)
	}
	k, err = s.ActivateSAMLKey(ctx)
	if err != nil || k.Certificate != "cert-2" || k.PreviousCertificate != "cert-1" || k.NextCertificate != "" || k.RotatedAt == nil || k.PreviousCreatedAt == nil {
		t.Fatalf("activate: %+v %v", k, err)
	}
	// 31 days later the previous key is dropped on the next read.
	if _, err := pool.Exec(ctx, `UPDATE saml_sp SET rotated_at = now() - interval '31 days'`); err != nil {
		t.Fatal(err)
	}
	k2, err := s.SAMLServiceKeys(ctx, nil)
	if err != nil || k2.PreviousCertificate != "" || k2.Generation <= k.Generation || k2.Certificate != "cert-2" {
		t.Fatalf("after retention: %+v %v", k2, err)
	}
	if _, err := s.RetireSAMLKey(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("retire with no previous key: %v", err)
	}
}

func TestFIDOMetadataNoRollback(t *testing.T) {
	s := New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	if n, err := s.FIDOMetadataNumber(ctx); err != nil || n != 0 {
		t.Fatalf("empty: %d %v", n, err)
	}
	if _, err := s.GetFIDOMetadata(ctx, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get empty: %v", err)
	}
	day := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		no   int
		want bool
	}{{5, true}, {5, false}, {4, false}, {6, true}} {
		ok, err := s.SaveFIDOMetadata(ctx, FIDOMetadata{Blob: []byte("b"), Number: c.no, NextUpdate: day, Source: "upload"})
		if err != nil || ok != c.want {
			t.Fatalf("save %d: %v %v", c.no, ok, err)
		}
	}
	if m, err := s.GetFIDOMetadata(ctx, true); err != nil || m.Number != 6 || string(m.Blob) != "b" {
		t.Fatalf("stored: %+v %v", m, err)
	}
}
