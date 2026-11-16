package auth

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var fast = Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestArgon2RoundTrip(t *testing.T) {
	h, err := HashPasswordWith("correct horse battery", fast)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected format %q", h)
	}
	if ok, err := VerifyPassword(h, "correct horse battery"); err != nil || !ok {
		t.Fatalf("verify = %v %v", ok, err)
	}
	if ok, err := VerifyPassword(h, "wrong"); err != nil || ok {
		t.Fatalf("wrong password accepted: %v %v", ok, err)
	}
	h2, _ := HashPasswordWith("correct horse battery", fast)
	if h2 == h {
		t.Fatal("salt not random")
	}
}

func TestBcryptAndUnsupported(t *testing.T) {
	bh, err := bcrypt.GenerateFromPassword([]byte("secret-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyPassword(string(bh), "secret-pass-123"); err != nil || !ok {
		t.Fatalf("bcrypt verify = %v %v", ok, err)
	}
	if ok, _ := VerifyPassword(string(bh), "nope"); ok {
		t.Fatal("bcrypt wrong password accepted")
	}
	if _, err := VerifyPassword("$6$salt$hash", "x"); !errors.Is(err, ErrUnsupportedHash) {
		t.Fatalf("sha512-crypt should be unsupported, got %v", err)
	}
	for _, bad := range []string{"$argon2id$", "$argon2id$v=18$m=1,t=1,p=1$c2FsdHNhbHQ$aGFzaA", "$argon2id$v=19$m=1,t=1,p=1$!!$aGFzaA", "$argon2id$v=19$x=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"} {
		if _, err := VerifyPassword(bad, "x"); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%q: want ErrMalformedHash, got %v", bad, err)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if err := CheckPasswordPolicy("short", "admin"); !errors.Is(err, ErrWeakPassword) {
		t.Fatal("short accepted")
	}
	if err := CheckPasswordPolicy(" padded-password ", "admin"); !errors.Is(err, ErrWeakPassword) {
		t.Fatal("whitespace accepted")
	}
	if err := CheckPasswordPolicy("Administrator", "administrator"); !errors.Is(err, ErrWeakPassword) {
		t.Fatal("username accepted")
	}
	if err := CheckPasswordPolicy("a-perfectly-fine-passphrase", "admin"); err != nil {
		t.Fatal(err)
	}
}

func TestSessions(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	s := NewSessions(time.Hour, 10*time.Minute)
	s.SetNow(func() time.Time { return now })
	tok, sess := s.Create("admin", appconfig.RoleAdmin, "10.0.0.1", "ua")
	if !strings.HasPrefix(tok, SessionPrefix) || sess.CSRF == "" || sess.ExpiresAt != now.Add(time.Hour) {
		t.Fatalf("session = %+v", sess)
	}
	got, ok := s.Lookup(tok)
	if !ok || got.User != "admin" || !CheckCSRF(got, sess.CSRF) || CheckCSRF(got, "x") {
		t.Fatalf("lookup = %+v %v", got, ok)
	}
	if _, ok := s.Lookup("gst_bogus"); ok {
		t.Fatal("bogus token accepted")
	}
	// Idle timeout.
	now = now.Add(11 * time.Minute)
	if _, ok := s.Lookup(tok); ok {
		t.Fatal("idle session still valid")
	}
	// Absolute timeout with activity.
	now = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	tok, _ = s.Create("op", appconfig.RoleOperator, "", "")
	for i := 0; i < 7; i++ {
		now = now.Add(9 * time.Minute)
		if _, ok := s.Lookup(tok); !ok && now.Before(time.Date(2026, 11, 14, 13, 0, 0, 0, time.UTC)) {
			t.Fatalf("session expired early at %v", now)
		}
	}
	if _, ok := s.Lookup(tok); ok {
		t.Fatal("session outlived absolute ttl")
	}
	// RevokeUser keeps the current session.
	now = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	t1, _ := s.Create("u", appconfig.RoleAuditor, "", "")
	t2, _ := s.Create("u", appconfig.RoleAuditor, "", "")
	if n := s.RevokeUser("u", t1); n != 1 {
		t.Fatalf("revoked %d", n)
	}
	if _, ok := s.Lookup(t1); !ok {
		t.Fatal("kept session revoked")
	}
	if _, ok := s.Lookup(t2); ok {
		t.Fatal("other session not revoked")
	}
	if len(s.List("u")) != 1 || s.List("u")[0].CSRF != "" {
		t.Fatal("list")
	}
}

func TestAPIKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "apikeys.json")
	k, err := OpenAPIKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	k.SetNow(func() time.Time { return now })
	tok, key, err := k.Create("central", "enrollment", appconfig.RoleOperator, "admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !IsAPIKey(tok) || key.Fingerprint != "" || key.ExpiresAt != now.Add(time.Hour) || strings.ContainsAny(key.ID, "_-") || len(key.ID) != 8 {
		t.Fatalf("key = %+v tok=%q", key, tok)
	}
	for i := 0; i < 200; i++ { // ids must never contain the token separator
		tok2, k2, err := k.Create(fmt.Sprintf("k%d", i), "", appconfig.RoleAuditor, "admin", 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := k.Lookup(tok2); !ok {
			t.Fatalf("lookup failed for id %q", k2.ID)
		}
		if err := k.Delete(k2.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := k.Create("Central", "", appconfig.RoleAuditor, "admin", 0); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, _, err := k.Create("bad", "", "root", "admin", 0); err == nil {
		t.Fatal("bad role accepted")
	}
	got, ok := k.Lookup(tok)
	if !ok || got.ID != key.ID || got.Role != appconfig.RoleOperator || got.LastUsed.IsZero() {
		t.Fatalf("lookup = %+v %v", got, ok)
	}
	if _, ok := k.Lookup(KeyPrefix + key.ID + "_wrongsecret"); ok {
		t.Fatal("wrong secret accepted")
	}
	if _, ok := k.Lookup("gak_malformed"); ok {
		t.Fatal("malformed accepted")
	}
	// Persisted across reopen.
	k2, err := OpenAPIKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	k2.SetNow(func() time.Time { return now })
	if _, ok := k2.Lookup(tok); !ok {
		t.Fatal("key lost after reopen")
	}
	now = now.Add(2 * time.Hour)
	if _, ok := k2.Lookup(tok); ok {
		t.Fatal("expired key accepted")
	}
	if err := k2.Delete(key.ID); err != nil {
		t.Fatal(err)
	}
	if err := k2.Delete(key.ID); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if len(k2.List()) != 0 {
		t.Fatal("list after delete")
	}
}

func TestLockout(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	l := NewLockout(3, 10*time.Minute)
	l.SetNow(func() time.Time { return now })
	if l.Fail("admin") || l.Fail("admin") {
		t.Fatal("locked too early")
	}
	if !l.Fail("admin") {
		t.Fatal("third failure must lock")
	}
	until, locked := l.Locked("admin")
	if !locked || until != now.Add(10*time.Minute) {
		t.Fatalf("locked = %v %v", locked, until)
	}
	now = now.Add(10 * time.Minute)
	if _, locked := l.Locked("admin"); locked {
		t.Fatal("still locked after duration")
	}
	l.Fail("admin")
	l.Reset("admin")
	if l.Fail("admin") || l.Fail("admin") {
		t.Fatal("reset did not clear failures")
	}
	// IP bucket: 10 attempts then throttled, refills over time.
	for i := 0; i < 10; i++ {
		if !l.AllowIP("1.2.3.4") {
			t.Fatalf("attempt %d throttled", i)
		}
	}
	if l.AllowIP("1.2.3.4") {
		t.Fatal("11th attempt allowed")
	}
	if !l.AllowIP("5.6.7.8") {
		t.Fatal("other ip throttled")
	}
	now = now.Add(time.Minute)
	if !l.AllowIP("1.2.3.4") {
		t.Fatal("bucket did not refill")
	}
}

func TestTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B, SHA1 seed "12345678901234567890"; we use 6 digits (last 6 of the 8).
	key := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"}, {1234567890, "89005924"}, {2000000000, "69279037"}} {
		if got := hotp(key, uint64(v.unix)/30, 8); got != v.code {
			t.Errorf("T=%d: got %s, want %s", v.unix, got, v.code)
		}
	}
	secret := b32.EncodeToString(key)
	code, err := TOTPCode(secret, time.Unix(59, 0))
	if err != nil || code != "287082" {
		t.Fatalf("6-digit code = %s %v", code, err)
	}
}

func TestTOTPGuard(t *testing.T) {
	secret := NewTOTPSecret()
	if len(secret) != 32 {
		t.Fatalf("secret length %d", len(secret))
	}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	g := NewTOTPGuard()
	g.SetNow(func() time.Time { return now })
	code, _ := TOTPCode(secret, now)
	if !g.Verify("admin", secret, code) {
		t.Fatal("valid code rejected")
	}
	if g.Verify("admin", secret, code) {
		t.Fatal("replayed code accepted")
	}
	// Previous-step code (clock drift) is accepted once, but not after a newer step was used.
	prev, _ := TOTPCode(secret, now.Add(-30*time.Second))
	if g.Verify("admin", secret, prev) {
		t.Fatal("older step accepted after a newer one")
	}
	now = now.Add(30 * time.Second)
	next, _ := TOTPCode(secret, now.Add(30*time.Second))
	if !g.Verify("admin", secret, next) {
		t.Fatal("next-step code (skew) rejected")
	}
	far, _ := TOTPCode(secret, now.Add(5*time.Minute))
	if g.Verify("other", secret, far) {
		t.Fatal("code outside the skew window accepted")
	}
	for _, bad := range []string{"", "12345", "abcdef", "1234567"} {
		if g.Verify("x", secret, bad) {
			t.Fatalf("malformed code %q accepted", bad)
		}
	}
	if g.Verify("x", "not base32!", "123456") {
		t.Fatal("bad secret accepted")
	}
	uri := TOTPURI("Gencore NGFW", "admin@fw1", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/Gencore%20NGFW:admin@fw1?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("uri = %s", uri)
	}
}
