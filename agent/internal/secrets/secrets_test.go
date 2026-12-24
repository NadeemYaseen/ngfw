package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %o", fi.Mode().Perm())
	}
	if _, err := s.Get("admin-password"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	if err := s.Set("admin-password", "$argon2id$x\n"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "admin-password")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %o", fi.Mode().Perm())
	}
	v, err := s.Get("admin-password")
	if err != nil || v != "$argon2id$x" {
		t.Fatalf("get = %q, %v", v, err)
	}
	if got, err := s.Resolve("secret://admin-password"); err != nil || got != "$argon2id$x" {
		t.Fatalf("resolve ref = %q, %v", got, err)
	}
	if got, err := s.Resolve("literal"); err != nil || got != "literal" {
		t.Fatalf("resolve literal = %q, %v", got, err)
	}
	if !s.Exists("admin-password") {
		t.Fatal("exists")
	}
	if err := s.Delete("admin-password"); err != nil || s.Exists("admin-password") {
		t.Fatalf("delete: %v", err)
	}
	if err := s.Delete("admin-password"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestInvalidIDs(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../etc", ".hidden", "a/b", "x y", string(make([]byte, 70))} {
		if err := s.Set(id, "v"); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Set(%q) = %v, want ErrInvalidID", id, err)
		}
	}
	if _, err := s.Resolve("secret://../x"); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("resolve traversal = %v", err)
	}
	if id, ok := ParseRef("secret://ok.id-1"); !ok || id != "ok.id-1" {
		t.Fatalf("ParseRef = %q %v", id, ok)
	}
	if Ref("a") != "secret://a" {
		t.Fatal("Ref")
	}
}

func testAEAD(t *testing.T, b byte) cipher.AEAD {
	t.Helper()
	blk, err := aes.NewCipher(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSealedStore(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenSealed(dir, testAEAD(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("wg-key", "very-secret-value\n"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "wg-key"))
	if bytes.Contains(raw, []byte("very-secret")) || !bytes.HasPrefix(raw, []byte(sealedMagic)) {
		t.Fatalf("value stored in the clear: %q", raw)
	}
	if v, err := s.Get("wg-key"); err != nil || v != "very-secret-value" {
		t.Fatalf("get = %q, %v", v, err)
	}
	// Without the key, or with another key, or under another id: no value.
	plain, _ := Open(dir)
	if _, err := plain.Get("wg-key"); !errors.Is(err, ErrSealed) {
		t.Fatalf("plain store: %v", err)
	}
	other, _ := OpenSealed(dir, testAEAD(t, 2))
	if _, err := other.Get("wg-key"); err == nil {
		t.Fatal("another key decrypted the value")
	}
	if err := os.WriteFile(filepath.Join(dir, "psk"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("psk"); err == nil {
		t.Fatal("a value copied to another id decrypted")
	}
	if err := os.WriteFile(filepath.Join(dir, "short"), []byte(sealedMagic+"x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("short"); err == nil {
		t.Fatal("truncated value accepted")
	}
}

func TestMigratePlaintext(t *testing.T) {
	dir := t.TempDir()
	old, _ := Open(dir) // a release before SEC-05
	for id, v := range map[string]string{"admin-password": "$argon2id$v=19$abc", "pppoe": "pppoe-password-123\n"} {
		if err := old.Set(id, v); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := OpenSealed(dir, testAEAD(t, 7))
	if v, err := s.Get("pppoe"); err != nil || v != "pppoe-password-123" {
		t.Fatalf("plaintext read before migration: %q %v", v, err)
	}
	if p, _ := s.Stats(); p.Plaintext != 2 || p.Encrypted != 0 {
		t.Fatalf("stats %+v", p)
	}
	n, err := s.Migrate()
	if err != nil || n != 2 {
		t.Fatalf("migrate = %d, %v", n, err)
	}
	if p, _ := s.Stats(); p.Plaintext != 0 || p.Encrypted != 2 {
		t.Fatalf("stats after %+v", p)
	}
	if n, _ := s.Migrate(); n != 0 {
		t.Fatalf("second migrate = %d", n)
	}
	for id, want := range map[string]string{"admin-password": "$argon2id$v=19$abc", "pppoe": "pppoe-password-123"} {
		if v, err := s.Get(id); err != nil || v != want {
			t.Fatalf("%s = %q, %v", id, v, err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, id))
		if bytes.Contains(raw, []byte(want)) {
			t.Fatalf("%s still in the clear", id)
		}
		if fi, _ := os.Stat(filepath.Join(dir, id)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %o", id, fi.Mode().Perm())
		}
	}
	if _, err := old.Migrate(); !errors.Is(err, ErrSealed) {
		t.Fatalf("migrate without a key: %v", err)
	}
}
