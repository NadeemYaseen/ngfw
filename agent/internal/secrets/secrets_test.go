package secrets

import (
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
