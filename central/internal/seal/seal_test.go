package seal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(p, []byte(strings.Repeat("ab", 32)+"\n"), 0o600)
	b, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := b.Seal("JBSWY3DPEHPK3PXP", "user-1")
	if got, err := b.Open(s, "user-1"); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := b.Open(s, "user-2"); err != ErrOpen {
		t.Fatal("value opened for another owner")
	}
	other, _ := New([]byte(strings.Repeat("x", 32)))
	if _, err := other.Open(s, "user-1"); err != ErrOpen {
		t.Fatal("opened with the wrong key")
	}
	_ = os.WriteFile(p, []byte("short"), 0o600)
	if _, err := LoadFile(p); err == nil {
		t.Fatal("bad key file accepted")
	}
}
