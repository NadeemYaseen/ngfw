package central

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalOverridePersists(t *testing.T) {
	dir := t.TempDir()
	quiet := slog.New(slog.DiscardHandler)
	c := &Client{dir: dir, log: quiet}
	if c.Override() != nil {
		t.Fatal("override on by default")
	}
	o, err := c.SetOverride(true, "admin", "  change freeze  ")
	if err != nil || o == nil || o.By != "admin" || o.Reason != "change freeze" || o.Since.IsZero() {
		t.Fatalf("on = %+v %v", o, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, fileOverride)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}

	// Survives a restart; turning it on again keeps the start time and updates the reason.
	c2 := &Client{dir: dir, log: quiet}
	if err := c2.loadOverride(); err != nil {
		t.Fatal(err)
	}
	if got := c2.Override(); got == nil || !got.Since.Equal(o.Since) || got.Reason != "change freeze" {
		t.Fatalf("reloaded = %+v", got)
	}
	time.Sleep(1100 * time.Millisecond)
	again, _ := c2.SetOverride(true, "ops", "incident 42")
	if !again.Since.Equal(o.Since) || again.Reason != "incident 42" || again.By != "ops" {
		t.Fatalf("again = %+v", again)
	}
	if st := c2.Status(); st.LocalOverride == nil || st.LocalOverride.Reason != "incident 42" {
		t.Fatalf("status = %+v", st)
	}

	// The returned value is a copy: changing it does not change the client.
	again.Reason = "tampered"
	if c2.Override().Reason != "incident 42" {
		t.Fatal("override aliased")
	}

	for _, bad := range []string{strings.Repeat("x", 257), "line\nbreak", "nul\x00"} {
		if _, err := c2.SetOverride(true, "admin", bad); err != ErrOverrideReason {
			t.Errorf("reason %q accepted: %v", bad, err)
		}
	}

	if o, err := c2.SetOverride(false, "admin", ""); err != nil || o != nil {
		t.Fatalf("off = %+v %v", o, err)
	}
	c3 := &Client{dir: dir, log: quiet}
	if err := c3.loadOverride(); err != nil || c3.Override() != nil {
		t.Fatalf("off not persisted: %v", err)
	}

	// A corrupt state file stops the client from opening rather than silently dropping it.
	_ = os.WriteFile(filepath.Join(dir, fileOverride), []byte("{"), 0o600)
	if err := (&Client{dir: dir, log: quiet}).loadOverride(); err == nil {
		t.Fatal("corrupt override file accepted")
	}
}
