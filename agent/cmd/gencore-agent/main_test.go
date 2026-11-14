package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/secrets"
)

func captureFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func readAll(t *testing.T, f *os.File) string {
	t.Helper()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenAPISubcommandMatchesCommittedDocument(t *testing.T) {
	stdout, stderr := captureFile(t), captureFile(t)
	if code := run([]string{"openapi"}, stdout, stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, readAll(t, stderr))
	}
	committed, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "openapi", "agent.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, stdout); !bytes.Equal([]byte(got), committed) {
		t.Fatal("api/openapi/agent.v1.json is stale; run `make schema`")
	}
}

func TestSetPasswordSubcommand(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfgPath, []byte(`{"data_dir":"`+dir+`","api":{"disabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(dir, "pw")
	if err := os.WriteFile(pwFile, []byte("console-recovery-pass-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := captureFile(t), captureFile(t)
	if code := run([]string{"set-password", "-config", cfgPath, "-password-file", pwFile, "admin"}, stdout, stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, readAll(t, stderr))
	}
	if out := readAll(t, stdout); !strings.Contains(out, "secret://admin-password") {
		t.Fatalf("stdout = %q", out)
	}
	sec, err := secrets.Open(filepath.Join(dir, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := sec.Get("admin-password")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := auth.VerifyPassword(hash, "console-recovery-pass-1"); err != nil || !ok {
		t.Fatalf("stored hash does not verify: %v %v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit", "audit.jsonl")); err != nil {
		t.Fatalf("audit entry not written: %v", err)
	}
	// Unknown user and weak password fail with exit 1.
	if code := run([]string{"set-password", "-config", cfgPath, "-password-file", pwFile, "nobody"}, stdout, stderr); code != 1 {
		t.Fatalf("unknown user exit %d", code)
	}
	_ = os.WriteFile(pwFile, []byte("short\n"), 0o600)
	if code := run([]string{"set-password", "-config", cfgPath, "-password-file", pwFile, "admin"}, stdout, stderr); code != 1 {
		t.Fatalf("weak password exit %d", code)
	}
}
