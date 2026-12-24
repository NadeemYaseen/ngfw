package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/openapi"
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
	if err := openapi.CheckRefs(committed); err != nil {
		t.Fatal(err)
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
	sec, err := openSecrets(agentcfg.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "secrets", "admin-password")); bytes.Contains(raw, []byte("$argon2")) {
		t.Fatal("password hash stored in the clear (SEC-05)")
	}
	if fi, err := os.Stat(filepath.Join(dir, "keys", "kek.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file KEK: %v %v", fi, err)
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
	// -clear removes the password, so the web UI's initial setup applies again.
	if code := run([]string{"set-password", "-config", cfgPath, "-clear", "admin"}, stdout, stderr); code != 0 {
		t.Fatalf("clear exit %d: %s", code, readAll(t, stderr))
	}
	if sec.Exists("admin-password") {
		t.Fatal("password still stored after -clear")
	}
	if code := run([]string{"set-password", "-config", cfgPath, "-clear", "nobody"}, stdout, stderr); code != 1 {
		t.Fatalf("clear unknown user exit %d", code)
	}
}

func TestBackupRestoreSubcommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfgPath, []byte(`{"data_dir":"`+dir+`","api":{"disabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "pw")
	_ = os.WriteFile(pw, []byte("console-recovery-pass-1\n"), 0o600)
	pp := filepath.Join(dir, "pp")
	_ = os.WriteFile(pp, []byte("bundle-passphrase-xyz\n"), 0o600)
	stdout, stderr := captureFile(t), captureFile(t)
	if code := run([]string{"set-password", "-config", cfgPath, "-password-file", pw, "admin"}, stdout, stderr); code != 0 {
		t.Fatalf("set-password exit %d: %s", code, readAll(t, stderr))
	}
	out := filepath.Join(dir, "b.json")
	if code := run([]string{"backup", "-config", cfgPath, "-out", out, "-include-secrets", "-passphrase-file", pp}, stdout, stderr); code != 0 {
		t.Fatalf("backup exit %d: %s", code, readAll(t, stderr))
	}
	if code := run([]string{"backup", "-config", cfgPath, "-out", out, "-include-secrets"}, stdout, stderr); code != 1 {
		t.Fatalf("secrets without passphrase exit %d", code)
	}
	// Restore into a second data dir in commit mode with secrets.
	dir2 := t.TempDir()
	cfg2 := filepath.Join(dir2, "agent.json")
	_ = os.WriteFile(cfg2, []byte(`{"data_dir":"`+dir2+`","api":{"disabled":true}}`), 0o600)
	if code := run([]string{"restore", "-config", cfg2, "-mode", "commit", "-secrets", "-passphrase-file", pp, out}, stdout, stderr); code != 0 {
		t.Fatalf("restore exit %d: %s", code, readAll(t, stderr))
	}
	if got := readAll(t, stdout); !strings.Contains(got, "as version 2") || !strings.Contains(got, "1 secret(s)") {
		t.Fatalf("restore output = %q", got)
	}
	sec, _ := openSecrets(agentcfg.Config{DataDir: dir2})
	if hash, err := sec.Get("admin-password"); err != nil {
		t.Fatal(err)
	} else if ok, _ := auth.VerifyPassword(hash, "console-recovery-pass-1"); !ok {
		t.Fatal("restored secret does not verify")
	}
	if code := run([]string{"restore", "-config", cfg2, out}, stdout, stderr); code != 1 {
		t.Fatalf("restore without passphrase exit %d", code)
	}
}

// An unknown subcommand is an error, not a second agent (a newer release's unit after a rollback).
func TestUnknownCommandDoesNotStartTheAgent(t *testing.T) {
	stdout, stderr := captureFile(t), captureFile(t)
	if code := run([]string{"no-such-command", "-config", "/nonexistent.json"}, stdout, stderr); code != exitConfig {
		t.Fatalf("exit %d: %s", code, readAll(t, stderr))
	}
	if !strings.Contains(readAll(t, stderr), `unknown command "no-such-command"`) {
		t.Fatal(readAll(t, stderr))
	}
}

// capd.json carries the profiles by the index gdpi uses, their daily limits and the interface
// names.
func TestCapdConfig(t *testing.T) {
	c := &appconfig.Config{}
	c.Security.CaptureProfiles = []appconfig.CaptureProfile{{Name: "z", MaxMBPerDay: 5}, {Name: "a"}}
	c.Security.CaptureDiskPercent = 30
	c.Telemetry.Retention.CapturesDays = 3
	got := capdConfig(c, func(i uint32) string { return map[uint32]string{1: "wan"}[i] }, []uint32{1, 2}, "PUB")
	if got.Profiles["0"].Name != "a" || got.Profiles["1"].Name != "z" || got.Profiles["1"].MaxMBPerDay != 5 ||
		got.Interfaces["1"] != "wan" || len(got.Interfaces) != 1 || got.Days != 3 || got.DiskPercent != 30 || got.EncryptTo != "" {
		t.Fatalf("%+v", got)
	}
	// Encryption on: capd gets the public key; without one, a value capd refuses (no plaintext).
	c.Security.CaptureEncrypt = true
	if got := capdConfig(c, func(uint32) string { return "" }, nil, "PUB"); got.EncryptTo != "PUB" {
		t.Fatalf("encrypt_to %q", got.EncryptTo)
	}
	if got := capdConfig(c, func(uint32) string { return "" }, nil, ""); got.EncryptTo == "" {
		t.Fatal("encryption on without a key must not give capd an empty encrypt_to")
	}
}

// The capture key comes from the KEK: the same on every start, another on another appliance.
func TestCaptureKeyFromKEK(t *testing.T) {
	cfg := agentcfg.Config{DataDir: t.TempDir()}
	a, err := captureKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	keysMu.Lock()
	delete(keysOpen, keysDir(cfg)) // as a restart
	keysMu.Unlock()
	b, _ := captureKey(cfg)
	c, _ := captureKey(agentcfg.Config{DataDir: t.TempDir()})
	if !a.Equal(b) || a.Equal(c) {
		t.Fatal("capture key not derived from the KEK")
	}
}
