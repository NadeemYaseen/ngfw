package backup

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

var (
	quiet    = slog.New(slog.DiscardHandler)
	fastKDF  = auth.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	auth4GiB = auth.Argon2Params{Memory: 4 * 1024 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
)

type env struct {
	store *configstore.Store
	sec   *secrets.Store
	keys  *auth.APIKeys
}

func newEnv(t testing.TB) *env {
	t.Helper()
	dir := t.TempDir()
	store, err := configstore.Open(configstore.Options{Dir: filepath.Join(dir, "config"), Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	sec, err := secrets.Open(filepath.Join(dir, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auth.OpenAPIKeys(filepath.Join(dir, "apikeys.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &env{store: store, sec: sec, keys: keys}
}

func (e *env) populate(t testing.TB) {
	t.Helper()
	run, _ := e.store.Running()
	run.System.Hostname = "fw-src"
	if err := e.store.SetCandidate(run); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Commit(context.Background(), configstore.CommitOptions{Author: "a", Source: "cli", Message: "rename"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateSnapshot("golden", "ok", "a"); err != nil {
		t.Fatal(err)
	}
	if err := e.sec.Set("admin-password", "$argon2id$hash"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.keys.Create("central", "", appconfig.RoleOperator, "admin", 0); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedRoundTrip(t *testing.T) {
	src := newEnv(t)
	src.populate(t)
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	data, m, err := Create(src.store, src.sec, src.keys, CreateOptions{IncludeSecrets: true, IncludeHistory: true, Passphrase: "a-strong-passphrase", Author: "admin", AgentVersion: "test", Now: func() time.Time { return now }, KDF: &fastKDF})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Encrypted || !m.HasSecrets || !m.HasHistory || !m.HasAPIKeys || m.Versions != 2 || m.Snapshots != 1 || m.Hostname != "fw-src" || m.Running.N != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	if strings.Contains(string(data), "argon2id$hash") || strings.Contains(string(data), "golden") {
		t.Fatal("plaintext leaked into encrypted bundle")
	}
	got, err := Inspect(data)
	if err != nil || got.Checksum != m.Checksum {
		t.Fatalf("inspect = %+v %v", got, err)
	}
	if _, _, err := Decode(data, ""); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("no passphrase: %v", err)
	}
	if _, _, err := Decode(data, "wrong-passphrase-xx"); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	// A tampered manifest is detected (AAD).
	tampered := strings.Replace(string(data), `"hostname": "fw-src"`, `"hostname": "evil"`, 1)
	if _, _, err := Decode([]byte(tampered), "a-strong-passphrase"); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("tampered manifest: %v", err)
	}
	p, _, err := Decode(data, "a-strong-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if p.Running.System.Hostname != "fw-src" || len(p.History) != 2 || len(p.Snapshots) != 1 || p.Secrets["admin-password"] != "$argon2id$hash" || len(p.APIKeys) != 1 || p.APIKeys[0].Fingerprint == "" {
		t.Fatalf("payload = %+v", p)
	}

	// Restore into a fresh appliance in commit mode with secrets and keys.
	dst := newEnv(t)
	res, err := Restore(context.Background(), dst.store, dst.sec, dst.keys, p, RestoreOptions{Mode: ModeCommit, RestoreSecrets: true, RestoreAPIKeys: true, Author: "admin", Source: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version == nil || res.Version.N != 2 || res.Candidate || res.SecretsRestored != 1 || res.APIKeysRestored != 1 || res.SnapshotsRestored != 0 {
		t.Fatalf("result = %+v", res)
	}
	run, _ := dst.store.Running()
	if run.System.Hostname != "fw-src" {
		t.Fatal("document not restored")
	}
	if v, _ := dst.sec.Get("admin-password"); v != "$argon2id$hash" {
		t.Fatal("secret not restored")
	}
	if len(dst.keys.List()) != 1 {
		t.Fatal("api key not restored")
	}
}

func TestPlainBundleAndPolicy(t *testing.T) {
	src := newEnv(t)
	src.populate(t)
	if _, _, err := Create(src.store, src.sec, src.keys, CreateOptions{IncludeSecrets: true}); !errors.Is(err, ErrSecretsNeedPassphrase) {
		t.Fatalf("secrets without passphrase: %v", err)
	}
	if _, _, err := Create(src.store, src.sec, src.keys, CreateOptions{Passphrase: "short"}); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("weak passphrase: %v", err)
	}
	data, m, err := Create(src.store, src.sec, src.keys, CreateOptions{Author: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Encrypted || m.HasSecrets || m.HasAPIKeys || m.HasHistory {
		t.Fatalf("manifest = %+v", m)
	}
	if strings.Contains(string(data), "argon2id$hash") {
		t.Fatal("secrets in plain bundle")
	}
	p, _, err := Decode(data, "")
	if err != nil || p.Secrets != nil || p.APIKeys != nil {
		t.Fatalf("decode plain: %+v %v", p, err)
	}
	// Checksum protects unencrypted payloads.
	corrupt := strings.Replace(string(data), `"hostname": "fw-src"`, `"hostname": "fw-xxx"`, -1)
	if _, _, err := Decode([]byte(corrupt), ""); !errors.Is(err, ErrChecksum) {
		t.Fatalf("corrupt plain: %v", err)
	}
	if _, err := Inspect([]byte(`{"format":"other"}`)); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("bad format: %v", err)
	}
	// Candidate mode: nothing applied, snapshots imported only when versions match.
	dst := newEnv(t)
	res, err := Restore(context.Background(), dst.store, dst.sec, dst.keys, p, RestoreOptions{Mode: ModeCandidate})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Candidate || res.Version != nil || len(res.Problems) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if _, ok := dst.store.Candidate(); !ok {
		t.Fatal("candidate missing")
	}
	if _, meta := dst.store.Running(); meta.N != 1 {
		t.Fatal("candidate mode must not commit")
	}
	// Restoring the plain bundle into its own source: snapshot pointer matches and is re-imported.
	if err := src.store.DeleteSnapshot("golden"); err != nil {
		t.Fatal(err)
	}
	res, err = Restore(context.Background(), src.store, nil, nil, p, RestoreOptions{Mode: ModeCandidate})
	if err != nil || res.SnapshotsRestored != 1 {
		t.Fatalf("snapshot import = %+v %v", res, err)
	}
	// Invalid document in bundle → error from the store's strict decode.
	bad := *p
	bad.Running = &appconfig.Config{SchemaVersion: 99}
	if _, err := Restore(context.Background(), dst.store, nil, nil, &bad, RestoreOptions{}); !errors.Is(err, configstore.ErrSchemaTooNew) {
		t.Fatalf("schema too new: %v", err)
	}
}
