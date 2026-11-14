package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/backup"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestSnapshotsAPI(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	aud := env.login("aud", audPW)

	if body := op.expect(http.MethodPost, "/api/v1/config/snapshots", SnapshotCreateRequest{Name: "bad name"}, 400); errCode(t, body) != "request.bad_snapshot" {
		t.Fatalf("bad name: %s", body)
	}
	sn := decode[configstore.Snapshot](t, op.expect(http.MethodPost, "/api/v1/config/snapshots", SnapshotCreateRequest{Name: "golden", Note: "before change"}, 201))
	if sn.Version != 2 || sn.Author != "op" {
		t.Fatalf("snapshot = %+v", sn)
	}
	if body := op.expect(http.MethodPost, "/api/v1/config/snapshots", SnapshotCreateRequest{Name: "golden"}, 409); errCode(t, body) != "config.snapshot_exists" {
		t.Fatalf("duplicate: %s", body)
	}
	list := decode[SnapshotList](t, aud.expect(http.MethodGet, "/api/v1/config/snapshots", nil, 200))
	if len(list.Snapshots) != 1 {
		t.Fatalf("list = %+v", list)
	}
	aud.expect(http.MethodPost, "/api/v1/config/snapshots", SnapshotCreateRequest{Name: "x"}, 403)

	run, _ := env.store.Running()
	op.expect(http.MethodPut, "/api/v1/config/candidate", mustJSON(withHostname(run, "changed")), 200)
	op.expect(http.MethodPost, "/api/v1/config/commit", nil, 200)
	cand := decode[CandidateResponse](t, op.expect(http.MethodPost, "/api/v1/config/snapshots/golden/restore", nil, 200))
	if cand.Config.System.Hostname != "gencore" || cand.Base != 3 {
		t.Fatalf("restored candidate = %s base %d", cand.Config.System.Hostname, cand.Base)
	}
	if body := op.expect(http.MethodPost, "/api/v1/config/snapshots/nope/restore", nil, 404); errCode(t, body) != "config.snapshot_not_found" {
		t.Fatalf("missing: %s", body)
	}
	op.expect(http.MethodDelete, "/api/v1/config/snapshots/golden", nil, 204)
	op.expect(http.MethodDelete, "/api/v1/config/snapshots/golden", nil, 404)
}

func TestBackupRestoreAPI(t *testing.T) {
	env := newEnv(t, true)
	admin := env.login("admin", adminPW)
	op := env.login("op", opPW)

	op.expect(http.MethodPost, "/api/v1/system/backup", nil, 403)
	// Secrets without passphrase / without password.
	if body := admin.expect(http.MethodPost, "/api/v1/system/backup", BackupRequest{IncludeSecrets: true, Password: adminPW}, 400); errCode(t, body) != "backup.passphrase" {
		t.Fatalf("no passphrase: %s", body)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/system/backup", BackupRequest{IncludeSecrets: true, Passphrase: "bundle-passphrase-1"}, 403); errCode(t, body) != "auth.reauth_failed" {
		t.Fatalf("no password: %s", body)
	}
	// Plain bundle without secrets.
	resp, plain := admin.do(http.MethodPost, "/api/v1/system/backup", BackupRequest{}, nil)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), "gencore-backup-") {
		t.Fatalf("plain backup: %d %v", resp.StatusCode, resp.Header)
	}
	adminHash, _ := env.secrets.Get("admin-password")
	if bytes.Contains(plain, []byte(adminHash)) || bytes.Contains(plain, []byte(`"secrets"`)) {
		t.Fatal("plain bundle leaks secrets")
	}
	m := decode[backup.Manifest](t, admin.expect(http.MethodPost, "/api/v1/system/backup/inspect", plain, 200))
	if m.Encrypted || m.HasSecrets || m.Running.N != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	// Encrypted bundle with secrets (and the one API key), re-authenticated.
	env.srv.opts.Lockout.SetIPRate(1000, 1000)
	created := decode[APIKeyCreateResponse](t, admin.expect(http.MethodPost, "/api/v1/auth/api-keys", APIKeyCreateRequest{Name: "ops", Role: appconfig.RoleAdmin}, 201))
	kc := &client{env: env, apiKey: created.Token}
	resp, enc := admin.do(http.MethodPost, "/api/v1/system/backup", BackupRequest{IncludeSecrets: true, IncludeHistory: true, Passphrase: "bundle-passphrase-1", Password: adminPW}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("encrypted backup: %d %s", resp.StatusCode, enc)
	}
	// API keys may not take secret-bearing backups.
	if body := kc.expect(http.MethodPost, "/api/v1/system/backup", BackupRequest{IncludeSecrets: true, Passphrase: "bundle-passphrase-1", Password: adminPW}, 403); errCode(t, body) != "auth.session_required" {
		t.Fatalf("api key secrets backup: %s", body)
	}
	kc.expect(http.MethodPost, "/api/v1/system/backup", BackupRequest{}, 200)

	// Change the running config, then restore the plain bundle as candidate.
	run, _ := env.store.Running()
	op.expect(http.MethodPut, "/api/v1/config/candidate", mustJSON(withHostname(run, "drifted")), 200)
	op.expect(http.MethodPost, "/api/v1/config/commit", nil, 200)
	rr := decode[RestoreResponse](t, admin.expect(http.MethodPost, "/api/v1/system/restore", plain, 200))
	if !rr.Result.Candidate || rr.Result.Version != nil || rr.Manifest.Hostname != "gencore" {
		t.Fatalf("restore candidate = %+v", rr)
	}
	if c, ok := env.store.Candidate(); !ok || c.System.Hostname != "gencore" {
		t.Fatal("candidate not restored")
	}
	// Encrypted bundle: passphrase required, wrong passphrase rejected, commit mode works.
	if body := admin.expect(http.MethodPost, "/api/v1/system/restore?mode=commit", enc, 400); errCode(t, body) != "backup.passphrase_required" {
		t.Fatalf("no passphrase: %s", body)
	}
	resp, body := admin.do(http.MethodPost, "/api/v1/system/restore?mode=commit", enc, map[string]string{BackupPassphraseHeader: "wrong-passphrase-1"})
	if resp.StatusCode != 400 || errCode(t, body) != "backup.bad_passphrase" {
		t.Fatalf("wrong passphrase: %d %s", resp.StatusCode, body)
	}
	resp, body = admin.do(http.MethodPost, "/api/v1/system/restore?mode=bogus", enc, map[string]string{BackupPassphraseHeader: "bundle-passphrase-1"})
	if resp.StatusCode != 400 {
		t.Fatalf("bad mode: %d %s", resp.StatusCode, body)
	}
	resp, body = kc.do(http.MethodPost, "/api/v1/system/restore?mode=commit&secrets=true", enc, map[string]string{BackupPassphraseHeader: "bundle-passphrase-1"})
	if resp.StatusCode != 403 || errCode(t, body) != "auth.session_required" {
		t.Fatalf("api key restoring secrets: %d %s", resp.StatusCode, body)
	}
	resp, body = admin.do(http.MethodPost, "/api/v1/system/restore?mode=commit&secrets=true&api_keys=true", enc, map[string]string{BackupPassphraseHeader: "bundle-passphrase-1"})
	if resp.StatusCode != 200 {
		t.Fatalf("restore commit: %d %s", resp.StatusCode, body)
	}
	rr = decode[RestoreResponse](t, body)
	if rr.Result.Version == nil || rr.Result.Version.N != 4 || rr.Result.SecretsRestored != 2 || rr.Result.APIKeysRestored != 1 || rr.Result.Candidate {
		t.Fatalf("restore commit result = %+v", rr.Result)
	}
	if run, _ := env.store.Running(); run.System.Hostname != "gencore" || run.Metadata.Author != "admin" {
		t.Fatalf("running after restore = %+v", run.Metadata)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/system/restore", []byte(`{"format":"nope"}`), 422); errCode(t, body) != "backup.bad_bundle" {
		t.Fatalf("bad bundle: %s", body)
	}
	// Audit never contains the passphrase or secrets.
	entries, _ := env.audit.Tail(100, 0)
	for _, e := range entries {
		if bytes.Contains(e.Detail, []byte("bundle-passphrase-1")) || bytes.Contains(e.Detail, []byte(adminHash)) {
			t.Fatalf("audit leaks secrets: %s", e.Detail)
		}
	}
}

func TestFactoryResetAPI(t *testing.T) {
	env := newEnv(t, true)
	admin := env.login("admin", adminPW)
	op := env.login("op", opPW)
	admin.expect(http.MethodPost, "/api/v1/auth/api-keys", APIKeyCreateRequest{Name: "k", Role: appconfig.RoleAuditor}, 201)
	admin.expect(http.MethodPost, "/api/v1/config/snapshots", SnapshotCreateRequest{Name: "s"}, 201)

	op.expect(http.MethodPost, "/api/v1/system/factory-reset", FactoryResetRequest{Password: opPW, Confirm: "RESET"}, 403)
	if body := admin.expect(http.MethodPost, "/api/v1/system/factory-reset", FactoryResetRequest{Password: adminPW, Confirm: "yes"}, 400); errCode(t, body) != "request.confirm" {
		t.Fatalf("confirm: %s", body)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/system/factory-reset", FactoryResetRequest{Password: "wrong-password-12", Confirm: "RESET"}, 403); errCode(t, body) != "auth.reauth_failed" {
		t.Fatalf("reauth: %s", body)
	}
	if len(env.store.Versions()) != 2 {
		t.Fatal("state changed by rejected reset")
	}
	res := decode[FactoryResetResponse](t, admin.expect(http.MethodPost, "/api/v1/system/factory-reset", FactoryResetRequest{Password: adminPW, Confirm: "RESET", Message: "rma"}, 200))
	if res.Version.N != 1 || res.Version.Kind != configstore.KindReset || res.SecretsDeleted != 2 || res.APIKeysDeleted != 1 || res.SessionsRevoked != 2 || !res.SetupRequired {
		t.Fatalf("reset = %+v", res)
	}
	// Everyone is logged out, setup is required again, history and snapshots are gone.
	admin.expect(http.MethodGet, "/api/v1/auth/session", nil, 401)
	st := decode[SetupStatus](t, env.anon().expect(http.MethodGet, "/api/v1/auth/setup", nil, 200))
	if !st.Required {
		t.Fatal("setup not required after reset")
	}
	if len(env.store.Versions()) != 1 || len(env.store.Snapshots()) != 0 || len(env.keys.List()) != 0 {
		t.Fatal("reset left state behind")
	}
	// Audit survives and records the reset.
	entries, _ := env.audit.Tail(5, 0)
	found := false
	for _, e := range entries {
		if e.Action == "system.factory_reset" && e.Actor.Name == "admin" && bytes.Contains(e.Detail, []byte(`"secrets_deleted":2`)) {
			found = true
		}
	}
	if !found {
		t.Fatalf("reset not audited: %+v", entries)
	}
}
