package integration

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
)

// A Central secret referenced by a template reaches the device before the configuration that
// uses it, a rotation re-applies the running configuration, the value never appears in
// Central's API, and a secret in use cannot be deleted (CEN-04, ADR-0106).
func TestSecretDistributionEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	keyFile := filepath.Join(tmp, "secrets.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("cd", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, devAddr, caFP := startCentral(t, "GENCORE_CENTRAL_SECRETS_KEY_FILE="+keyFile, "GENCORE_CENTRAL_HEARTBEAT_INTERVAL=15s")
	ctx := context.Background()
	quiet := slog.New(slog.DiscardHandler)

	var tok struct{ Secret string }
	c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"auto","ttl_hours":1,"auto_approve":true}`, &tok)
	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-0000000000bb"
	if err := central.Enroll(ctx, central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP, DeviceID: deviceID, Name: "edge-2", Logger: quiet}); err != nil {
		t.Fatal(err)
	}
	store, err := configstore.Open(configstore.Options{Dir: t.TempDir(), Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sec, err := secrets.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cl, err := central.Open(dataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	cl.SetApplier(storeApplier{store})
	cl.SetSecrets(sec)
	beat := func() enroll.HeartbeatReply {
		t.Helper()
		reply, err := cl.Heartbeat(ctx, enroll.Heartbeat{AgentVersion: "e2e", Healthy: true, RunningHash: storeApplier{store}.RunningContentHash(), AppliedVersion: cl.AppliedVersion()})
		if err != nil {
			t.Fatal(err)
		}
		if err := cl.Sync(ctx, reply); err != nil {
			t.Fatalf("sync: %v", err)
		}
		return reply
	}

	// Bad names and password hashes are refused; a good one is stored, write-only.
	if code := c.call(t, "PUT", "/api/v1/secrets/bad%20name", `{"value":"x"}`, nil); code != 400 {
		t.Fatalf("bad name: %d", code)
	}
	if code := c.call(t, "PUT", "/api/v1/secrets/hash", `{"value":"$argon2id$v=19$x"}`, nil); code != 422 {
		t.Fatalf("password hash: %d", code)
	}
	if code := c.call(t, "PUT", "/api/v1/secrets/vpn-alice", `{"value":"first-Value-1","description":"alice's VPN password"}`, nil); code != 200 {
		t.Fatalf("put: %d", code)
	}
	var list []map[string]any
	c.call(t, "GET", "/api/v1/secrets", "", &list)
	raw, _ := json.Marshal(list)
	if len(list) != 1 || list[0]["name"] != "vpn-alice" || list[0]["devices"] != float64(0) || strings.Contains(string(raw), "first-Value-1") {
		t.Fatalf("list: %s", raw)
	}

	// A template referencing it; deploy. The first heartbeat stores the secret, then commits.
	b, _ := json.Marshal(appconfig.Factory())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["identity"] = map[string]any{"users": []any{
		map[string]any{"name": "alice", "password": "secret://vpn-alice"},
		map[string]any{"name": "bob", "password": "secret://local-bob"}, // the appliance's own
	}}
	doc, _ := json.Marshal(m)
	var tpl struct{ ID string }
	if code := c.call(t, "POST", "/api/v1/templates", `{"name":"edge","document":`+string(doc)+`}`, &tpl); code != 201 {
		t.Fatalf("template: %d", code)
	}
	c.call(t, "PUT", "/api/v1/devices/"+deviceID+"/config", `{"template_id":"`+tpl.ID+`","package_id":null,"variables":{}}`, nil)
	if code := c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/deploy", `{"message":"users"}`, nil); code != 201 {
		t.Fatalf("deploy: %d", code)
	}
	r := beat()
	if r.SecretsHash == "" || store.PendingVersion() == 0 {
		t.Fatalf("first heartbeat: reply %+v pending %d", r, store.PendingVersion())
	}
	if v, err := sec.Get("vpn-alice"); err != nil || v != "first-Value-1" {
		t.Fatalf("secret on the device: %q %v", v, err)
	}
	if sec.Exists("local-bob") {
		t.Fatal("a name Central does not hold must not be created")
	}
	beat()
	if cl.AppliedVersion() != 1 {
		t.Fatalf("not applied: %d", cl.AppliedVersion())
	}
	_, before := store.Running()
	// Nothing changed: no fetch, no commit.
	beat()
	if _, v := store.Running(); v.N != before.N {
		t.Fatalf("an unchanged secret re-applied the configuration: v%d → v%d", before.N, v.N)
	}

	// In use: cannot be deleted; the list counts the device.
	if code := c.call(t, "DELETE", "/api/v1/secrets/vpn-alice", "", nil); code != 409 {
		t.Fatalf("delete in use: %d", code)
	}
	c.call(t, "GET", "/api/v1/secrets", "", &list)
	if list[0]["devices"] != float64(1) {
		t.Fatalf("devices: %v", list[0])
	}

	// Rotation: the next heartbeat writes the value and re-applies provisionally; the one after
	// confirms.
	if code := c.call(t, "PUT", "/api/v1/secrets/vpn-alice", `{"value":"second-Value-2"}`, nil); code != 200 {
		t.Fatalf("rotate: %d", code)
	}
	if r2 := beat(); r2.SecretsHash == r.SecretsHash || store.PendingVersion() == 0 {
		t.Fatalf("rotation: hash %s pending %d", r2.SecretsHash, store.PendingVersion())
	}
	if v, _ := sec.Get("vpn-alice"); v != "second-Value-2" {
		t.Fatalf("rotated value: %q", v)
	}
	beat()
	running, after := store.Running()
	if store.PendingVersion() != 0 || after.N != before.N+1 || !strings.Contains(after.Message, "secrets changed") || running.Identity.Users[0].Password != "secret://vpn-alice" {
		t.Fatalf("after rotation: pending %d running v%d (%q)", store.PendingVersion(), after.N, after.Message)
	}
	var dev map[string]any
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if st := dev["config"].(map[string]any); st["status"] != "applied" || st["drift"] != false {
		t.Fatalf("central view: %v", st)
	}

	// Once no configuration references it, it can be deleted.
	delete(m, "identity")
	doc, _ = json.Marshal(m)
	c.call(t, "PUT", "/api/v1/templates/"+tpl.ID, `{"name":"edge","document":`+string(doc)+`}`, nil)
	c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/deploy", `{"message":"no users"}`, nil)
	if code := c.call(t, "DELETE", "/api/v1/secrets/vpn-alice", "", nil); code != 204 {
		t.Fatalf("delete unused: %d", code)
	}
}
