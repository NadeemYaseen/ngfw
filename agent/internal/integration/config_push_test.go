package integration

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
)

// storeApplier mirrors gencore-agent's adapter over a real config store.
type storeApplier struct{ s *configstore.Store }

func (a storeApplier) RunningContentHash() string {
	c, _ := a.s.Running()
	h, _ := appconfig.ContentHash(c)
	return h
}

func (a storeApplier) Apply(ctx context.Context, doc *appconfig.Config, author, msg string) (uint64, error) {
	v, err := a.s.CommitDocument(ctx, doc, configstore.CommitOptions{Author: author, Source: "central", Message: msg, ConfirmTimeout: 10 * time.Minute})
	return v.N, err
}

func (a storeApplier) Confirm(n uint64) error { return a.s.ConfirmVersion(n) }

func (a storeApplier) Reapply(ctx context.Context, message string) (uint64, error) {
	doc, _ := a.s.Running()
	v, err := a.s.CommitDocument(ctx, doc, configstore.CommitOptions{Author: "central", Source: "central", Message: message, ConfirmTimeout: 10 * time.Minute})
	return v.N, err
}

// failingApplier rejects every push, as a failed render would.
type failingApplier struct {
	storeApplier
	calls *int
}

func (f failingApplier) Apply(context.Context, *appconfig.Config, string, string) (uint64, error) {
	*f.calls++
	return 0, errors.New("render: strongswan: reload failed")
}

func TestConfigPushEndToEnd(t *testing.T) {
	c, devAddr, caFP := startCentral(t, "GENCORE_CENTRAL_HEARTBEAT_INTERVAL=15s")
	ctx := context.Background()
	quiet := slog.New(slog.DiscardHandler)

	var tok struct{ Secret string }
	c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"auto","ttl_hours":1,"auto_approve":true}`, &tok)
	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-0000000000aa"
	if err := central.Enroll(ctx, central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP, DeviceID: deviceID, Name: "edge-1", Logger: quiet}); err != nil {
		t.Fatal(err)
	}
	store, err := configstore.Open(configstore.Options{Dir: t.TempDir(), Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cl, err := central.Open(dataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	cl.SetApplier(storeApplier{store})
	beat := func() enroll.HeartbeatReply {
		t.Helper()
		a := storeApplier{store}
		reply, err := cl.Heartbeat(ctx, enroll.Heartbeat{AgentVersion: "e2e", Healthy: true, RunningHash: a.RunningContentHash(), AppliedVersion: cl.AppliedVersion(), LocalOverride: cl.Override()})
		if err != nil {
			t.Fatal(err)
		}
		if err := cl.Sync(ctx, reply); err != nil {
			t.Fatalf("sync: %v", err)
		}
		return reply
	}
	if r := beat(); r.DesiredVersion != 0 || r.Interval != 15 {
		t.Fatalf("unmanaged device: desired version or heartbeat interval wrong: %+v", r)
	}

	// Template from the factory document; assign; deploy.
	b, _ := json.Marshal(appconfig.Factory())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	sys := m["system"].(map[string]any)
	sys["hostname"], sys["domain"] = "${device.name}", "${site}.example.com"
	doc, _ := json.Marshal(m)
	var tpl struct{ ID string }
	if code := c.call(t, "POST", "/api/v1/templates", `{"name":"edge","document":`+string(doc)+`,"defaults":{"site":"hq"}}`, &tpl); code != 201 {
		t.Fatalf("template: %d", code)
	}
	c.call(t, "PUT", "/api/v1/devices/"+deviceID+"/config", `{"template_id":"`+tpl.ID+`","package_id":null,"variables":{"site":"lhr"}}`, nil)
	if code := c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/deploy", `{"message":"first push"}`, nil); code != 201 {
		t.Fatalf("deploy: %d", code)
	}

	// Heartbeat 1: fetch and provisional commit. Heartbeat 2: confirm and report.
	if r := beat(); r.DesiredVersion != 1 || store.PendingVersion() == 0 {
		t.Fatalf("after first heartbeat: reply %+v pending %d", r, store.PendingVersion())
	}
	beat()
	if store.PendingVersion() != 0 || cl.AppliedVersion() != 1 {
		t.Fatalf("not confirmed: pending %d applied %d", store.PendingVersion(), cl.AppliedVersion())
	}
	running, v := store.Running()
	if running.System.Hostname != "edge-1" || running.System.Domain != "lhr.example.com" || v.Source != "central" || !strings.HasPrefix(v.Author, "central:") {
		t.Fatalf("running: %+v %+v", running.System, v)
	}
	var dev map[string]any
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if st := dev["config"].(map[string]any); st["status"] != "applied" || st["applied_version"] != float64(1) || st["drift"] != false {
		t.Fatalf("central view: %v", st)
	}

	// A local change on the appliance shows up as drift at the next heartbeat.
	local, _ := store.Running()
	local.System.Timezone = "Asia/Karachi"
	if _, err := store.CommitDocument(ctx, local, configstore.CommitOptions{Author: "admin", Source: "ui"}); err != nil {
		t.Fatal(err)
	}
	beat()
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if st := dev["config"].(map[string]any); st["drift"] != true {
		t.Fatalf("drift not detected: %v", st)
	}

	// Redeploying version 1 restores it and clears the drift.
	c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/versions/1/redeploy", `{"message":"restore"}`, nil)
	beat()
	beat()
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if st := dev["config"].(map[string]any); st["drift"] != false || st["applied_version"] != float64(2) {
		t.Fatalf("after redeploy: %v", st)
	}
	if r, _ := store.Running(); r.System.Timezone == "Asia/Karachi" {
		t.Fatal("local change not reverted by redeploy")
	}

	// Local override (ADR-0023): a new deploy stays pending in Central and nothing changes here.
	if _, err := cl.SetOverride(true, "admin", "change freeze"); err != nil {
		t.Fatal(err)
	}
	before, beforeV := store.Running()
	c.call(t, "PUT", "/api/v1/devices/"+deviceID+"/config", `{"template_id":"`+tpl.ID+`","package_id":null,"variables":{"site":"isb"}}`, nil)
	c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/deploy", `{"message":"during the freeze"}`, nil)
	beat()
	beat()
	if r, v := store.Running(); v.N != beforeV.N || r.System.Domain != before.System.Domain || store.PendingVersion() != 0 {
		t.Fatalf("override did not hold: running v%d (was v%d) domain %s", v.N, beforeV.N, r.System.Domain)
	}
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if st := dev["config"].(map[string]any); st["status"] != "pending" || st["desired_version"] != float64(3) {
		t.Fatalf("central view during override: %v", st)
	}
	lo, ok := dev["local_override"].(map[string]any)
	if !ok || lo["by"] != "admin" || lo["reason"] != "change freeze" {
		t.Fatalf("central does not show the override: %v", dev["local_override"])
	}
	// The override survives an agent restart.
	cl, err = central.Open(dataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	cl.SetApplier(storeApplier{store})
	if cl.Override() == nil {
		t.Fatal("override lost on restart")
	}
	// Off: the next heartbeats apply the pending version, and Central clears the override.
	if _, err := cl.SetOverride(false, "admin", ""); err != nil {
		t.Fatal(err)
	}
	beat()
	beat()
	if r, _ := store.Running(); r.System.Domain != "isb.example.com" || cl.AppliedVersion() != 3 {
		t.Fatalf("after override off: domain %s applied %d", r.System.Domain, cl.AppliedVersion())
	}
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if dev["local_override"] != nil || dev["config"].(map[string]any)["status"] != "applied" {
		t.Fatalf("central after override off: %v %v", dev["local_override"], dev["config"])
	}

	// A push the appliance rejects is reported once and not retried.
	calls := 0
	cl.SetApplier(failingApplier{storeApplier{store}, &calls})
	c.call(t, "PUT", "/api/v1/devices/"+deviceID+"/config", `{"template_id":"`+tpl.ID+`","package_id":null,"variables":{"site":"khi"}}`, nil)
	c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/deploy", `{"message":"will fail"}`, nil)
	beat()
	beat()
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	st := dev["config"].(map[string]any)
	if st["status"] != "failed" || !strings.Contains(st["error"].(string), "reload failed") || calls != 1 {
		t.Fatalf("failed push: %v (applier calls %d)", st, calls)
	}
}
