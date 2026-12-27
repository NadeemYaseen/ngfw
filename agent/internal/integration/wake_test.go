package integration

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
)

// A deploy reaches a device within seconds although its heartbeat interval is ten minutes:
// Central wakes the device's long-poll, the device heartbeats, fetches, commits and confirms
// (AGT-07, ADR-0157).
func TestDeviceWakeEndToEnd(t *testing.T) {
	c, devAddr, caFP := startCentral(t, "GENCORE_CENTRAL_HEARTBEAT_INTERVAL=10m")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	quiet := slog.New(slog.DiscardHandler)

	var tok struct{ Secret string }
	c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"auto","ttl_hours":1,"auto_approve":true}`, &tok)
	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-0000000000ab"
	if err := central.Enroll(ctx, central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP, DeviceID: deviceID, Name: "edge-w", Logger: quiet}); err != nil {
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
	beats := make(chan struct{}, 16)
	done := make(chan error, 1)
	go func() {
		done <- cl.Run(ctx, func(context.Context) enroll.Heartbeat {
			select {
			case beats <- struct{}{}:
			default:
			}
			return enroll.Heartbeat{AgentVersion: "e2e", Healthy: true}
		})
	}()
	select {
	case <-beats:
	case <-time.After(10 * time.Second):
		t.Fatal("no first heartbeat")
	}
	// Let the first heartbeat finish and the wait reach Central.
	time.Sleep(2 * time.Second)

	b, _ := json.Marshal(appconfig.Factory())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["system"].(map[string]any)["hostname"] = "${device.name}"
	doc, _ := json.Marshal(m)
	var tpl struct{ ID string }
	if code := c.call(t, "POST", "/api/v1/templates", `{"name":"edge","document":`+string(doc)+`}`, &tpl); code != 201 {
		t.Fatalf("template: %d", code)
	}
	c.call(t, "PUT", "/api/v1/devices/"+deviceID+"/config", `{"template_id":"`+tpl.ID+`","package_id":null,"variables":{}}`, nil)
	start := time.Now()
	if code := c.call(t, "POST", "/api/v1/devices/"+deviceID+"/config/deploy", `{"message":"wake"}`, nil); code != 201 {
		t.Fatalf("deploy: %d", code)
	}
	// Commit within about a second of the wake, confirm about ten seconds later.
	for {
		var dev map[string]any
		c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
		if st := dev["config"].(map[string]any); st["status"] == "applied" && st["applied_version"] == float64(1) {
			break
		}
		if time.Since(start) > 30*time.Second {
			t.Fatalf("deploy not applied within 30 s with a 10-minute heartbeat interval: %v", dev["config"])
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("deploy applied and confirmed %s after it was made", time.Since(start).Round(100*time.Millisecond))
	if running, _ := store.Running(); running.System.Hostname != "edge-w" {
		t.Fatalf("running hostname %q", running.System.Hostname)
	}
	// Nothing new: a wait with the current state is held to its timeout.
	t0 := time.Now()
	if woken, err := cl.Wait(ctx, 2); err != nil || woken || time.Since(t0) < 1900*time.Millisecond {
		t.Fatalf("idle wait: woken %v err %v after %s", woken, err, time.Since(t0))
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
