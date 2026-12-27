package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// factoryTemplate is the appliance factory document with a hostname placeholder.
func factoryTemplate(t *testing.T) string {
	b, _ := json.Marshal(appconfig.Factory())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["system"].(map[string]any)["hostname"] = "${device.name}"
	m["system"].(map[string]any)["timezone"] = "${tz}"
	out, _ := json.Marshal(m)
	return string(out)
}

func TestConfigIntegration(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	ts := httptest.NewServer(New(Options{Backend: st, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer ts.Close()
	_, op, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	emea, _ := st.CreateGroup(ctx, "emea", "")
	apac, _ := st.CreateGroup(ctx, "apac", "")
	devA := "6f1c2a3e-1b2c-4d5e-8f90-00000000000a"
	devB := "6f1c2a3e-1b2c-4d5e-8f90-00000000000b"
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: devA, Name: "fw-a", GroupID: &emea.ID})
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: devB, Name: "fw-b", GroupID: &emea.ID})
	devC := "6f1c2a3e-1b2c-4d5e-8f90-00000000000c"
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: devC, Name: "fw-c", GroupID: &apac.ID})

	call := func(token, method, path, body string, out any) int {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if out != nil {
			_ = json.Unmarshal(b, out)
		}
		return resp.StatusCode
	}

	var tpl map[string]any
	if code := call(op, "POST", "/api/v1/templates", `{"name":"branch","document":`+factoryTemplate(t)+`,"defaults":{"tz":"UTC"}}`, &tpl); code != 201 {
		t.Fatalf("create template: %d %v", code, tpl)
	}
	if code := call(op, "POST", "/api/v1/templates", `{"name":"bad","document":[1]}`, nil); code != 422 {
		t.Fatalf("non-object template: %d", code)
	}
	if code := call(op, "POST", "/api/v1/policy-packages", `{"name":"p","document":{"schema_version":1,"zones":[],"rules":[{"bogus":1}]}}`, nil); code != 422 {
		t.Fatalf("invalid package: %d", code)
	}
	// Before assignment, compiling fails with a clear error.
	var prob map[string]any
	if code := call(op, "POST", "/api/v1/devices/"+devA+"/config/preview", "", &prob); code != 422 || prob["code"] != "config.compile_failed" {
		t.Fatalf("preview without template: %d %v", code, prob)
	}
	tplID := tpl["id"].(string)
	if code := call(op, "PUT", "/api/v1/groups/"+emea.ID+"/config", `{"template_id":"`+tplID+`","package_id":null,"variables":{"tz":"Europe/London"}}`, nil); code != 200 {
		t.Fatalf("assign group: %d", code)
	}
	if code := call(op, "PUT", "/api/v1/devices/"+devB+"/config", `{"template_id":null,"package_id":null,"variables":{"tz":"Europe/Paris"},"overrides":{"system":{"domain":"b.example"}}}`, nil); code != 200 {
		t.Fatalf("device config: %d", code)
	}
	var prev map[string]any
	if code := call(op, "POST", "/api/v1/devices/"+devB+"/config/preview", "", &prev); code != 200 {
		t.Fatalf("preview: %d %v", code, prev)
	}
	doc := prev["document"].(map[string]any)["system"].(map[string]any)
	if doc["hostname"] != "fw-b" || doc["timezone"] != "Europe/Paris" || doc["domain"] != "b.example" {
		t.Fatalf("compiled: %v", doc)
	}

	// Group deploy compiles each device; one version each.
	var results []map[string]any
	if code := call(op, "POST", "/api/v1/groups/"+emea.ID+"/config/deploy", `{"message":"initial"}`, &results); code != 200 || len(results) != 2 {
		t.Fatalf("group deploy: %d %v", code, results)
	}
	for _, r := range results {
		if r["error"] != nil {
			t.Fatalf("deploy result: %v", r)
		}
	}
	var dev map[string]any
	call(op, "GET", "/api/v1/devices/"+devA, "", &dev)
	cfgState := dev["config"].(map[string]any)
	if cfgState["desired_version"] != float64(1) || cfgState["status"] != "pending" {
		t.Fatalf("device config state: %v", cfgState)
	}
	desired, err := st.DesiredConfig(ctx, devA, true)
	if err != nil || desired.Version != 1 {
		t.Fatalf("desired: %+v %v", desired, err)
	}

	// Change a variable, preview shows the diff, deploy creates v2; diff and redeploy (rollback).
	_ = call(op, "PUT", "/api/v1/groups/"+emea.ID+"/config", `{"template_id":"`+tplID+`","package_id":null,"variables":{"tz":"Asia/Karachi"}}`, nil)
	call(op, "POST", "/api/v1/devices/"+devA+"/config/preview", "", &prev)
	if d := prev["diff"].(map[string]any); !strings.Contains(d["unified"].(string), "Asia/Karachi") || d["from"] != float64(1) {
		t.Fatalf("preview diff: %v", d)
	}
	var v2 map[string]any
	if code := call(op, "POST", "/api/v1/devices/"+devA+"/config/deploy", `{"message":"tz"}`, &v2); code != 201 || v2["version"] != float64(2) {
		t.Fatalf("deploy v2: %d %v", code, v2)
	}
	var diff map[string]any
	if code := call(op, "GET", "/api/v1/devices/"+devA+"/config/diff?from=1&to=2", "", &diff); code != 200 || !strings.Contains(string(mustJSON(diff["merge_patch"])), "Asia/Karachi") {
		t.Fatalf("diff: %d %v", code, diff)
	}
	var v3 map[string]any
	if code := call(op, "POST", "/api/v1/devices/"+devA+"/config/versions/1/redeploy", `{"message":"rollback"}`, &v3); code != 201 || v3["redeploy_of"] != float64(1) {
		t.Fatalf("redeploy: %d %v", code, v3)
	}
	var versions []map[string]any
	call(op, "GET", "/api/v1/devices/"+devA+"/config/versions", "", &versions)
	if len(versions) != 3 || versions[0]["content_hash"] != versions[2]["content_hash"] {
		t.Fatalf("versions: %v", versions)
	}

	// Scheduled push: a future version is withheld from the device.
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	call(op, "POST", "/api/v1/devices/"+devA+"/config/deploy", `{"message":"later","not_before":"`+future+`"}`, nil)
	if d, _ := st.DesiredConfig(ctx, devA, false); d.Version != 3 {
		t.Fatalf("scheduled version delivered early: %d", d.Version)
	}

	// Validation errors block a deploy and are returned with JSON pointers.
	bad := `{"template_id":null,"package_id":null,"variables":{},"overrides":{"system":{"admin_users":[]}}}`
	call(op, "PUT", "/api/v1/devices/"+devB+"/config", bad, nil)
	var fail map[string]any
	if code := call(op, "POST", "/api/v1/devices/"+devB+"/config/deploy", `{"message":"x"}`, &fail); code != 422 || fail["code"] != "config.invalid" || len(fail["problems"].([]any)) == 0 {
		t.Fatalf("invalid deploy: %d %v", code, fail)
	}

	// Apply reports drive status and drift.
	hash := desired.ContentHash
	if err := st.RecordApply(ctx, devA, store.ApplyReport{Version: 1, Applied: true, RunningHash: hash}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordApply(ctx, devA, store.ApplyReport{Version: 99, Applied: true}); err != store.ErrStaleReport {
		t.Fatalf("stale report: %v", err)
	}
	call(op, "GET", "/api/v1/devices/"+devA, "", &dev)
	if c := dev["config"].(map[string]any); c["applied_version"] != float64(1) || c["drift"] != false || c["status"] != "pending" {
		t.Fatalf("after apply of an older version: %v", c)
	}

	// Assigned templates cannot be deleted; group-scoped users stay in their groups.
	if code := call(op, "DELETE", "/api/v1/templates/"+tplID, "", &prob); code != 409 {
		t.Fatalf("delete assigned template: %d", code)
	}
	scoped, _ := st.CreateUser(provCtx, "apac-op", "", "", "$argon2id$x", "t", []store.Binding{{Role: "operator", GroupID: &apac.ID}})
	_, sess, _, _ := st.CreateSession(ctx, scoped.ID, false, "", "", time.Time{})
	if code := call(sess, "POST", "/api/v1/devices/"+devA+"/config/deploy", `{"message":"x"}`, nil); code != 404 {
		t.Fatalf("scoped deploy outside group: %d", code)
	}
	if code := call(sess, "PUT", "/api/v1/groups/"+emea.ID+"/config", `{"template_id":null,"package_id":null,"variables":{}}`, nil); code != 404 {
		t.Fatalf("scoped group config outside group: %d", code)
	}
	if code := call(sess, "POST", "/api/v1/templates", `{"name":"x","document":{}}`, nil); code != 403 {
		t.Fatalf("scoped template create: %d", code)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
