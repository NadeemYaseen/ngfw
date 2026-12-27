package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

// A staged configuration rollout (ADR-0160): stage by stage, gated on the devices' apply
// reports, paused by failures, exclusive with group deploys.
func TestConfigRollout(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	srv := New(Options{Backend: st, Logger: slog.New(slog.DiscardHandler), Version: "test"})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	_, op, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	_, aud, _ := st.CreateToken(provCtx, "aud", "auditor", "test", 0)
	g, _ := st.CreateGroup(ctx, "branches", "")
	active := "active"
	var ids []string
	for i := range 8 {
		id := fmt.Sprintf("6f1c2a3e-1b2c-4d5e-8f90-0000000001%02d", i)
		if _, err := st.CreateDevice(ctx, store.DeviceInput{ID: id, Name: fmt.Sprintf("fw-%d", i), GroupID: &g.ID}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.UpdateDevice(ctx, id, store.DevicePatch{Status: &active}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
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
		t.Fatalf("template: %d %v", code, tpl)
	}
	if code := call(op, "PUT", "/api/v1/groups/"+g.ID+"/config", `{"template_id":"`+tpl["id"].(string)+`","package_id":null,"variables":{}}`, nil); code != 200 {
		t.Fatalf("assign: %d", code)
	}
	base := "/api/v1/groups/" + g.ID + "/config/rollouts"
	if code := call(op, "POST", base, `{"name":"r","message":"m","stages":[{"percent":50}]}`, nil); code != 422 {
		t.Fatalf("stages not ending at 100: %d", code)
	}
	if code := call(aud, "POST", base, `{"name":"r","message":"m","stages":[{"percent":100}]}`, nil); code != 403 {
		t.Fatalf("auditor creates a rollout: %d", code)
	}
	var ro store.ConfigRollout
	if code := call(op, "POST", base, `{"name":"canary","message":"new DNS","stages":[{"percent":50,"soak_minutes":0},{"percent":100}]}`, &ro); code != 201 {
		t.Fatalf("create: %d %v", code, ro)
	}
	first := 0
	for _, id := range ids {
		if release.Bucket(ro.ID, id) < 50 {
			first++
		}
	}
	detail := func() ConfigRolloutDetail {
		t.Helper()
		var d ConfigRolloutDetail
		if code := call(aud, "GET", base+"/"+ro.ID, "", &d); code != 200 {
			t.Fatalf("detail: %d", code)
		}
		return d
	}
	d := detail()
	if d.Summary.Devices != 8 || d.Summary.Deployed != first || d.Summary.InStage != first || len(d.Devices) != first {
		t.Fatalf("first stage: want %d deployed, got %+v", first, d.Summary)
	}
	for _, dev := range d.Devices {
		if dev.Version != 1 || dev.State != store.CRDeployed || dev.Stage != 0 {
			t.Fatalf("device in the first stage: %+v", dev)
		}
	}
	// A group deploy would bypass the stages.
	var prob map[string]any
	if code := call(op, "POST", "/api/v1/groups/"+g.ID+"/config/deploy", `{"message":"all at once"}`, &prob); code != 409 || prob["code"] != "config_rollouts.active" {
		t.Fatalf("group deploy during a rollout: %d %v", code, prob)
	}
	if code := call(op, "POST", base, `{"name":"second","message":"m","stages":[{"percent":100}]}`, &prob); code != 409 {
		t.Fatalf("second active rollout: %d %v", code, prob)
	}
	// Nothing moves while the stage's devices have not reported.
	if err := srv.EvaluateConfigRollouts(ctx); err != nil {
		t.Fatal(err)
	}
	if first > 0 {
		if r := detail(); r.Stage != 0 || r.Status != store.RolloutRunning {
			t.Fatalf("advanced without reports: %+v", r.ConfigRollout)
		}
	}
	apply := func(devs []store.ConfigRolloutDevice, ok bool) {
		t.Helper()
		for _, dev := range devs {
			if dev.State != store.CRDeployed {
				continue
			}
			if err := st.RecordApply(ctx, dev.DeviceID, store.ApplyReport{Version: dev.Version, Applied: ok, Error: map[bool]string{false: "commit-confirmed rollback"}[ok]}); err != nil {
				t.Fatal(err)
			}
		}
	}
	apply(d.Devices, true)
	if err := srv.EvaluateConfigRollouts(ctx); err != nil {
		t.Fatal(err)
	}
	d = detail()
	if d.Stage != 1 || d.Status != store.RolloutRunning {
		t.Fatalf("second stage: %+v", d.ConfigRollout)
	}
	// The next evaluation deploys the rest.
	if err := srv.EvaluateConfigRollouts(ctx); err != nil {
		t.Fatal(err)
	}
	d = detail()
	if d.Summary.Applied != first || d.Summary.Deployed != 8-first {
		t.Fatalf("second stage deployed: %+v", d.Summary)
	}
	apply(d.Devices, true)
	if err := srv.EvaluateConfigRollouts(ctx); err != nil {
		t.Fatal(err)
	}
	if d = detail(); d.Status != store.RolloutCompleted || d.Summary.Applied != 8 {
		t.Fatalf("completed: %+v %+v", d.ConfigRollout, d.Summary)
	}

	// A rollback on a device pauses the next rollout; the deployed versions stay.
	if code := call(op, "POST", base, `{"name":"risky","message":"m2","stages":[{"percent":100}],"max_failures":0}`, &ro); code != 201 {
		t.Fatalf("create second: %d", code)
	}
	d = detail()
	if d.Summary.Deployed != 8 {
		t.Fatalf("single stage: %+v", d.Summary)
	}
	apply(d.Devices[:1], false)
	if err := srv.EvaluateConfigRollouts(ctx); err != nil {
		t.Fatal(err)
	}
	d = detail()
	if d.Status != store.RolloutPaused || d.Summary.Failed != 1 || !strings.Contains(d.StatusReason, "1 of 1 finished devices failed") {
		t.Fatalf("paused by a failure: %+v %+v", d.ConfigRollout, d.Summary)
	}
	if d.Devices[0].State != store.CRFailed || d.Devices[0].Detail != "commit-confirmed rollback" {
		t.Fatalf("failed device: %+v", d.Devices[0])
	}
	var out store.ConfigRollout
	if code := call(op, "POST", base+"/"+ro.ID+"/resume", "", &out); code != 200 || out.Status != store.RolloutRunning {
		t.Fatalf("resume: %d %+v", code, out)
	}
	if code := call(op, "POST", base+"/"+ro.ID+"/cancel", "", &out); code != 200 || out.Status != store.RolloutCancelled {
		t.Fatalf("cancel: %d %+v", code, out)
	}
	if code := call(op, "POST", base+"/"+ro.ID+"/resume", "", &prob); code != 409 {
		t.Fatalf("resume a cancelled rollout: %d", code)
	}
	// Free again for group deploys.
	if code := call(op, "POST", "/api/v1/groups/"+g.ID+"/config/deploy", `{"message":"after"}`, nil); code != 200 {
		t.Fatalf("group deploy after the rollout: %d", code)
	}
	var list []store.ConfigRollout
	if code := call(aud, "GET", base, "", &list); code != 200 || len(list) != 2 || list[0].Name != "risky" {
		t.Fatalf("list: %d %v", code, list)
	}
	// A rollout of another group is not reachable under this one.
	other, _ := st.CreateGroup(ctx, "other", "")
	if code := call(aud, "GET", "/api/v1/groups/"+other.ID+"/config/rollouts/"+ro.ID, "", nil); code != 404 {
		t.Fatalf("rollout under another group: %d", code)
	}
}

// A device whose configuration does not compile counts as failed, with the reason.
func TestConfigRolloutInvalidDevice(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	srv := New(Options{Backend: st, Logger: slog.New(slog.DiscardHandler), Version: "test"})
	g, _ := st.CreateGroup(ctx, "g", "")
	active := "active"
	id := "6f1c2a3e-1b2c-4d5e-8f90-000000000201"
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: id, Name: "fw", GroupID: &g.ID})
	_, _ = st.UpdateDevice(ctx, id, store.DevicePatch{Status: &active})
	// No template assigned: compiling fails.
	ro, err := st.CreateConfigRollout(ctx, store.ConfigRollout{GroupID: g.ID, Name: "r", Message: "m", Stages: []store.RolloutStage{{Percent: 100}}, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.EvaluateConfigRollouts(ctx); err != nil {
		t.Fatal(err)
	}
	devs, _ := st.ConfigRolloutDevices(ctx, ro.ID)
	if len(devs) != 1 || devs[0].State != store.CRInvalid || devs[0].Detail == "" {
		t.Fatalf("invalid device: %+v", devs)
	}
	if r, _ := st.GetConfigRollout(ctx, ro.ID); r.Status != store.RolloutPaused {
		t.Fatalf("not paused: %+v", r)
	}
}
