package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/reporting"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/chtest"
)

// TestReportTemplatesAPI covers validation, roles, schedule restarts and (with GENCORE_CH_URL,
// whose gencore database must exist) downloading a report.
func TestReportTemplatesAPI(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	svc := &reporting.Service{St: st}
	if u := os.Getenv("GENCORE_CH_URL"); u != "" {
		chtest.Lock(t, u) // reads gencore, which other packages' tests recreate
		svc.CH = &reporting.ClickHouse{URL: u}
	}
	ts := httptest.NewServer(New(Options{Backend: st, Reports: svc, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer ts.Close()
	_, admin, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	_, op, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	_, aud, _ := st.CreateToken(provCtx, "aud", "auditor", "test", 0)
	call := func(token, method, path, body string) (int, map[string]any, http.Header, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return resp.StatusCode, out, resp.Header, b
	}
	code, mail, _, _ := call(admin, "POST", "/api/v1/alert-channels", `{"name":"mail","kind":"email","config":{"host":"mail.example.com","port":587,"from":"c@example.com","to":["ops@example.com"]}}`)
	if code != 201 {
		t.Fatalf("email channel: %d %v", code, mail)
	}
	_, hook, _, _ := call(admin, "POST", "/api/v1/alert-channels", `{"name":"hook","kind":"webhook","config":{"url":"https://hooks.example.com/a"}}`)
	g, _ := st.CreateGroup(ctx, "east", "")
	dev := "6f1c2a3e-1b2c-4d5e-8f90-0000000000aa"
	if _, err := st.CreateDevice(ctx, store.DeviceInput{ID: dev, Name: "edge-a"}); err != nil {
		t.Fatal(err)
	}
	active := "active"
	_, _ = st.UpdateDevice(ctx, dev, store.DevicePatch{Status: &active})

	for body, why := range map[string]string{
		`{"name":"bad name"}`:                    "name",
		`{"name":"r","sections":["nope"]}`:       "section",
		`{"name":"r","clients":["10.0.0.0/33"]}`: "client",
		`{"name":"r","timezone":"Mars/Base"}`:    "time zone",
		`{"name":"r","schedule":"weekly"}`:       "schedule without channel",
		`{"name":"r","schedule":"weekly","channel_ids":["` + hook["id"].(string) + `"]}`: "webhook channel",
		`{"name":"r","group_id":"` + g.ID + `","device_ids":["` + dev + `"]}`:            "device outside the group",
		`{"name":"r","title":"a\nb"}`: "multi-line title",
	} {
		if code, out, _, _ := call(op, "POST", "/api/v1/report-templates", body); code != 422 {
			t.Errorf("%s: %d %v", why, code, out)
		}
	}
	if code, _, _, _ := call(aud, "POST", "/api/v1/report-templates", `{"name":"r"}`); code != 403 {
		t.Errorf("auditor creating: %d", code)
	}
	code, tpl, _, _ := call(op, "POST", "/api/v1/report-templates", `{"name":"weekly","title":"Weekly","schedule":"weekly","timezone":"Asia/Karachi","channel_ids":["`+mail["id"].(string)+`"]}`)
	if code != 201 || tpl["top"] != float64(10) || tpl["last_period"] == "" {
		t.Fatalf("create: %d %v", code, tpl)
	}
	id := tpl["id"].(string)
	if code, _, _, _ := call(op, "POST", "/api/v1/report-templates", `{"name":"weekly"}`); code != 409 {
		t.Errorf("duplicate name: %d", code)
	}
	// Changing to daily restarts the schedule at the latest complete day.
	code, upd, _, _ := call(op, "PUT", "/api/v1/report-templates/"+id, `{"name":"weekly","schedule":"daily","timezone":"Asia/Karachi","channel_ids":["`+mail["id"].(string)+`"]}`)
	if code != 200 || len(upd["last_period"].(string)) != len("2026-12-23") {
		t.Errorf("reschedule: %d %v", code, upd)
	}
	if code, list, _, b := call(aud, "GET", "/api/v1/report-templates", ""); code != 200 || !bytes.Contains(b, []byte(`"name":"weekly"`)) {
		t.Errorf("list: %d %v", code, list)
	}

	if svc.CH == nil {
		if code, _, _, _ := call(aud, "POST", "/api/v1/report-templates/"+id+"/run", `{}`); code != 503 {
			t.Errorf("run without ClickHouse: %d", code)
		}
	} else {
		code, _, h, b := call(aud, "POST", "/api/v1/report-templates/"+id+"/run", `{"period":"weekly"}`)
		if code != 200 || h.Get("Content-Type") != "application/pdf" || !bytes.HasPrefix(b, []byte("%PDF")) {
			t.Errorf("run: %d %s %q", code, h.Get("Content-Type"), b[:min(len(b), 80)])
		}
		code, _, h, b = call(aud, "POST", "/api/v1/reports/run", `{"template":{"name":"x","device_ids":["`+dev+`"],"sections":["appliances"]},"format":"csv","date":"2026-12-01"}`)
		if code != 200 || h.Get("Content-Type") != "application/zip" || !bytes.HasPrefix(b, []byte("PK")) || !strings.Contains(h.Get("Content-Disposition"), "x-") {
			t.Errorf("preview: %d %s %s", code, h.Get("Content-Type"), h.Get("Content-Disposition"))
		}
		if code, out, _, _ := call(aud, "POST", "/api/v1/reports/run", `{"template":{"name":"x","group_id":"`+g.ID+`"}}`); code != 409 {
			t.Errorf("empty group: %d %v", code, out)
		}
	}
	if code, _, _, _ := call(aud, "POST", "/api/v1/report-templates/"+id+"/send", ""); code != 403 {
		t.Errorf("auditor sending: %d", code)
	}
	if code, _, _, _ := call(op, "DELETE", "/api/v1/report-templates/"+id, ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _, _, _ := call(aud, "GET", "/api/v1/report-templates/"+id, ""); code != 404 {
		t.Errorf("deleted template: %d", code)
	}
}
