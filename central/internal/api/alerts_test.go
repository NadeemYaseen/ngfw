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

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

func TestAlertingAPI(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	ts := httptest.NewServer(New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer ts.Close()
	_, admin, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	_, op, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	call := func(token, method, path, body string) (int, map[string]any) {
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
		return resp.StatusCode, out
	}
	if code, _ := call(op, "POST", "/api/v1/alert-channels", `{"name":"x","kind":"webhook","config":{"url":"https://hooks.example.com/a"}}`); code != 403 {
		t.Fatalf("operator creating a channel: %d", code)
	}
	if code, out := call(admin, "POST", "/api/v1/alert-channels", `{"name":"x","kind":"webhook","config":{"url":"http://hooks.example.com/a"}}`); code != 422 {
		t.Fatalf("plain-http webhook: %d %v", code, out)
	}
	code, ch := call(admin, "POST", "/api/v1/alert-channels", `{"name":"ops","kind":"webhook","config":{"url":"https://hooks.example.com/a"},"secret":"s3cret"}`)
	if code != 201 || ch["has_secret"] != true || ch["secret"] != nil {
		t.Fatalf("create channel: %d %v", code, ch)
	}
	if code, out := call(op, "POST", "/api/v1/alert-rules", `{"name":"r","kind":"device_offline","params":{"minutes":1}}`); code != 422 {
		t.Fatalf("bad params: %d %v", code, out)
	}
	if code, out := call(op, "POST", "/api/v1/alert-rules", `{"name":"r","kind":"device_offline","channel_ids":["6f1c2a3e-1b2c-4d5e-8f90-000000000000"]}`); code != 422 {
		t.Fatalf("unknown channel: %d %v", code, out)
	}
	code, rule := call(op, "POST", "/api/v1/alert-rules", `{"name":"offline","kind":"device_offline","severity":"critical","channel_ids":["`+ch["id"].(string)+`"]}`)
	if code != 201 || rule["params"].(map[string]any)["minutes"] != float64(10) {
		t.Fatalf("create rule with defaults: %d %v", code, rule)
	}
	if code, out := call(admin, "POST", "/api/v1/alert-channels/"+ch["id"].(string)+"/test", ""); code != 503 {
		t.Fatalf("test without engine: %d %v", code, out)
	}
	if code, _ := call(admin, "DELETE", "/api/v1/alert-channels/"+ch["id"].(string), ""); code != 204 {
		t.Fatal("delete channel")
	}
	rules, _ := st.ListRules(ctx)
	if len(rules) != 1 || len(rules[0].ChannelIDs) != 0 {
		t.Fatalf("channel not removed from rule: %+v", rules)
	}
}
