package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/openapi"
)

func TestOpenAPIDocument(t *testing.T) {
	doc, err := New(Options{Version: "test"}).OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	if err := openapi.CheckRefs(doc); err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("../../../api/openapi/central.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(committed) != string(doc) {
		t.Fatal("api/openapi/central.v1.json is stale; run `go run ./central/cmd/gencore-central openapi > api/openapi/central.v1.json`")
	}
}

func TestMissingTokenNeedsNoDatabase(t *testing.T) {
	srv := New(Options{Logger: slog.New(slog.DiscardHandler), Version: "test"})
	for _, path := range []string{"/api/v1/devices", "/api/v1/tokens", "/api/v1/audit"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"auth.missing"`) || rec.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/nope", nil))
	if rec.Code != 404 {
		t.Fatalf("unknown route: %d", rec.Code)
	}
}

type client struct {
	t   *testing.T
	url string
}

func (c client) do(token, method, path, body string) (int, map[string]any, []any) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.url+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var obj map[string]any
	var arr []any
	if len(b) > 0 && b[0] == '[' {
		_ = json.Unmarshal(b, &arr)
	} else {
		_ = json.Unmarshal(b, &obj)
	}
	return resp.StatusCode, obj, arr
}

func TestAPIIntegration(t *testing.T) {
	pool := pgtest.Migrated(t)
	st := store.New(pool)
	_, admin, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	_, operator, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	_, auditor, _ := st.CreateToken(provCtx, "aud", "auditor", "test", 0)
	ts := httptest.NewServer(New(Options{Backend: st, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer ts.Close()
	c := client{t, ts.URL}

	if code, body, _ := c.do("", "GET", "/readyz", ""); code != 200 || body["status"] != "ready" {
		t.Fatalf("readyz: %d %v", code, body)
	}
	// Authorisation matrix: auditor reads, operator writes inventory, admin manages tokens.
	matrix := []struct {
		token, method, path, body string
		want                      int
	}{
		{auditor, "GET", "/api/v1/devices", "", 200},
		{auditor, "POST", "/api/v1/groups", `{"name":"x"}`, 403},
		{operator, "GET", "/api/v1/tokens", "", 403},
		{auditor, "GET", "/api/v1/audit", "", 200},
		{"gct_" + strings.Repeat("0", 64), "GET", "/api/v1/devices", "", 401},
		{admin, "GET", "/api/v1/tokens", "", 200},
	}
	for _, m := range matrix {
		if code, body, _ := c.do(m.token, m.method, m.path, m.body); code != m.want {
			t.Errorf("%s %s: %d want %d (%v)", m.method, m.path, code, m.want, body)
		}
	}

	code, g, _ := c.do(operator, "POST", "/api/v1/groups", `{"name":"branches","description":"all branches"}`)
	if code != 201 {
		t.Fatalf("create group: %d %v", code, g)
	}
	if code, body, _ := c.do(operator, "POST", "/api/v1/groups", `{"name":"branches"}`); code != 409 || body["code"] != "resource.conflict" {
		t.Fatalf("duplicate group: %d %v", code, body)
	}
	if code, body, _ := c.do(operator, "POST", "/api/v1/groups", `{"name":"x","extra":1}`); code != 400 {
		t.Fatalf("unknown field: %d %v", code, body)
	}
	dev := `{"id":"6f1c2a3e-1b2c-4d5e-8f90-123456789abc","name":"bo-fw-1","group_id":"` + g["id"].(string) + `","labels":{"site":"lhr"}}`
	if code, body, _ := c.do(operator, "POST", "/api/v1/devices", dev); code != 201 || body["status"] != "pending" {
		t.Fatalf("create device: %d %v", code, body)
	}
	if code, _, list := c.do(auditor, "GET", "/api/v1/devices?label=site%3Dlhr", ""); code != 200 || len(list) != 1 {
		t.Fatalf("list by label: %d %v", code, list)
	}
	if code, body, _ := c.do(operator, "PATCH", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-123456789abc", `{"status":"disabled","group_id":""}`); code != 200 || body["status"] != "disabled" || body["group_id"] != nil {
		t.Fatalf("patch: %d %v", code, body)
	}
	if code, _, _ := c.do(auditor, "GET", "/api/v1/devices/not-a-uuid", ""); code != 400 {
		t.Fatalf("bad id: %d", code)
	}
	if code, _, _ := c.do(operator, "DELETE", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-123456789abc", ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _, _ := c.do(auditor, "GET", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-123456789abc", ""); code != 404 {
		t.Fatalf("get deleted: %d", code)
	}

	code, tok, _ := c.do(admin, "POST", "/api/v1/tokens", `{"name":"ci","role":"auditor","ttl_hours":1}`)
	if code != 201 || !strings.HasPrefix(tok["secret"].(string), "gct_") {
		t.Fatalf("create token: %d %v", code, tok)
	}
	if code, _, _ := c.do(tok["secret"].(string), "GET", "/api/v1/devices", ""); code != 200 {
		t.Fatalf("new token: %d", code)
	}
	if code, _, _ := c.do(admin, "DELETE", "/api/v1/tokens/"+tok["id"].(string), ""); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _, _ := c.do(tok["secret"].(string), "GET", "/api/v1/devices", ""); code != 401 {
		t.Fatalf("revoked token: %d", code)
	}

	// Mutations and denials were audited, and the chain verifies.
	// Requests in the default tenant are in its chain; a request with an unknown token has no
	// tenant and is in the provider's chain (ADR-0136 §8).
	actions := map[string]int{}
	for _, path := range []string{"/api/v1/audit?limit=1000", "/api/v1/provider/audit?limit=1000"} {
		_, page, _ := c.do(auditor, "GET", path, "")
		for _, e := range page["entries"].([]any) {
			m := e.(map[string]any)
			actions[m["action"].(string)+"/"+m["result"].(string)]++
		}
	}
	for _, want := range []string{"groups.create/success", "groups.create/denied", "groups.create/failure", "devices.delete/success", "tokens.list/denied", "tokens.revoke/success", "devices.list/denied"} {
		if actions[want] == 0 {
			t.Errorf("audit lacks %s (have %v)", want, actions)
		}
	}
	if _, v, _ := c.do(auditor, "GET", "/api/v1/audit/verify", ""); v["valid"] != true {
		t.Fatalf("verify: %v", v)
	}
}

func TestDeviceListenerWithoutDatabase(t *testing.T) {
	srv := New(Options{Logger: slog.New(slog.DiscardHandler), Version: "test"})
	rec := httptest.NewRecorder()
	srv.DeviceHandler().ServeHTTP(rec, httptest.NewRequest("POST", "/enroll/v1/enroll", strings.NewReader(`{}`)))
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "ca.unavailable") {
		t.Fatalf("enrol without CA: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	srv.DeviceHandler().ServeHTTP(rec, httptest.NewRequest("POST", "/device/v1/heartbeat", strings.NewReader(`{}`)))
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "auth.device_cert") {
		t.Fatalf("heartbeat without client cert: %d %s", rec.Code, rec.Body)
	}
	// Operator routes are not served on the device listener and vice versa.
	rec = httptest.NewRecorder()
	srv.DeviceHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/devices", nil))
	if rec.Code != 404 {
		t.Fatalf("operator route on device listener: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/enroll/v1/enroll", nil))
	if rec.Code != 404 {
		t.Fatalf("device route on operator API: %d", rec.Code)
	}
}

func TestServesCentralUI(t *testing.T) {
	ui := fstest.MapFS{
		"central.html":        {Data: []byte("<html>central</html>")},
		"index.html":          {Data: []byte("<html>appliance</html>")},
		"assets/central-1.js": {Data: []byte("js")},
	}
	srv := New(Options{Logger: slog.New(slog.DiscardHandler), Version: "test", UI: ui})
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	for _, p := range []string{"/", "/devices/abc", "/index.html"} {
		if rec := get(p); rec.Code != 200 || !strings.Contains(rec.Body.String(), "central") || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("%s: %d %q", p, rec.Code, rec.Body)
		}
	}
	if rec := get("/assets/central-1.js"); rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", rec.Code, rec.Header())
	}
	if rec := get("/assets/missing.js"); rec.Code != 404 {
		t.Fatalf("missing asset: %d", rec.Code)
	}
	if rec := get("/api/v1/nope"); rec.Code != 404 || !strings.Contains(rec.Body.String(), "request.not_found") {
		t.Fatalf("unknown API path: %d %s", rec.Code, rec.Body)
	}
	if rec := get("/healthz"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("healthz with UI: %d", rec.Code)
	}
}

// provCtx scopes test set-up to the provider: tokens and users created with it are provider ones
// (as every token and user was before multi-tenancy).
var provCtx = tenancy.AllTenants(context.Background())
