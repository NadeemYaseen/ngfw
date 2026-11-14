package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestUIHandlerServesAppWithFallback(t *testing.T) {
	ui := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><div id=root></div>")},
		"assets/app.abc.js": {Data: []byte("console.log(1)")},
	}
	h := uiHandler(ui)
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	for _, p := range []string{"/", "/system/config", "/login", "/deep/client/route"} {
		rec := get(p)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "id=root") {
			t.Fatalf("%s: %d %q", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("%s headers = %v", p, rec.Header())
		}
	}
	rec := get("/assets/app.abc.js")
	if rec.Code != 200 || rec.Body.String() != "console.log(1)" || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST / = %d", rec.Code)
	}
	// Without a UI the root explains itself and other paths are 404.
	rec = httptest.NewRecorder()
	noUIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "/api/v1/openapi.json") {
		t.Fatalf("no-ui root: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	noUIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/system", nil))
	if rec.Code != 404 {
		t.Fatalf("no-ui other path: %d", rec.Code)
	}
}

func TestAPIPathsKeepStrictCSPAndUnknownUIRoutesStayOutOfAPI(t *testing.T) {
	env := newEnv(t, true)
	resp, _ := env.anon().do(http.MethodGet, "/api/v1/auth/setup", nil, nil)
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("api csp = %q", csp)
	}
	resp, body := env.anon().do(http.MethodGet, "/", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "no web UI") {
		t.Fatalf("root without ui: %d %s", resp.StatusCode, body)
	}
}
