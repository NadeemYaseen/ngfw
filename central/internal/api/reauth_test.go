package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/oidctest"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/authn"
)

// Step-up re-authentication (ADR-0159) for a local user and an API token.
func TestStepUpLocal(t *testing.T) {
	pool := pgtest.Migrated(t)
	st := store.New(pool)
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test"})
	srv.limiter.burst = 1000
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = orig })
	ctx := context.Background()
	h, _ := authn.HashPassword("correct horse battery staple")
	if _, err := st.CreateUser(provCtx, "root", "", "", h, "test", []store.Binding{{Role: "admin"}}); err != nil {
		t.Fatal(err)
	}
	age := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE sessions SET authenticated_at = now() - interval '10 minutes'`); err != nil {
			t.Fatal(err)
		}
	}

	b := newBrowser(t, ts.URL)
	if code, _ := b.login("root", "correct horse battery staple", ""); code != 200 {
		t.Fatal("login")
	}
	// A fresh sign-in counts.
	if code, out, _ := b.csrfDo("POST", "/api/v1/tokens", `{"name":"t1","role":"auditor"}`); code != 201 {
		t.Fatalf("token right after sign-in: %d %v", code, out)
	}
	age()
	code, out, _ := b.csrfDo("POST", "/api/v1/tokens", `{"name":"t2","role":"auditor"}`)
	if code != 403 || out["code"] != "auth.reauth_required" {
		t.Fatalf("token on an old session: %d %v", code, out)
	}
	if m, _ := out["reauth_methods"].([]any); len(m) != 1 || m[0] != "password" {
		t.Fatalf("methods: %v", out["reauth_methods"])
	}
	// Reading stays open; only the sensitive change asks.
	if code, _, _ := b.do("GET", "/api/v1/tokens", "", nil); code != 200 {
		t.Fatalf("list tokens on an old session: %d", code)
	}
	if code, out, _ := b.csrfDo("POST", "/api/v1/auth/reauth", `{"password":"wrong"}`); code != 401 {
		t.Fatalf("wrong password: %d %v", code, out)
	}
	if code, out, _ := b.csrfDo("POST", "/api/v1/auth/reauth", `{"password":"correct horse battery staple"}`); code != 200 || out["valid_for"] != float64(300) {
		t.Fatalf("reauth: %d %v", code, out)
	}
	if code, out, _ := b.csrfDo("POST", "/api/v1/tokens", `{"name":"t2","role":"auditor"}`); code != 201 {
		t.Fatalf("token after reauth: %d %v", code, out)
	}
	// Without the CSRF header a re-authentication is refused like any cookie change.
	if code, _, _ := b.do("POST", "/api/v1/auth/reauth", `{"password":"correct horse battery staple"}`, nil); code != 403 {
		t.Fatalf("reauth without CSRF: %d", code)
	}
	// An identity-provider re-authentication is for SSO accounts.
	if code, out, _ := b.do("GET", "/api/v1/auth/reauth/sso", "", nil); code != 409 || out["code"] != "auth.reauth_local" {
		t.Fatalf("sso reauth for a local user: %d %v", code, out)
	}

	// API tokens are not sessions: not asked.
	_, tok, _ := st.CreateToken(provCtx, "automation", "admin", "test", 0)
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/tokens", strings.NewReader(`{"name":"t3","role":"auditor"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("token by API token: %d", resp.StatusCode)
	}
	// The contract says which operations ask.
	doc, err := srv.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Paths map[string]map[string]struct {
			Description string `json:"description"`
		} `json:"paths"`
	}
	_ = json.Unmarshal(doc, &d)
	if !strings.Contains(d.Paths["/api/v1/tokens"]["post"].Description, "auth.reauth_required") ||
		!strings.Contains(d.Paths["/api/v1/oidc-providers/{id}"]["delete"].Description, "auth.reauth_required") {
		t.Fatal("step-up not in the OpenAPI descriptions")
	}
}

// An SSO session counts from the provider's authentication time; the step-up is a forced
// sign-in there.
func TestStepUpOIDC(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	idp := oidctest.New("central", "s3cret")
	defer idp.Close()
	var h http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	ts.StartTLS()
	defer ts.Close()
	h = New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: ts.URL})
	_, adminTok, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/oidc-providers", strings.NewReader(`{"name":"IdP","issuer":"`+idp.URL+
		`","client_id":"central","client_secret":"s3cret","mappings":[{"claim":"ngfw-admins","role":"admin","group_id":null}]}`))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var prov map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&prov)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("provider by API token (no step-up): %d %v", resp.StatusCode, prov)
	}
	pid := prov["id"].(string)

	jar, _ := cookiejar.New(nil)
	alice := &http.Client{Jar: jar, Transport: ts.Client().Transport}
	get := func(path string) (int, map[string]any) {
		resp, err := alice.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	post := func(path, body string) (int, map[string]any) {
		u, _ := url.Parse(ts.URL)
		csrf := ""
		for _, c := range jar.Cookies(u) {
			if c.Name == CSRFCookie {
				csrf = c.Value
			}
		}
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(body))
		req.Header.Set(CSRFHeader, csrf)
		resp, err := alice.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}

	// The provider's session is an hour old: Central's new session is not a fresh sign-in.
	idp.SetUser(oidctest.User{Subject: "sub-alice", Username: "alice", Groups: []string{"ngfw-admins"}, AuthTime: time.Now().Add(-time.Hour)})
	if code, me := get("/api/v1/auth/oidc/" + pid + "/start?return_to=" + url.QueryEscape("/api/v1/auth/me")); code != 200 || me["name"] != "alice" {
		t.Fatalf("sign-in: %d %v", code, me)
	}
	code, out := post("/api/v1/tokens", `{"name":"a1","role":"auditor"}`)
	if code != 403 || out["code"] != "auth.reauth_required" {
		t.Fatalf("token on a silent SSO session: %d %v", code, out)
	}
	if m, _ := out["reauth_methods"].([]any); len(m) != 1 || m[0] != "sso" {
		t.Fatalf("methods: %v", out["reauth_methods"])
	}
	if code, out := post("/api/v1/auth/reauth", `{"password":"x"}`); code != 409 || out["code"] != "auth.reauth_sso" {
		t.Fatalf("password reauth for an SSO user: %d %v", code, out)
	}
	// The step-up: a forced sign-in at the provider, back to return_to with a fresh session.
	if code, me := get("/api/v1/auth/reauth/sso?return_to=" + url.QueryEscape("/api/v1/auth/me")); code != 200 || me["name"] != "alice" {
		t.Fatalf("sso reauth: %d %v", code, me)
	}
	if idp.ForcedLogins != 1 {
		t.Fatalf("forced logins at the provider: %d", idp.ForcedLogins)
	}
	if code, out := post("/api/v1/tokens", `{"name":"a1","role":"auditor"}`); code != 201 {
		t.Fatalf("token after the forced sign-in: %d %v", code, out)
	}

	// A provider that does not say when it authenticated: not fresh either.
	idp.SetUser(oidctest.User{Subject: "sub-alice", Username: "alice", Groups: []string{"ngfw-admins"}})
	jar2, _ := cookiejar.New(nil)
	alice.Jar, jar = jar2, jar2
	if code, _ := get("/api/v1/auth/oidc/" + pid + "/start"); code != 200 && code != 404 {
		t.Fatalf("sign-in without auth_time: %d", code)
	}
	if code, out := post("/api/v1/tokens", `{"name":"a2","role":"auditor"}`); code != 403 || out["code"] != "auth.reauth_required" {
		t.Fatalf("token without auth_time: %d %v", code, out)
	}
}

func TestIdPAuthTime(t *testing.T) {
	if got := idpAuthTime(float64(1700000000)); !got.Equal(time.Unix(1700000000, 0)) {
		t.Fatal(got)
	}
	for _, v := range []any{nil, "1700000000", float64(0), float64(-5)} {
		if got := idpAuthTime(v); time.Since(got) < 24*time.Hour {
			t.Fatalf("%v: %v counts as recent", v, got)
		}
	}
}
