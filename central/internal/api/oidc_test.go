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

	"github.com/gencore/ngfw/central/internal/oidctest"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

func TestBindingsFromGroups(t *testing.T) {
	g := "g1"
	got := bindingsFromGroups([]store.Mapping{
		{Claim: "ops", Role: "operator", GroupID: &g}, {Claim: "admins", Role: "admin", GroupID: &g},
		{Claim: "read", Role: "auditor"}, {Claim: "other", Role: "admin"},
	}, []string{"ops", "admins", "read"})
	if len(got) != 2 || got[0].Role != "auditor" || got[0].GroupID != nil || got[1].Role != "admin" || *got[1].GroupID != "g1" {
		t.Fatalf("%+v", got)
	}
	for in, want := range map[string]string{"/x?y=1": "/x?y=1", "//evil.example": "/", "https://evil.example": "/", "/\\evil": "/", "": "/"} {
		if localPath(in) != want {
			t.Errorf("localPath(%q) = %q", in, localPath(in))
		}
	}
}

func TestOIDCIntegration(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	idp := oidctest.New("central", "s3cret")
	defer idp.Close()

	var h http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	ts.StartTLS()
	defer ts.Close()
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: ts.URL})
	h = srv

	emea, _ := st.CreateGroup(ctx, "emea", "")
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: "6f1c2a3e-1b2c-4d5e-8f90-00000000000e", Name: "emea-fw", GroupID: &emea.ID})
	_, _ = st.CreateUser(provCtx, "bob", "", "", "$argon2id$x", "test", nil)
	_, adminTok, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)

	api := func(method, path, body string, out any) int {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		resp, err := ts.Client().Do(req)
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
	var prov map[string]any
	body := `{"name":"Test IdP","issuer":"` + idp.URL + `","client_id":"central","client_secret":"s3cret","trust_idp_mfa":true,
		"mappings":[{"claim":"net-admins","role":"operator","group_id":"` + emea.ID + `"},{"claim":"ngfw-admins","role":"admin","group_id":null}]}`
	if code := api("POST", "/api/v1/oidc-providers", body, &prov); code != 201 || prov["has_client_secret"] != true || prov["client_secret"] != nil {
		t.Fatalf("create provider: %d %v", code, prov)
	}
	pid := prov["id"].(string)
	if code := api("POST", "/api/v1/oidc-providers", `{"name":"x","issuer":"http://idp.example.com","client_id":"c"}`, nil); code != 422 {
		t.Fatalf("plain-http issuer accepted: %d", code)
	}

	// newClient follows redirects through Central (TLS) and the IdP (plain HTTP).
	newClient := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Transport: ts.Client().Transport}
	}
	login := func(c *http.Client, returnTo string) (*http.Response, map[string]any) {
		resp, err := c.Get(ts.URL + "/api/v1/auth/oidc/" + pid + "/start?return_to=" + url.QueryEscape(returnTo))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}
	csrfOf := func(c *http.Client) string {
		u, _ := url.Parse(ts.URL)
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == CSRFCookie {
				return ck.Value
			}
		}
		return ""
	}

	var providers []map[string]any
	resp, _ := ts.Client().Get(ts.URL + "/api/v1/auth/oidc/providers")
	_ = json.NewDecoder(resp.Body).Decode(&providers)
	resp.Body.Close()
	if len(providers) != 1 || providers[0]["name"] != "Test IdP" {
		t.Fatalf("public provider list: %v", providers)
	}

	// First login provisions alice with bindings from her groups and lands on return_to.
	idp.SetUser(oidctest.User{Subject: "sub-alice", Username: "Alice", Name: "Alice A", Email: "alice@example.com", Groups: []string{"net-admins"}})
	alice := newClient()
	resp, me := login(alice, "/api/v1/auth/me")
	if resp.StatusCode != 200 || me["name"] != "alice" || me["kind"] != "user" {
		t.Fatalf("oidc login: %d %v", resp.StatusCode, me)
	}
	bs := me["bindings"].([]any)
	if len(bs) != 1 || bs[0].(map[string]any)["role"] != "operator" {
		t.Fatalf("bindings from groups: %v", bs)
	}
	req, _ := http.NewRequest("PATCH", ts.URL+"/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000e", strings.NewReader(`{"labels":{"x":"y"}}`))
	req.Header.Set(CSRFHeader, csrfOf(alice))
	if resp, _ := alice.Do(req); resp.StatusCode != 200 {
		t.Fatalf("change with CSRF cookie value: %d", resp.StatusCode)
	}

	// Leaving the IdP group removes the binding at the next login.
	idp.SetUser(oidctest.User{Subject: "sub-alice", Username: "alice"})
	_, me = login(newClient(), "/api/v1/auth/me")
	if len(me["bindings"].([]any)) != 0 {
		t.Fatalf("bindings not revoked: %v", me)
	}

	// A user name owned by a local user is refused.
	idp.SetUser(oidctest.User{Subject: "sub-other", Username: "bob"})
	if resp, out := login(newClient(), "/"); resp.StatusCode != 409 || out["code"] != "oidc.identity_conflict" {
		t.Fatalf("identity conflict: %d %v", resp.StatusCode, out)
	}

	// Wrong nonce is rejected.
	idp.SetUser(oidctest.User{Subject: "sub-alice", Username: "alice"})
	idp.BadNonce = true
	if resp, out := login(newClient(), "/"); resp.StatusCode != 401 || out["code"] != "oidc.invalid_id_token" {
		t.Fatalf("bad nonce: %d %v", resp.StatusCode, out)
	}

	// The state is single use: replaying the callback fails.
	noFollow := newClient()
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r1, _ := noFollow.Get(ts.URL + "/api/v1/auth/oidc/" + pid + "/start")
	r2, _ := noFollow.Get(r1.Header.Get("Location"))
	callback := r2.Header.Get("Location")
	if r3, _ := noFollow.Get(callback); r3.StatusCode != 302 {
		t.Fatalf("callback: %d", r3.StatusCode)
	}
	if r4, _ := noFollow.Get(callback); r4.StatusCode != 400 {
		t.Fatalf("replayed callback: %d", r4.StatusCode)
	}

	// Open redirects are neutralised.
	r1, _ = noFollow.Get(ts.URL + "/api/v1/auth/oidc/" + pid + "/start?return_to=" + url.QueryEscape("//evil.example/"))
	r2, _ = noFollow.Get(r1.Header.Get("Location"))
	if r3, _ := noFollow.Get(r2.Header.Get("Location")); r3.Header.Get("Location") != "/" {
		t.Fatalf("open redirect: %q", r3.Header.Get("Location"))
	}

	// IdP MFA counts only with amr; require_admin_mfa restricts otherwise.
	_ = st.SetSetting(ctx, "require_admin_mfa", true)
	idp.SetUser(oidctest.User{Subject: "sub-carol", Username: "carol", Groups: []string{"ngfw-admins"}, AMR: []string{"pwd", "mfa"}})
	if _, me := login(newClient(), "/api/v1/auth/me"); me["restricted"] != false || me["role"] != "admin" {
		t.Fatalf("admin with IdP MFA: %v", me)
	}
	idp.SetUser(oidctest.User{Subject: "sub-dave", Username: "dave", Groups: []string{"ngfw-admins"}, AMR: []string{"pwd"}})
	if _, me := login(newClient(), "/api/v1/auth/me"); me["restricted"] != true {
		t.Fatalf("admin without IdP MFA: %v", me)
	}

	// Disabling a federated user in Central wins over the IdP.
	users, _ := st.ListUsers(provCtx)
	for _, u := range users {
		if u.Username == "carol" {
			disabled := true
			_, _ = st.UpdateUser(ctx, u.ID, store.UserPatch{Disabled: &disabled})
		}
	}
	idp.SetUser(oidctest.User{Subject: "sub-carol", Username: "carol", Groups: []string{"ngfw-admins"}})
	if resp, out := login(newClient(), "/"); resp.StatusCode != 403 || out["code"] != "auth.user_disabled" {
		t.Fatalf("disabled federated user: %d %v", resp.StatusCode, out)
	}
	// Federated users cannot use the password login.
	if resp, _ := ts.Client().Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"alice","password":"whatever-long-pw"}`)); resp.StatusCode != 401 {
		t.Fatalf("password login for federated user: %d", resp.StatusCode)
	}
}
