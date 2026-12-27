package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/authn"
)

type browser struct {
	t    *testing.T
	base string
	c    *http.Client
	csrf string
}

func newBrowser(t *testing.T, base string) *browser {
	jar, _ := cookiejar.New(nil)
	// The session cookie is Secure; httptest serves TLS so the jar keeps it.
	return &browser{t: t, base: base, c: &http.Client{Jar: jar}}
}

func (b *browser) do(method, path, body string, hdr map[string]string) (int, map[string]any, []any) {
	b.t.Helper()
	req, _ := http.NewRequest(method, b.base+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var obj map[string]any
	var arr []any
	if len(raw) > 0 && raw[0] == '[' {
		_ = json.Unmarshal(raw, &arr)
	} else {
		_ = json.Unmarshal(raw, &obj)
	}
	return resp.StatusCode, obj, arr
}

// csrf sends the CSRF header obtained at login.
func (b *browser) csrfDo(method, path, body string) (int, map[string]any, []any) {
	return b.do(method, path, body, map[string]string{CSRFHeader: b.csrf})
}

func (b *browser) login(user, password, otp string) (int, map[string]any) {
	b.t.Helper()
	body, _ := json.Marshal(LoginRequest{Username: user, Password: password, OTP: otp})
	code, out, _ := b.do("POST", "/api/v1/auth/login", string(body), nil)
	if code == 200 {
		b.csrf = out["csrf_token"].(string)
	}
	return code, out
}

func TestIAMIntegration(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test"})
	srv.limiter.burst = 1000 // every test login comes from 127.0.0.1
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport // trust the test certificate in this test
	t.Cleanup(func() { http.DefaultTransport = orig })

	emea, _ := st.CreateGroup(ctx, "emea", "")
	apac, _ := st.CreateGroup(ctx, "apac", "")
	hash := func(p string) string { h, _ := authn.HashPassword(p); return h }
	const pw = "correct horse battery staple"
	admin, _ := st.CreateUser(provCtx, "root", "", "", hash(pw), "test", []store.Binding{{Role: "admin"}})
	_, _ = st.CreateUser(provCtx, "emea-op", "", "", hash(pw), "test", []store.Binding{{Role: "operator", GroupID: &emea.ID}})
	for _, d := range []store.DeviceInput{
		{ID: "6f1c2a3e-1b2c-4d5e-8f90-00000000000e", Name: "emea-fw", GroupID: &emea.ID},
		{ID: "6f1c2a3e-1b2c-4d5e-8f90-00000000000a", Name: "apac-fw", GroupID: &apac.ID},
		{ID: "6f1c2a3e-1b2c-4d5e-8f90-000000000000", Name: "loose-fw"},
	} {
		if _, err := st.CreateDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Login, cookie session, CSRF.
	rootB := newBrowser(t, ts.URL)
	if code, out := rootB.login("root", "wrong password here", ""); code != 401 || out["code"] != "auth.invalid_credentials" {
		t.Fatalf("wrong password: %d %v", code, out)
	}
	if code, out := rootB.login("nobody", pw, ""); code != 401 || out["code"] != "auth.invalid_credentials" {
		t.Fatalf("unknown user: %d %v", code, out)
	}
	if code, out := rootB.login("root", pw, ""); code != 200 || out["restricted"] != false {
		t.Fatalf("login: %d %v", code, out)
	}
	if code, _, list := rootB.do("GET", "/api/v1/devices", "", nil); code != 200 || len(list) != 3 {
		t.Fatalf("admin device list: %d %d", code, len(list))
	}
	if code, out, _ := rootB.do("POST", "/api/v1/groups", `{"name":"amer"}`, nil); code != 403 || out["code"] != "auth.csrf" {
		t.Fatalf("missing CSRF: %d %v", code, out)
	}
	if code, _, _ := rootB.csrfDo("POST", "/api/v1/groups", `{"name":"amer"}`); code != 201 {
		t.Fatalf("with CSRF: %d", code)
	}

	// Group scope.
	op := newBrowser(t, ts.URL)
	if code, _ := op.login("emea-op", pw, ""); code != 200 {
		t.Fatal("scoped login")
	}
	if _, _, list := op.do("GET", "/api/v1/devices", "", nil); len(list) != 1 || list[0].(map[string]any)["name"] != "emea-fw" {
		t.Fatalf("scoped list: %v", list)
	}
	if _, _, groups := op.do("GET", "/api/v1/groups", "", nil); len(groups) != 1 {
		t.Fatalf("scoped groups: %v", groups)
	}
	if code, _, _ := op.csrfDo("PATCH", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000e", `{"labels":{"site":"fra"}}`); code != 200 {
		t.Fatalf("patch own device: %d", code)
	}
	if code, _, _ := op.do("GET", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a", "", nil); code != 404 {
		t.Fatalf("other group's device visible: %d", code)
	}
	if code, _, _ := op.csrfDo("PATCH", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000e", `{"group_id":"`+apac.ID+`"}`); code != 403 {
		t.Fatalf("move into another group: %d", code)
	}
	for _, path := range []string{"/api/v1/users", "/api/v1/audit", "/api/v1/tokens"} {
		if code, _, _ := op.do("GET", path, "", nil); code != 403 {
			t.Errorf("scoped operator %s: %d", path, code)
		}
	}
	if code, _, _ := op.csrfDo("POST", "/api/v1/groups", `{"name":"x"}`); code != 403 {
		t.Fatalf("scoped group create: %d", code)
	}

	// TOTP enrolment, MFA login, replay.
	code, setup, _ := rootB.csrfDo("POST", "/api/v1/auth/mfa/totp", "")
	if code != 200 {
		t.Fatalf("totp setup: %d %v", code, setup)
	}
	secret := setup["secret"].(string)
	now := time.Now()
	c1, _ := authn.TOTPCode(secret, now.Add(-30*time.Second))
	if code, _, _ := rootB.csrfDo("POST", "/api/v1/auth/mfa/totp/confirm", `{"code":"`+c1+`"}`); code != 204 {
		t.Fatalf("totp confirm: %d", code)
	}
	if code, _, _ := rootB.csrfDo("POST", "/api/v1/auth/logout", ""); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if code, _, _ := rootB.do("GET", "/api/v1/devices", "", nil); code != 401 {
		t.Fatalf("after logout: %d", code)
	}
	if code, out := rootB.login("root", pw, ""); code != 401 || out["code"] != "auth.mfa_required" {
		t.Fatalf("login without otp: %d %v", code, out)
	}
	c2, _ := authn.TOTPCode(secret, now)
	if code, out := rootB.login("root", pw, c2); code != 200 {
		t.Fatalf("login with otp: %d %v", code, out)
	}
	other := newBrowser(t, ts.URL)
	if code, out := other.login("root", pw, c2); code != 401 || out["code"] != "auth.invalid_otp" {
		t.Fatalf("replayed otp: %d %v", code, out)
	}

	// require_admin_mfa restricts admins without MFA to self-service.
	if code, _, _ := rootB.csrfDo("PUT", "/api/v1/settings/security", `{"require_admin_mfa":true}`); code != 200 {
		t.Fatal("enable require_admin_mfa")
	}
	_, _ = st.CreateUser(provCtx, "admin2", "", "", hash(pw), "test", []store.Binding{{Role: "admin"}})
	a2 := newBrowser(t, ts.URL)
	if code, out := a2.login("admin2", pw, ""); code != 200 || out["restricted"] != true {
		t.Fatalf("restricted login: %d %v", code, out)
	}
	if code, out, _ := a2.do("GET", "/api/v1/devices", "", nil); code != 403 || out["code"] != "auth.mfa_enrollment_required" {
		t.Fatalf("restricted admin: %d %v", code, out)
	}
	if code, me, _ := a2.do("GET", "/api/v1/auth/me", "", nil); code != 200 || me["restricted"] != true {
		t.Fatalf("restricted me: %d %v", code, me)
	}
	if code, out, _ := rootB.do("DELETE", "/api/v1/auth/mfa/totp", `{"password":"`+pw+`"}`, map[string]string{CSRFHeader: rootB.csrf}); code != 409 {
		t.Fatalf("admin disabling MFA under policy: %d %v", code, out)
	}

	// Lockout.
	lock := newBrowser(t, ts.URL)
	for i := 0; i < store.MaxFailedLogins; i++ {
		lock.login("emea-op", "definitely wrong pw", "")
	}
	if code, out := lock.login("emea-op", pw, ""); code != 429 || out["code"] != "auth.locked" {
		t.Fatalf("locked account: %d %v", code, out)
	}

	// Last global admin: demoting both admins is refused for the last one.
	users, _ := st.ListUsers(provCtx)
	var a2ID string
	for _, u := range users {
		if u.Username == "admin2" {
			a2ID = u.ID
		}
	}
	if code, _, _ := rootB.csrfDo("PUT", "/api/v1/provider/users/"+a2ID+"/bindings", `[{"role":"auditor","group_id":null}]`); code != 200 {
		t.Fatalf("demote admin2: %d", code)
	}
	if code, out, _ := rootB.csrfDo("PUT", "/api/v1/provider/users/"+admin.ID+"/bindings", `[{"role":"operator","group_id":null}]`); code != 409 || out["code"] != "iam.last_admin" {
		t.Fatalf("demote last admin: %d %v", code, out)
	}

	// Password change signs other sessions out but keeps the current one.
	c3, _ := authn.TOTPCode(secret, now.Add(30*time.Second))
	second := newBrowser(t, ts.URL)
	if code, out := second.login("root", pw, c3); code != 200 {
		t.Fatalf("second session: %d %v", code, out)
	}
	if code, _, _ := rootB.csrfDo("POST", "/api/v1/auth/password", `{"current":"`+pw+`","new":"another long passphrase"}`); code != 204 {
		t.Fatalf("password change: %d", code)
	}
	if code, _, _ := second.do("GET", "/api/v1/auth/me", "", nil); code != 401 {
		t.Fatalf("other session after password change: %d", code)
	}
	if code, _, _ := rootB.do("GET", "/api/v1/auth/me", "", nil); code != 200 {
		t.Fatalf("current session after password change: %d", code)
	}
	// Bearer session tokens work without CSRF (API clients).
	ops, _ := st.ListUsers(provCtx)
	var opID string
	for _, u := range ops {
		if u.Username == "emea-op" {
			opID = u.ID
		}
	}
	_, bearer, _, _ := st.CreateSession(ctx, opID, false, "127.0.0.1", "cli", time.Time{})
	api := newBrowser(t, ts.URL)
	if code, _, _ := api.do("PATCH", "/api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000e", `{"labels":{}}`, map[string]string{"Authorization": "Bearer " + bearer}); code != 200 {
		t.Fatalf("bearer session without CSRF: %d", code)
	}
}

func TestLoginRateLimiter(t *testing.T) {
	l := newIPLimiter()
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	for i := 0; i < 10; i++ {
		if !l.allow("192.0.2.1") {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if l.allow("192.0.2.1") {
		t.Fatal("burst exceeded")
	}
	if !l.allow("192.0.2.2") {
		t.Fatal("other address throttled")
	}
	now = now.Add(6 * time.Second)
	if !l.allow("192.0.2.1") {
		t.Fatal("bucket did not refill")
	}
}
