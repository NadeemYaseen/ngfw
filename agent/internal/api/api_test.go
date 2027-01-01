package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/keyring"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

var fastArgon = auth.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

const (
	adminPW = "admin-password-12345"
	opPW    = "operator-password-123"
	audPW   = "auditor-password-1234"
	ipdrPW  = "ipdr-password-123456"
)

type failingApplier struct{ fail bool }

func (f *failingApplier) DryRun(context.Context, *appconfig.Config) (appconfig.Problems, error) {
	return nil, nil
}

func (f *failingApplier) Apply(_ context.Context, desired, _ *appconfig.Config) error {
	if f.fail && desired.System.Hostname == "boom" {
		return errors.New("vpp rejected interface")
	}
	return nil
}

type testEnv struct {
	t       *testing.T
	srv     *Server
	ts      *httptest.Server
	store   *configstore.Store
	secrets *secrets.Store
	keys    *auth.APIKeys
	audit   *audit.Log
	bus     *events.Bus
	applier *failingApplier
}

// newEnv builds a server with three users: admin (secret://), op (secret://) and aud (inline hash).
// withUsers=false leaves the factory default (admin without credential) for the setup tests.
func newEnv(t *testing.T, withUsers bool) *testEnv {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	applier := &failingApplier{}
	bus := events.New()
	store, err := configstore.Open(configstore.Options{Dir: filepath.Join(dir, "config"), Logger: log, Applier: applier,
		OnEvent: func(ev configstore.Event) { bus.Publish(string(ev.Kind), ev) }})
	if err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.Open(filepath.Join(dir, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auth.OpenAPIKeys(filepath.Join(dir, "apikeys.json"))
	if err != nil {
		t.Fatal(err)
	}
	noSync := false
	al, err := audit.Open(filepath.Join(dir, "audit"), audit.Options{Sync: &noSync})
	if err != nil {
		t.Fatal(err)
	}
	if withUsers {
		h := func(pw string) string {
			s, err := auth.HashPasswordWith(pw, fastArgon)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		if err := sec.Set("admin-password", h(adminPW)); err != nil {
			t.Fatal(err)
		}
		if err := sec.Set("op-password", h(opPW)); err != nil {
			t.Fatal(err)
		}
		cfg, _ := store.Running()
		cfg.System.AdminUsers = append(cfg.System.AdminUsers,
			appconfig.AdminUser{Name: "op", Role: appconfig.RoleOperator, PasswordHash: "secret://op-password"},
			appconfig.AdminUser{Name: "aud", Role: appconfig.RoleAuditor, PasswordHash: h(audPW)},
			appconfig.AdminUser{Name: "ipdr", Role: appconfig.RoleIPDR, PasswordHash: h(ipdrPW)},
		)
		if err := store.SetCandidate(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Commit(context.Background(), configstore.CommitOptions{Author: "test", Source: "cli", Message: "users"}); err != nil {
			t.Fatal(err)
		}
	}
	checks := health.NewRegistry()
	checks.Register("config", store.Health)
	srv, err := New(Options{
		Store: store, Secrets: sec, Sessions: auth.NewSessions(time.Hour, 0), APIKeys: keys, Audit: al, Bus: bus,
		Health: checks, Logger: log, InsecureCookies: true, Lockout: auth.NewLockout(3, time.Minute),
		KeyStatus: func() keyring.Status {
			return keyring.Status{Protection: keyring.ProtectionFile, Detail: "no TPM 2.0 (test)"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); _ = al.Close(); _ = store.Close() })
	return &testEnv{t: t, srv: srv, ts: ts, store: store, secrets: sec, keys: keys, audit: al, bus: bus, applier: applier}
}

type client struct {
	env       *testEnv
	token     string
	csrf      string
	cookie    *http.Cookie
	useCookie bool
	apiKey    string
}

func (e *testEnv) anon() *client { return &client{env: e} }

func (e *testEnv) login(user, pw string) *client {
	e.t.Helper()
	c := &client{env: e}
	resp, body := c.do(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: user, Password: pw}, nil)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("login %s: %d %s", user, resp.StatusCode, body)
	}
	var lr LoginResponse
	if err := json.Unmarshal(body, &lr); err != nil {
		e.t.Fatal(err)
	}
	c.token, c.csrf = lr.Token, lr.CSRFToken
	for _, ck := range resp.Cookies() {
		if ck.Name == CookieName {
			c.cookie = ck
		}
	}
	if c.cookie == nil || !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode {
		e.t.Fatalf("session cookie missing or weak: %+v", c.cookie)
	}
	return c
}

func (c *client) do(method, path string, body any, hdr map[string]string) (*http.Response, []byte) {
	c.env.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
		ct = "application/json"
	case []byte:
		rd = bytes.NewReader(b)
		ct = "application/json"
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			c.env.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
		ct = "application/json"
	}
	req, err := http.NewRequest(method, c.env.ts.URL+path, rd)
	if err != nil {
		c.env.t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	switch {
	case c.apiKey != "":
		req.Header.Set(APIKeyHeader, c.apiKey)
	case c.useCookie && c.cookie != nil:
		req.AddCookie(c.cookie)
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.env.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func (c *client) expect(method, path string, body any, want int) []byte {
	c.env.t.Helper()
	resp, out := c.do(method, path, body, nil)
	if resp.StatusCode != want {
		c.env.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, out)
	}
	return out
}

func decode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %T: %v: %s", v, err, b)
	}
	return v
}

func errCode(t *testing.T, b []byte) string {
	t.Helper()
	return decode[Error](t, b).Code
}

// ---------------------------------------------------------------------------------------------

func TestSetupFlow(t *testing.T) {
	env := newEnv(t, false)
	c := env.anon()
	st := decode[SetupStatus](t, c.expect(http.MethodGet, "/api/v1/auth/setup", nil, 200))
	if !st.Required || len(st.Users) != 1 || st.Users[0] != "admin" {
		t.Fatalf("setup status = %+v", st)
	}
	resp, body := c.do(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "admin", Password: "anything-at-all-12"}, nil)
	if resp.StatusCode != 401 || errCode(t, body) != "auth.invalid_credentials" {
		t.Fatalf("login before setup: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("WWW-Authenticate") == "" || resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("problem response headers: %v", resp.Header)
	}
	if body := c.expect(http.MethodPost, "/api/v1/auth/setup", SetupRequest{Username: "admin", Password: "short"}, 422); errCode(t, body) != "auth.weak_password" {
		t.Fatalf("weak password code: %s", body)
	}
	if body := c.expect(http.MethodPost, "/api/v1/auth/setup", SetupRequest{Username: "nobody", Password: adminPW}, 422); errCode(t, body) != "auth.setup_user" {
		t.Fatalf("unknown user code: %s", body)
	}
	c.expect(http.MethodPost, "/api/v1/auth/setup", SetupRequest{Username: "admin", Password: adminPW}, 204)
	if st := decode[SetupStatus](t, c.expect(http.MethodGet, "/api/v1/auth/setup", nil, 200)); st.Required {
		t.Fatal("setup still required")
	}
	if body := c.expect(http.MethodPost, "/api/v1/auth/setup", SetupRequest{Username: "admin", Password: adminPW}, 409); errCode(t, body) != "auth.setup_done" {
		t.Fatalf("second setup: %s", body)
	}
	admin := env.login("admin", adminPW)
	info := decode[SessionInfo](t, admin.expect(http.MethodGet, "/api/v1/auth/session", nil, 200))
	if info.User != "admin" || info.Role != appconfig.RoleAdmin || info.Method != "session" || info.CSRFToken == "" || len(info.Permissions) != len(Permissions(appconfig.RoleAdmin)) {
		t.Fatalf("session info = %+v", info)
	}
	// Audit trail: setup + denied login + login.
	entries, err := env.audit.Tail(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action+":"+string(e.Result))
	}
	joined := strings.Join(actions, ",")
	for _, want := range []string{"auth.setup:success", "auth.login:denied", "auth.login:success"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("audit missing %s in %s", want, joined)
		}
	}
}

func TestLoginLockout(t *testing.T) {
	env := newEnv(t, true)
	c := env.anon()
	for i := 0; i < 2; i++ {
		if body := c.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: "wrong-password-xx"}, 401); errCode(t, body) != "auth.invalid_credentials" {
			t.Fatalf("attempt %d: %s", i, body)
		}
	}
	// Third failure locks (threshold 3 in newEnv).
	c.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: "wrong-password-xx"}, 401)
	resp, body := c.do(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: opPW}, nil)
	if resp.StatusCode != 429 || errCode(t, body) != "auth.locked" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("locked login: %d %s %v", resp.StatusCode, body, resp.Header)
	}
	// Unknown users never lock anything but are rejected identically.
	c.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "ghost", Password: "whatever-password-1"}, 401)
	// Per-IP rate limit: burst of 10 total attempts from 127.0.0.1 in this env.
	rateLimited := false
	for i := 0; i < 12; i++ {
		resp, body := c.do(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "ghost", Password: "whatever-password-1"}, nil)
		if resp.StatusCode == 429 && errCode(t, body) == "auth.rate_limited" {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatal("ip rate limit never triggered")
	}
	entries, _ := env.audit.Tail(50, 0)
	locked := false
	for _, e := range entries {
		if e.Action == "auth.lockout" {
			locked = true
		}
	}
	if !locked {
		t.Fatal("lockout not audited")
	}
}

func TestAuthzMatrix(t *testing.T) {
	env := newEnv(t, true)
	env.srv.opts.Lockout.SetIPRate(1000, 1000) // the matrix logs in repeatedly
	clients := map[appconfig.Role]*client{
		appconfig.RoleAdmin:    env.login("admin", adminPW),
		appconfig.RoleOperator: env.login("op", opPW),
		appconfig.RoleAuditor:  env.login("aud", audPW),
		appconfig.RoleIPDR:     env.login("ipdr", ipdrPW),
	}
	public := map[string]bool{}
	for _, rt := range env.srv.Routes() {
		if rt.Permission == PermNone {
			public[rt.OperationID] = true
			continue
		}
		// Path values that reach the handler without mutating the users under test: rollback
		// re-applies the current document, "ghost" is an unknown user, "nokey" an unknown key.
		path := strings.NewReplacer("{n}", "2", "{name}", "ghost", "{id}", "nokey").Replace(rt.Path)
		for role, c := range clients {
			var body any
			if rt.Request != nil {
				body = "{}"
			}
			resp, out := c.do(rt.Method, path, body, nil)
			allowed := Allowed(role, rt.Permission)
			code := ""
			if resp.StatusCode >= 400 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") {
				code = errCode(t, out)
			}
			if allowed && (code == "auth.forbidden" || resp.StatusCode == 401) {
				t.Errorf("%s as %s: unexpected %d %s", rt.OperationID, role, resp.StatusCode, out)
			}
			if !allowed && (resp.StatusCode != 403 || code != "auth.forbidden") {
				t.Errorf("%s as %s: expected 403 auth.forbidden, got %d: %s", rt.OperationID, role, resp.StatusCode, out)
			}
		}
		if rt.Method != http.MethodGet {
			// Mutations (logout, session revocation) may have invalidated sessions: start fresh.
			for role := range clients {
				clients[role] = env.login(clients[role].userFor(role), clients[role].pwFor(role))
			}
		}
		// Unauthenticated → 401 for every protected route.
		resp, out := env.anon().do(rt.Method, path, nil, nil)
		if resp.StatusCode != 401 {
			t.Errorf("%s anonymous: %d %s", rt.OperationID, resp.StatusCode, out)
		}
	}
	wantPublic := []string{"meta.openapi", "meta.config_schema", "auth.setup_status", "auth.setup", "auth.login", "ipdr.branding"}
	if len(public) != len(wantPublic) {
		t.Fatalf("public routes = %v, want %v", public, wantPublic)
	}
	for _, op := range wantPublic {
		if !public[op] {
			t.Fatalf("%s should be public", op)
		}
	}
	// Denied calls are audited.
	entries, _ := env.audit.Tail(1000, 0)
	denied := 0
	for _, e := range entries {
		if e.Result == audit.ResultDenied && e.Actor.Name == "aud" {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("denied requests not audited")
	}
}

func (c *client) userFor(r appconfig.Role) string {
	return map[appconfig.Role]string{appconfig.RoleAdmin: "admin", appconfig.RoleOperator: "op", appconfig.RoleAuditor: "aud", appconfig.RoleIPDR: "ipdr"}[r]
}

func (c *client) pwFor(r appconfig.Role) string {
	return map[appconfig.Role]string{appconfig.RoleAdmin: adminPW, appconfig.RoleOperator: opPW, appconfig.RoleAuditor: audPW, appconfig.RoleIPDR: ipdrPW}[r]
}

func TestConfigLifecycle(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)

	st := decode[ConfigStatus](t, op.expect(http.MethodGet, "/api/v1/config/status", nil, 200))
	if st.Running.N != 2 || st.HasCandidate || st.Pending != nil || st.Versions != 2 {
		t.Fatalf("status = %+v", st)
	}
	op.expect(http.MethodGet, "/api/v1/config/candidate", nil, 404)

	patch := `[{"op":"replace","path":"/system/hostname","value":"fw-edge-1"}]`
	req, _ := http.NewRequest(http.MethodPatch, env.ts.URL+"/api/v1/config/candidate", strings.NewReader(patch))
	req.Header.Set("Content-Type", "application/json-patch+json")
	req.Header.Set("Authorization", "Bearer "+op.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("patch: %d %s", resp.StatusCode, body)
	}
	cand := decode[CandidateResponse](t, body)
	if cand.Config.System.Hostname != "fw-edge-1" || cand.Base != 2 || len(cand.Problems) != 0 {
		t.Fatalf("candidate = %+v", cand)
	}
	vr := decode[ValidateResponse](t, op.expect(http.MethodPost, "/api/v1/config/validate", nil, 200))
	if !vr.Valid {
		t.Fatalf("validate = %+v", vr)
	}
	v := decode[configstore.Version](t, op.expect(http.MethodPost, "/api/v1/config/commit", CommitRequest{Message: "rename"}, 200))
	if v.N != 3 || v.Author != "op" || v.Source != "api" || v.Result != configstore.ResultApplied {
		t.Fatalf("commit = %+v", v)
	}
	run := decode[ConfigDocument](t, op.expect(http.MethodGet, "/api/v1/config/running", nil, 200))
	if run.Version.N != 3 || run.Config.System.Hostname != "fw-edge-1" {
		t.Fatalf("running = %+v", run.Version)
	}
	vl := decode[VersionList](t, op.expect(http.MethodGet, "/api/v1/config/versions?limit=2", nil, 200))
	if vl.Total != 3 || len(vl.Versions) != 2 || vl.Versions[0].N != 3 || vl.Versions[1].N != 2 {
		t.Fatalf("versions = %+v", vl)
	}
	vl = decode[VersionList](t, op.expect(http.MethodGet, "/api/v1/config/versions?before=2", nil, 200))
	if len(vl.Versions) != 1 || vl.Versions[0].N != 1 {
		t.Fatalf("versions before 2 = %+v", vl)
	}
	d := decode[configstore.Diff](t, op.expect(http.MethodGet, "/api/v1/config/diff?from=2&to=3", nil, 200))
	if !strings.Contains(string(d.MergePatch), "fw-edge-1") || !strings.Contains(d.Unified, "+    \"hostname\": \"fw-edge-1\"") {
		t.Fatalf("diff = %+v", d)
	}
	op.expect(http.MethodGet, "/api/v1/config/diff", nil, 404) // no candidate
	op.expect(http.MethodGet, "/api/v1/config/versions/99", nil, 404)
	op.expect(http.MethodGet, "/api/v1/config/versions/abc", nil, 400)

	rb := decode[configstore.Version](t, op.expect(http.MethodPost, "/api/v1/config/rollback/2", nil, 200))
	if rb.N != 4 || rb.Kind != configstore.KindRollback || rb.RollbackOf != 2 {
		t.Fatalf("rollback = %+v", rb)
	}
	got := decode[ConfigDocument](t, op.expect(http.MethodGet, "/api/v1/config/versions/4", nil, 200))
	if got.Config.System.Hostname != "gencore" {
		t.Fatalf("rolled back hostname = %q", got.Config.System.Hostname)
	}

	// Export is a download and is audited.
	resp, body = op.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), `attachment; filename="gencore-config-v4.json"`) || !bytes.Contains(body, []byte(`"schema_version": 1`)) {
		t.Fatalf("export: %d %v %s", resp.StatusCode, resp.Header, body[:60])
	}

	// Commit-confirmed.
	op.expect(http.MethodPut, "/api/v1/config/candidate", mustJSON(withHostname(got.Config, "fw-confirm")), 200)
	v = decode[configstore.Version](t, op.expect(http.MethodPost, "/api/v1/config/commit", CommitRequest{ConfirmTimeout: appconfig.Duration(10 * time.Second)}, 200))
	st = decode[ConfigStatus](t, op.expect(http.MethodGet, "/api/v1/config/status", nil, 200))
	if st.Pending == nil || st.Pending.Version != v.N {
		t.Fatalf("pending = %+v", st.Pending)
	}
	if body := op.expect(http.MethodPost, "/api/v1/config/commit", nil, 409); errCode(t, body) != "config.confirm_pending" {
		t.Fatalf("commit during pending: %s", body)
	}
	cv := decode[configstore.Version](t, op.expect(http.MethodPost, "/api/v1/config/confirm", nil, 200))
	if cv.N != v.N {
		t.Fatalf("confirm returned %+v", cv)
	}
	if body := op.expect(http.MethodPost, "/api/v1/config/confirm", nil, 409); errCode(t, body) != "config.no_pending_confirm" {
		t.Fatalf("second confirm: %s", body)
	}
	if body := op.expect(http.MethodPost, "/api/v1/config/commit", CommitRequest{ConfirmTimeout: appconfig.Duration(48 * time.Hour)}, 400); errCode(t, body) != "request.bad_confirm_timeout" {
		t.Fatalf("huge confirm timeout: %s", body)
	}

	// Audit: committed versions appear with actor op, chain verifies.
	page := decode[AuditPage](t, op.expect(http.MethodGet, "/api/v1/audit?limit=100", nil, 200))
	commits := 0
	for _, e := range page.Entries {
		if e.Action == "config.commit" && e.Actor.Name == "op" && e.Result == audit.ResultSuccess && bytes.Contains(e.Detail, []byte(`"version"`)) {
			commits++
		}
	}
	if commits != 2 {
		t.Fatalf("audited commits = %d; entries=%d", commits, len(page.Entries))
	}
	ver := decode[AuditVerifyResponse](t, op.expect(http.MethodGet, "/api/v1/audit/verify", nil, 200))
	if !ver.OK || ver.Entries < len(page.Entries) {
		t.Fatalf("verify = %+v", ver)
	}
	// Paging.
	page = decode[AuditPage](t, op.expect(http.MethodGet, "/api/v1/audit?limit=2", nil, 200))
	if len(page.Entries) != 2 || page.NextBefore == 0 {
		t.Fatalf("audit page = %+v", page)
	}
	page2 := decode[AuditPage](t, op.expect(http.MethodGet, fmt.Sprintf("/api/v1/audit?limit=2&before=%d", page.NextBefore), nil, 200))
	if len(page2.Entries) == 0 || page2.Entries[0].Seq >= page.NextBefore {
		t.Fatalf("audit page 2 = %+v", page2)
	}
}

func withHostname(c *appconfig.Config, h string) *appconfig.Config {
	cp := *c
	cp.System.Hostname = h
	return &cp
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestErrorsAndApplyFailure(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	if body := op.expect(http.MethodPut, "/api/v1/config/candidate", `{"schema_version":1,"bogus":true}`, 422); errCode(t, body) != "config.bad_document" {
		t.Fatalf("unknown field: %s", body)
	}
	if body := op.expect(http.MethodPut, "/api/v1/config/candidate", `{"schema_version":99}`, 422); errCode(t, body) != "config.schema_too_new" {
		t.Fatalf("schema too new: %s", body)
	}
	if body := op.expect(http.MethodPut, "/api/v1/config/candidate", `not json`, 422); errCode(t, body) != "config.bad_document" {
		t.Fatalf("not json: %s", body)
	}
	if body := op.expect(http.MethodPatch, "/api/v1/config/candidate", `{"op":"nope"}`, 400); errCode(t, body) != "config.bad_patch" {
		t.Fatalf("bad patch: %s", body)
	}
	if body := op.expect(http.MethodPatch, "/api/v1/config/candidate", `[{"op":"replace","path":"/system/missing/x","value":1}]`, 422); errCode(t, body) != "config.patch_failed" {
		t.Fatalf("patch failed: %s", body)
	}
	// Semantic error: commit is rejected with problems.
	run, _ := env.store.Running()
	bad := withHostname(run, "-bad-")
	op.expect(http.MethodPut, "/api/v1/config/candidate", mustJSON(bad), 200)
	body := op.expect(http.MethodPost, "/api/v1/config/commit", nil, 422)
	e := decode[Error](t, body)
	if e.Code != "config.invalid" || len(e.Problems) == 0 || e.Problems[0].Path != "/system/hostname" {
		t.Fatalf("invalid commit = %+v", e)
	}
	// Apply failure: 500 with the failed version recorded; running unchanged.
	env.applier.fail = true
	op.expect(http.MethodPut, "/api/v1/config/candidate", mustJSON(withHostname(run, "boom")), 200)
	body = op.expect(http.MethodPost, "/api/v1/config/commit", nil, 500)
	if errCode(t, body) != "config.apply_failed" {
		t.Fatalf("apply failure: %s", body)
	}
	st := decode[ConfigStatus](t, op.expect(http.MethodGet, "/api/v1/config/status", nil, 200))
	if st.Running.N != 2 || st.Degraded != "" || st.Versions != 3 {
		t.Fatalf("status after failure = %+v", st)
	}
	vl := decode[VersionList](t, op.expect(http.MethodGet, "/api/v1/config/versions", nil, 200))
	if vl.Versions[0].Result != configstore.ResultFailed {
		t.Fatalf("failed version = %+v", vl.Versions[0])
	}
	// Unsupported media type, oversized body, unknown endpoint, security headers.
	req, _ := http.NewRequest(http.MethodPut, env.ts.URL+"/api/v1/config/candidate", strings.NewReader("x"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Authorization", "Bearer "+op.token)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 415 {
		t.Fatalf("text/plain: %d", resp.StatusCode)
	}
	resp, body = op.do(http.MethodGet, "/api/v1/nothing", nil, map[string]string{"X-Request-ID": "trace-42"})
	if resp.StatusCode != 404 || resp.Header.Get("X-Request-ID") != "trace-42" || decode[Error](t, body).RequestID != "trace-42" {
		t.Fatalf("unknown endpoint: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	for _, h := range []string{"X-Content-Type-Options", "Content-Security-Policy", "Cache-Control", "X-Frame-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must be off for insecure dev listeners")
	}
	big := bytes.Repeat([]byte("a"), int(env.srv.opts.MaxBodyBytes)+10)
	if body := op.expect(http.MethodPut, "/api/v1/config/candidate", big, 413); errCode(t, body) != "request.too_large" {
		t.Fatalf("too large: %s", body)
	}
}

func TestCookieCSRF(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	op.useCookie = true
	op.expect(http.MethodGet, "/api/v1/config/status", nil, 200)
	if body := op.expect(http.MethodDelete, "/api/v1/config/candidate", nil, 403); errCode(t, body) != "auth.csrf" {
		t.Fatalf("mutation without csrf: %s", body)
	}
	resp, body := op.do(http.MethodDelete, "/api/v1/config/candidate", nil, map[string]string{CSRFHeader: "wrong"})
	if resp.StatusCode != 403 {
		t.Fatalf("wrong csrf: %d %s", resp.StatusCode, body)
	}
	resp, body = op.do(http.MethodDelete, "/api/v1/config/candidate", nil, map[string]string{CSRFHeader: op.csrf})
	if resp.StatusCode != 404 { // no candidate: passed CSRF, reached the handler
		t.Fatalf("with csrf: %d %s", resp.StatusCode, body)
	}
	// Logout via cookie clears it and invalidates the token.
	resp, _ = op.do(http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{CSRFHeader: op.csrf})
	if resp.StatusCode != 204 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	cleared := false
	for _, ck := range resp.Cookies() {
		if ck.Name == CookieName && ck.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("cookie not cleared")
	}
	op.useCookie = false
	if body := op.expect(http.MethodGet, "/api/v1/config/status", nil, 401); errCode(t, body) != "auth.session_invalid" {
		t.Fatalf("after logout: %s", body)
	}
}

func TestAPIKeys(t *testing.T) {
	env := newEnv(t, true)
	admin := env.login("admin", adminPW)
	op := env.login("op", opPW)

	if body := op.expect(http.MethodPost, "/api/v1/auth/api-keys", APIKeyCreateRequest{Name: "x", Role: appconfig.RoleAuditor}, 403); errCode(t, body) != "auth.forbidden" {
		t.Fatalf("operator creating key: %s", body)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/auth/api-keys", APIKeyCreateRequest{Name: "bad role", Role: "root"}, 400); errCode(t, body) != "request.bad_role" {
		t.Fatalf("bad role: %s", body)
	}
	created := decode[APIKeyCreateResponse](t, admin.expect(http.MethodPost, "/api/v1/auth/api-keys", APIKeyCreateRequest{Name: "central", Role: appconfig.RoleOperator, TTL: appconfig.Duration(time.Hour)}, 201))
	if !strings.HasPrefix(created.Token, auth.KeyPrefix) || created.Key.Role != appconfig.RoleOperator || created.Key.CreatedBy != "admin" || created.Key.ExpiresAt.IsZero() {
		t.Fatalf("created = %+v", created)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/auth/api-keys", APIKeyCreateRequest{Name: "central", Role: appconfig.RoleOperator}, 409); errCode(t, body) != "auth.api_key_exists" {
		t.Fatalf("duplicate: %s", body)
	}
	keys := decode[APIKeyList](t, admin.expect(http.MethodGet, "/api/v1/auth/api-keys", nil, 200))
	if len(keys.Keys) != 1 || keys.Keys[0].Fingerprint != "" {
		t.Fatalf("list = %+v", keys)
	}

	kc := &client{env: env, apiKey: created.Token}
	info := decode[SessionInfo](t, kc.expect(http.MethodGet, "/api/v1/auth/session", nil, 200))
	if info.Method != "apikey" || info.Role != appconfig.RoleOperator || info.KeyID != created.Key.ID || info.CSRFToken != "" {
		t.Fatalf("key session = %+v", info)
	}
	kc.expect(http.MethodGet, "/api/v1/config/running", nil, 200)
	kc.expect(http.MethodGet, "/api/v1/auth/api-keys", nil, 403) // operator role
	if body := kc.expect(http.MethodPut, "/api/v1/auth/password", ChangePasswordRequest{CurrentPassword: "x", NewPassword: "y"}, 403); errCode(t, body) != "auth.session_required" {
		t.Fatalf("session-only with key: %s", body)
	}
	if body := kc.expect(http.MethodPost, "/api/v1/auth/logout", nil, 403); errCode(t, body) != "auth.session_required" {
		t.Fatalf("logout with key: %s", body)
	}
	// Bearer form also works.
	bc := &client{env: env, token: created.Token}
	bc.expect(http.MethodGet, "/api/v1/system/version", nil, 200)
	// Keys are hidden from the audit log but the creation is recorded.
	entries, _ := env.audit.Tail(20, 0)
	found := false
	for _, e := range entries {
		if e.Action == "apikeys.create" && bytes.Contains(e.Detail, []byte(created.Key.ID)) {
			found = true
		}
		if bytes.Contains(e.Detail, []byte(created.Token)) {
			t.Fatal("api key token leaked into audit log")
		}
	}
	if !found {
		t.Fatal("key creation not audited")
	}
	admin.expect(http.MethodDelete, "/api/v1/auth/api-keys/"+created.Key.ID, nil, 204)
	admin.expect(http.MethodDelete, "/api/v1/auth/api-keys/"+created.Key.ID, nil, 404)
	if body := kc.expect(http.MethodGet, "/api/v1/config/running", nil, 401); errCode(t, body) != "auth.invalid_api_key" {
		t.Fatalf("revoked key: %s", body)
	}
}

func TestPasswordManagement(t *testing.T) {
	env := newEnv(t, true)
	admin := env.login("admin", adminPW)
	op1 := env.login("op", opPW)
	op2 := env.login("op", opPW)

	if body := op1.expect(http.MethodPut, "/api/v1/auth/password", ChangePasswordRequest{CurrentPassword: "nope-nope-nope-1", NewPassword: "a-brand-new-password-1"}, 403); errCode(t, body) != "auth.invalid_credentials" {
		t.Fatalf("wrong current: %s", body)
	}
	if body := op1.expect(http.MethodPut, "/api/v1/auth/password", ChangePasswordRequest{CurrentPassword: opPW, NewPassword: "short"}, 422); errCode(t, body) != "auth.weak_password" {
		t.Fatalf("weak: %s", body)
	}
	op1.expect(http.MethodPut, "/api/v1/auth/password", ChangePasswordRequest{CurrentPassword: opPW, NewPassword: "a-brand-new-password-1"}, 204)
	op1.expect(http.MethodGet, "/api/v1/auth/session", nil, 200) // own session kept
	op2.expect(http.MethodGet, "/api/v1/auth/session", nil, 401) // other session revoked
	env.login("op", "a-brand-new-password-1")

	// Auditor has an inline hash: not manageable through the API.
	aud := env.login("aud", audPW)
	if body := aud.expect(http.MethodPut, "/api/v1/auth/password", ChangePasswordRequest{CurrentPassword: audPW, NewPassword: "another-fine-password-1"}, 409); errCode(t, body) != "auth.password_not_managed" {
		t.Fatalf("inline hash: %s", body)
	}
	// Admin resets the operator's password and revokes sessions.
	admin.expect(http.MethodPut, "/api/v1/auth/users/op/password", ResetPasswordRequest{NewPassword: "reset-by-admin-pass-1"}, 204)
	op1.expect(http.MethodGet, "/api/v1/auth/session", nil, 401)
	env.login("op", "reset-by-admin-pass-1")
	admin.expect(http.MethodPut, "/api/v1/auth/users/ghost/password", ResetPasswordRequest{NewPassword: "reset-by-admin-pass-1"}, 404)

	users := decode[UserList](t, admin.expect(http.MethodGet, "/api/v1/auth/users", nil, 200))
	if len(users.Users) != 4 || users.Users[0].Name != "admin" || !users.Users[0].CredentialSet || users.Users[0].CredentialRef != "secret://admin-password" || users.Users[1].CredentialRef != "" {
		t.Fatalf("users = %+v", users)
	}
	sessions := decode[SessionList](t, admin.expect(http.MethodGet, "/api/v1/auth/sessions", nil, 200))
	if len(sessions.Sessions) < 3 {
		t.Fatalf("sessions = %d", len(sessions.Sessions))
	}
	admin.expect(http.MethodDelete, "/api/v1/auth/users/op/sessions", nil, 204)
	if n := len(env.srv.opts.Sessions.List("op")); n != 0 {
		t.Fatalf("op sessions after revoke = %d", n)
	}
	// Disabling a user in the running config invalidates their sessions immediately.
	run, _ := env.store.Running()
	for i := range run.System.AdminUsers {
		if run.System.AdminUsers[i].Name == "aud" {
			run.System.AdminUsers[i].Disabled = true
		}
	}
	if err := env.store.SetCandidate(run); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Commit(context.Background(), configstore.CommitOptions{Author: "test", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/auth/session", nil, 401); errCode(t, body) != "auth.session_invalid" {
		t.Fatalf("disabled user: %s", body)
	}
}

func TestSourceFilter(t *testing.T) {
	env := newEnv(t, true)
	run, _ := env.store.Running()
	run.System.API.AllowedCIDRs = []string{"10.0.0.0/8", "2001:db8::/32"}
	if err := env.store.SetCandidate(run); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Commit(context.Background(), configstore.CommitOptions{Author: "test", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	// Loopback (httptest) still works.
	env.anon().expect(http.MethodGet, "/api/v1/auth/setup", nil, 200)
	try := func(remote string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/setup", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		env.srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	if c := try("10.1.2.3:5000"); c != 200 {
		t.Fatalf("allowed prefix: %d", c)
	}
	if c := try("[2001:db8::1]:5000"); c != 200 {
		t.Fatalf("allowed v6 prefix: %d", c)
	}
	if c := try("192.0.2.1:5000"); c != 403 {
		t.Fatalf("disallowed: %d", c)
	}
	if c := try("[::ffff:10.0.0.1]:5000"); c != 200 {
		t.Fatalf("v4-mapped: %d", c)
	}
}

func TestEventsWebSocket(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(env.ts.URL, "http") + "/api/v1/events"
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + aud.token}}})
	if err != nil {
		t.Fatalf("dial: %v (%v)", err, resp)
	}
	defer func() { _ = c.CloseNow() }()
	var hello events.Event
	if err := wsjson.Read(ctx, c, &hello); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(hello.Data)
	if hello.Type != EventHello || !bytes.Contains(data, []byte(`"running":2`)) || !bytes.Contains(data, []byte(`"user":"aud"`)) {
		t.Fatalf("hello = %+v %s", hello, data)
	}
	// A candidate edit by someone else shows up on the stream.
	op := env.login("op", opPW)
	run, _ := env.store.Running()
	op.expect(http.MethodPut, "/api/v1/config/candidate", mustJSON(withHostname(run, "evt")), 200)
	var ev events.Event
	if err := wsjson.Read(ctx, c, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Type != string(configstore.EventCandidateChanged) {
		t.Fatalf("event = %+v", ev)
	}
	op.expect(http.MethodPost, "/api/v1/config/commit", nil, 200)
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		if err := wsjson.Read(ctx, c, &ev); err != nil {
			t.Fatal(err)
		}
		seen[ev.Type] = true
	}
	if !seen[string(configstore.EventCommitted)] || !seen[string(configstore.EventCandidateDiscarded)] {
		t.Fatalf("events after commit = %v", seen)
	}
	// Unauthenticated upgrade is refused with 401 before the handshake.
	_, resp, err = websocket.Dial(ctx, url, nil)
	if err == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatalf("anonymous dial: %v %v", err, resp)
	}
	// Cross-origin browser upgrade is refused.
	_, resp, err = websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + aud.token}, "Origin": {"https://evil.example"}}})
	if err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("cross-origin dial: %v %v", err, resp)
	}
}

func TestSystemEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	h := decode[HealthResponse](t, aud.expect(http.MethodGet, "/api/v1/system/health", nil, 200))
	if h.Status != "ready" || len(h.Checks) != 1 || h.Checks[0].Name != "config" {
		t.Fatalf("health = %+v", h)
	}
	aud.expect(http.MethodGet, "/api/v1/system/version", nil, 200)
	resp, body := env.anon().do(http.MethodGet, "/api/v1/schemas/config", nil, nil)
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte(appconfig.SchemaID)) {
		t.Fatalf("schema: %d", resp.StatusCode)
	}
	resp, body = env.anon().do(http.MethodGet, "/api/v1/openapi.json", nil, nil)
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte(`"openapi": "3.1.0"`)) {
		t.Fatalf("openapi: %d %s", resp.StatusCode, body[:80])
	}
}

func TestTLSBootstrap(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls", "api.crt"), filepath.Join(dir, "tls", "api.key")
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	log := slog.New(slog.DiscardHandler)
	cert, generated, err := LoadOrCreateCertificate(certPath, keyPath, []string{"fw1", "fw1.example.net", "10.0.0.1"}, now, log)
	if err != nil || !generated {
		t.Fatalf("generate: %v %v", err, generated)
	}
	leaf := cert.Leaf
	if leaf == nil || len(leaf.DNSNames) != 3 || len(leaf.IPAddresses) != 3 || leaf.NotAfter.Before(now.Add(9*365*24*time.Hour)) {
		t.Fatalf("leaf = %+v", leaf)
	}
	cert2, generated, err := LoadOrCreateCertificate(certPath, keyPath, nil, now, log)
	if err != nil || generated || !cert2.Leaf.Equal(leaf) {
		t.Fatalf("reload: %v %v", err, generated)
	}
	// Near expiry → regenerated.
	cert3, generated, err := LoadOrCreateCertificate(certPath, keyPath, nil, leaf.NotAfter.Add(-24*time.Hour), log)
	if err != nil || !generated || cert3.Leaf.Equal(leaf) {
		t.Fatalf("regenerate: %v %v", err, generated)
	}
	if TLSConfig(cert3).MinVersion != 0x0304 {
		t.Fatal("TLS 1.3 only")
	}
}
