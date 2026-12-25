package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

// doT is client.do with an X-Gencore-Tenant header (empty: none).
func (c client) doT(token, tenant, method, path, body string) (int, map[string]any, []any) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if tenant != "" {
		req.Header.Set(TenantHeader, tenant)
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

// TestTenantIsolationAPI exercises CEN-09 through the API, role by role: provider principals
// manage tenants and choose one with X-Gencore-Tenant; tenant principals see and change only
// their own tenant, cannot reach provider routes, and cannot name another tenant; users,
// tokens and audit chains are per tenant.
func TestTenantIsolationAPI(t *testing.T) {
	pool := pgtest.Migrated(t)
	st := store.New(pool)
	_, prov, _ := st.CreateToken(provCtx, "mssp-admin", "admin", "test", 0)
	_, provAud, _ := st.CreateToken(provCtx, "mssp-aud", "auditor", "test", 0)
	ts := httptest.NewServer(New(Options{Backend: st, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer ts.Close()
	c := client{t, ts.URL}
	expect := func(what string, code, want int, body map[string]any, wantCode string) {
		t.Helper()
		if code != want || (wantCode != "" && body["code"] != wantCode) {
			t.Fatalf("%s: %d %v (want %d %s)", what, code, body, want, wantCode)
		}
	}

	// Tenant management is the provider's.
	code, a, _ := c.doT(prov, "", "POST", "/api/v1/tenants", `{"name":"Acme"}`)
	expect("create tenant A", code, 201, a, "")
	code, b, _ := c.doT(prov, "", "POST", "/api/v1/tenants", `{"name":"Globex"}`)
	expect("create tenant B", code, 201, b, "")
	tA, tB := a["id"].(string), b["id"].(string)
	code, body, _ := c.doT(provAud, "", "POST", "/api/v1/tenants", `{"name":"Initech"}`)
	expect("provider auditor creates a tenant", code, 403, body, "auth.forbidden")

	ctx := t.Context()
	_, adminA, _ := st.CreateToken(tenancy.Tenant(ctx, tA), "a-admin", "admin", "test", 0)
	_, opA, _ := st.CreateToken(tenancy.Tenant(ctx, tA), "a-op", "operator", "test", 0)
	_, audA, _ := st.CreateToken(tenancy.Tenant(ctx, tA), "a-aud", "auditor", "test", 0)
	_, adminB, _ := st.CreateToken(tenancy.Tenant(ctx, tB), "b-admin", "admin", "test", 0)

	// Provider-only routes refuse tenant principals, even their admins.
	for _, path := range []string{"/api/v1/tenants", "/api/v1/provider/users", "/api/v1/provider/tokens", "/api/v1/provider/audit",
		"/api/v1/settings/security", "/api/v1/oidc-providers", "/api/v1/saml-providers", "/api/v1/settings/audit-forwarding",
		"/api/v1/settings/webauthn-attestation", "/api/v1/saml/sp-keys"} {
		code, body, _ := c.doT(adminA, "", "GET", path, "")
		expect("tenant admin GET "+path, code, 403, body, "auth.provider_only")
	}
	code, body, _ = c.doT(prov, "", "GET", "/api/v1/settings/security", "")
	expect("provider reads security settings", code, 200, body, "")

	// Roles inside a tenant.
	code, body, _ = c.doT(audA, "", "POST", "/api/v1/groups", `{"name":"hq"}`)
	expect("tenant auditor creates a group", code, 403, body, "auth.forbidden")
	code, gA, _ := c.doT(opA, "", "POST", "/api/v1/groups", `{"name":"hq"}`)
	expect("tenant operator creates a group", code, 201, gA, "")
	if gA["tenant_id"] != tA {
		t.Fatalf("group tenant: %v", gA)
	}
	code, body, _ = c.doT(adminB, "", "POST", "/api/v1/groups", `{"name":"hq"}`)
	expect("same group name in tenant B", code, 201, body, "")
	dev := "6f1c2a3e-1b2c-4d5e-8f90-0000000000a1"
	code, body, _ = c.doT(opA, "", "POST", "/api/v1/devices", `{"id":"`+dev+`","name":"fw-a","group_id":"`+gA["id"].(string)+`"}`)
	expect("tenant operator creates a device", code, 201, body, "")
	code, body, _ = c.doT(adminB, "", "POST", "/api/v1/devices", `{"id":"6f1c2a3e-1b2c-4d5e-8f90-0000000000b1","name":"fw-b","group_id":"`+gA["id"].(string)+`"}`)
	expect("tenant B uses tenant A's group", code, 422, body, "")
	if code, _, list := c.doT(audA, "", "GET", "/api/v1/devices", ""); code != 200 || len(list) != 1 {
		t.Fatalf("tenant auditor lists devices: %d %v", code, list)
	}

	// Cross-tenant access is refused: tenant B cannot see, change or delete tenant A's device.
	code, body, _ = c.doT(adminB, "", "GET", "/api/v1/devices/"+dev, "")
	expect("B reads A's device", code, 404, body, "")
	code, body, _ = c.doT(adminB, "", "PATCH", "/api/v1/devices/"+dev, `{"name":"pwned"}`)
	expect("B changes A's device", code, 404, body, "")
	code, body, _ = c.doT(adminB, "", "DELETE", "/api/v1/devices/"+dev, "")
	expect("B deletes A's device", code, 404, body, "")
	code, body, _ = c.doT(adminB, "", "DELETE", "/api/v1/groups/"+gA["id"].(string), "")
	expect("B deletes A's group", code, 404, body, "")
	if _, _, list := c.doT(adminB, "", "GET", "/api/v1/devices", ""); len(list) != 0 {
		t.Fatalf("B lists A's devices: %v", list)
	}
	// ... nor reach it by naming tenant A.
	code, body, _ = c.doT(adminB, tA, "GET", "/api/v1/devices", "")
	expect("B names tenant A", code, 403, body, "tenant.forbidden")

	// Provider principals choose the tenant; without the header they work in the default one.
	if _, _, list := c.doT(prov, "", "GET", "/api/v1/devices", ""); len(list) != 0 {
		t.Fatalf("provider in the default tenant sees: %v", list)
	}
	if code, _, list := c.doT(provAud, tA, "GET", "/api/v1/devices", ""); code != 200 || len(list) != 1 {
		t.Fatalf("provider auditor in tenant A: %d %v", code, list)
	}
	code, body, _ = c.doT(prov, "00000000-0000-0000-0000-00000000ffff", "GET", "/api/v1/devices", "")
	expect("unknown tenant", code, 404, body, "tenant.not_found")
	code, body, _ = c.doT(prov, "not-a-uuid", "GET", "/api/v1/devices", "")
	expect("malformed tenant", code, 400, body, "request.bad_tenant")

	// Users and tokens: tenant ones and provider ones.
	code, uA, _ := c.doT(adminA, "", "POST", "/api/v1/users", `{"username":"alice","password":"a long enough passphrase","bindings":[{"role":"operator","group_id":null}]}`)
	expect("tenant admin creates a user", code, 201, uA, "")
	if uA["tenant_id"] != tA {
		t.Fatalf("user tenant: %v", uA)
	}
	code, uP, _ := c.doT(prov, "", "POST", "/api/v1/provider/users", `{"username":"noc","password":"a long enough passphrase","bindings":[{"role":"auditor","group_id":null}]}`)
	expect("provider creates a provider user", code, 201, uP, "")
	if uP["tenant_id"] != nil {
		t.Fatalf("provider user tenant: %v", uP)
	}
	if _, _, list := c.doT(adminA, "", "GET", "/api/v1/users", ""); len(list) != 1 {
		t.Fatalf("tenant A's users: %v", list)
	}
	code, body, _ = c.doT(adminB, "", "GET", "/api/v1/users/"+uA["id"].(string), "")
	expect("B reads A's user", code, 404, body, "")
	code, body, _ = c.doT(adminB, "", "DELETE", "/api/v1/users/"+uA["id"].(string), "")
	expect("B deletes A's user", code, 404, body, "")
	code, body, _ = c.doT(adminA, "", "GET", "/api/v1/users/"+uP["id"].(string), "")
	expect("tenant admin reads a provider user", code, 404, body, "")
	code, body, _ = c.doT(prov, tA, "GET", "/api/v1/users/"+uP["id"].(string), "")
	expect("provider user through the tenant route", code, 404, body, "")
	code, body, _ = c.doT(prov, tA, "GET", "/api/v1/users/"+uA["id"].(string), "")
	expect("provider reads A's user in tenant A", code, 200, body, "")
	if _, _, list := c.doT(prov, "", "GET", "/api/v1/provider/users", ""); len(list) != 1 {
		t.Fatalf("provider users: %v", list)
	}
	if _, _, list := c.doT(adminA, "", "GET", "/api/v1/tokens", ""); len(list) != 3 {
		t.Fatalf("tenant A's tokens: %v", list)
	}
	if _, _, list := c.doT(prov, "", "GET", "/api/v1/provider/tokens", ""); len(list) != 2 {
		t.Fatalf("provider tokens: %v", list)
	}

	// Who am I.
	_, me, _ := c.doT(adminA, "", "GET", "/api/v1/auth/me", "")
	if me["provider"] != false || me["tenant_id"] != tA || me["tenant"] != tA || len(me["tenants"].([]any)) != 1 {
		t.Fatalf("tenant me: %v", me)
	}
	_, me, _ = c.doT(prov, tB, "GET", "/api/v1/auth/me", "")
	if me["provider"] != true || me["tenant_id"] != nil || me["tenant"] != tB || len(me["tenants"].([]any)) != 3 {
		t.Fatalf("provider me: %v", me)
	}

	// Audit: one chain per tenant, the provider's own, each verifying.
	auditHas := func(token, tenant, path, action string) bool {
		t.Helper()
		_, page, _ := c.doT(token, tenant, "GET", path, "")
		for _, e := range page["entries"].([]any) {
			if m := e.(map[string]any); m["action"].(string)+"/"+m["result"].(string) == action {
				return true
			}
		}
		return false
	}
	if !auditHas(audA, "", "/api/v1/audit", "devices.create/success") || auditHas(adminB, "", "/api/v1/audit", "devices.create/success") {
		t.Fatal("tenant audit chains are not separate")
	}
	if auditHas(prov, "", "/api/v1/audit", "devices.create/success") || !auditHas(prov, tA, "/api/v1/audit", "devices.create/success") {
		t.Fatal("the provider reads a tenant's chain in that tenant only")
	}
	if !auditHas(prov, "", "/api/v1/provider/audit", "tenants.create/success") || auditHas(audA, "", "/api/v1/audit", "tenants.create/success") {
		t.Fatal("tenant management is in the provider's chain")
	}
	if !auditHas(adminB, "", "/api/v1/audit", "groups.delete/failure") {
		t.Fatal("tenant B's refused delete is not in its chain")
	}
	for _, q := range []struct{ token, tenant, path string }{{audA, "", "/api/v1/audit/verify"}, {adminB, "", "/api/v1/audit/verify"}, {prov, "", "/api/v1/provider/audit/verify"}} {
		if _, v, _ := c.doT(q.token, q.tenant, "GET", q.path, ""); v["valid"] != true || v["entries"].(float64) < 1 {
			t.Fatalf("verify %s: %v", q.path, v)
		}
	}

	// A disabled tenant's tokens stop working; a tenant with devices cannot be deleted.
	code, body, _ = c.doT(prov, "", "PUT", "/api/v1/tenants/"+tA, `{"name":"Acme","disabled":true}`)
	expect("disable tenant A", code, 200, body, "")
	code, body, _ = c.doT(adminA, "", "GET", "/api/v1/devices", "")
	expect("disabled tenant's token", code, 401, body, "auth.invalid")
	code, body, _ = c.doT(prov, "", "DELETE", "/api/v1/tenants/"+tA, "")
	expect("delete a tenant with devices", code, 409, body, "resource.conflict")
	code, body, _ = c.doT(adminB, "", "DELETE", "/api/v1/tenants/"+tB, "")
	expect("tenant admin deletes its tenant", code, 403, body, "auth.provider_only")
}
