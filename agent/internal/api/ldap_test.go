package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/gencore/ngfw/agent/internal/ldapdir"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// The LDAP lookup test (ADR-0152 §7): settings are checked first, a missing user is found=false,
// an unreachable directory 502; the logins report the directory's state.
func TestLDAPTestEndpoint(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	settings := map[string]any{"servers": []string{"ldaps://dc1.corp.example"}, "bind_dn": "CN=svc,DC=corp,DC=example",
		"bind_password": "secret://ldap-bind", "base_dn": "DC=corp,DC=example"}
	body := map[string]any{"ldap": settings, "user": "alice"}
	op.expect(http.MethodPost, "/api/v1/identity/ldap/test", body, 503)
	var got *appconfig.LDAP
	env.srv.opts.LDAPLookup = func(_ context.Context, l *appconfig.LDAP, user string) (ldapdir.Result, error) {
		got = l
		switch user {
		case "alice":
			return ldapdir.Result{DN: "CN=Alice,DC=corp,DC=example", Groups: []string{"Finance"}}, nil
		case "bob":
			return ldapdir.Result{}, ldapdir.ErrNotFound
		}
		return ldapdir.Result{}, fmt.Errorf("%w: dc1: connection refused", ldapdir.ErrUnavailable)
	}
	r := decode[LDAPTestResult](t, op.expect(http.MethodPost, "/api/v1/identity/ldap/test", body, 200))
	if !r.Found || r.DN == "" || !slices.Equal(r.Groups, []string{"Finance"}) || got == nil || got.BaseDN != "DC=corp,DC=example" {
		t.Fatalf("alice: %+v (settings %+v)", r, got)
	}
	body["user"] = "bob"
	if r = decode[LDAPTestResult](t, op.expect(http.MethodPost, "/api/v1/identity/ldap/test", body, 200)); r.Found || r.Groups == nil {
		t.Fatalf("bob: %+v", r)
	}
	body["user"] = "carol"
	if b := op.expect(http.MethodPost, "/api/v1/identity/ldap/test", body, 502); errCode(t, b) != "identity.ldap_failed" {
		t.Fatalf("unreachable: %s", b)
	}
	settings["servers"] = []string{"ldap://dc1.corp.example"} // plain LDAP
	if b := op.expect(http.MethodPost, "/api/v1/identity/ldap/test", body, 400); errCode(t, b) != "identity.ldap_invalid" {
		t.Fatalf("plain LDAP: %s", b)
	}
	body["user"] = ""
	op.expect(http.MethodPost, "/api/v1/identity/ldap/test", body, 400)

	env.srv.opts.Directory = func() *ldapdir.Status { return &ldapdir.Status{Cached: 3} }
	if l := decode[IdentityLogins](t, op.expect(http.MethodGet, "/api/v1/identity/logins", nil, 200)); l.Directory == nil || l.Directory.Cached != 3 {
		t.Fatalf("logins: %+v", l)
	}
}
