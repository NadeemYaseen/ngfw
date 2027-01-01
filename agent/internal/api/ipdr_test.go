package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/ipdr"
)

type noRows struct{}

func (noRows) Query(context.Context, string, map[string]string, any) error { return nil }

// The ipdr role does its work and sees nothing else of the appliance.
func TestIPDRPortal(t *testing.T) {
	env := newEnv(t, true)
	u := env.login("ipdr", ipdrPW)
	if b := u.expect(http.MethodGet, "/api/v1/ipdr/me", nil, 503); errCode(t, b) != "ipdr.unavailable" {
		t.Fatalf("%s", b)
	}
	key, err := ipdr.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ipdr.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	files, err := ipdr.OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts := env.srv.opts
	opts.IPDR = ipdr.New(ipdr.Host{Engine: &ipdr.Engine{Q: noRows{}}, Store: files, Signer: signer, Name: func() string { return "fw" },
		Scope: func(context.Context) (ipdr.Scope, error) { return ipdr.Scope{Devices: []string{"d"}}, nil }})
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	env.ts.Config.Handler = srv.Handler()

	if m := decode[ipdr.Me](t, u.expect(http.MethodGet, "/api/v1/ipdr/me", nil, 200)); m.Name != "ipdr" || m.Admin {
		t.Errorf("%+v", m)
	}
	env.anon().expect(http.MethodGet, "/api/v1/ipdr/branding", nil, 200)
	req := map[string]any{"requests": []any{map[string]any{"kind": "public", "address": "203.0.113.5", "port": 1024, "at": 1795687200000}}}
	if b := u.expect(http.MethodPost, "/api/v1/ipdr/searches", req, 400); !strings.Contains(string(b), "reason") {
		t.Errorf("a search without a purpose: %s", b)
	}
	req["reason"] = "court order 7"
	r := decode[ipdr.SearchResult](t, u.expect(http.MethodPost, "/api/v1/ipdr/searches", req, 200))
	resp, pdf := u.do(http.MethodGet, "/api/v1/ipdr/searches/"+r.Search.ID+"/files/pdf", nil, nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/pdf" || !strings.HasPrefix(string(pdf), "%PDF") {
		t.Errorf("report: %d %v", resp.StatusCode, resp.Header)
	}
	for _, p := range []string{"/api/v1/config/running", "/api/v1/analytics/dashboard", "/api/v1/audit", "/api/v1/ipdr/settings", "/api/v1/ipdr/archive", "/api/v1/nat/cgnat"} {
		u.expect(http.MethodGet, p, nil, 403)
	}
	for _, who := range [][2]string{{"op", opPW}, {"aud", audPW}} {
		env.login(who[0], who[1]).expect(http.MethodGet, "/api/v1/ipdr/me", nil, 403)
	}
	admin := env.login("admin", adminPW)
	if m := decode[ipdr.Me](t, admin.expect(http.MethodGet, "/api/v1/ipdr/me", nil, 200)); !m.Admin {
		t.Errorf("%+v", m)
	}
	page := decode[AuditPage](t, admin.expect(http.MethodGet, "/api/v1/audit?limit=100", nil, 200))
	found := false
	for _, e := range page.Entries {
		if e.Action == "ipdr.search" && e.Status == 200 {
			found = e.Actor.Name == "ipdr" && strings.Contains(string(e.Detail), "court order 7")
		}
	}
	if !found {
		t.Error("the search is not in the audit log with its reason")
	}
	if !Allowed(appconfig.RoleIPDR, PermIPDR) || Allowed(appconfig.RoleIPDR, PermIPDRManage) {
		t.Error("grants")
	}
}
