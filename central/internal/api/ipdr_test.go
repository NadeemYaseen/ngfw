package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/ipdrhost"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/authn"
)

// records answers every query with nothing but remembers which devices were searched.
type records struct{ devices []string }

func (q *records) Query(_ context.Context, _ string, params map[string]string, _ any) error {
	q.devices = append(q.devices, params["devices"])
	return nil
}

func TestIPDRIntegration(t *testing.T) {
	pool := pgtest.Migrated(t)
	st := store.New(pool)
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	q := &records{}
	svc, err := ipdrhost.New(ctx, ipdrhost.Options{Store: st, Box: box, Query: q, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", IPDR: svc})
	srv.limiter.burst = 1000
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = orig })

	other, err := st.CreateTenant(tenancy.AllTenants(ctx), store.TenantInput{Name: "other"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	octx := tenancy.Tenant(context.Background(), other.ID)
	const pw = "correct horse battery staple"
	hash, _ := authn.HashPassword(pw)
	user := func(c context.Context, name, role string) {
		t.Helper()
		if _, err := st.CreateUser(c, name, "", "", hash, "test", []store.Binding{{Role: role}}); err != nil {
			t.Fatal(err)
		}
	}
	user(provCtx, "root", "admin")
	user(provCtx, "ops", "operator")
	user(provCtx, "ben", "ipdr")
	user(provCtx, "eva", "ipdr")
	user(octx, "olga", "admin")
	d1, err := st.CreateDevice(ctx, store.DeviceInput{ID: "aaaaaaaa-0000-4000-8000-000000000001", Name: "fw1"})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := st.CreateDevice(octx, store.DeviceInput{ID: "aaaaaaaa-0000-4000-8000-000000000002", Name: "fw2"})
	if err != nil {
		t.Fatal(err)
	}
	// The role cannot be held for one device group.
	g, _ := st.CreateGroup(ctx, "g", "")
	if _, err := st.CreateUser(provCtx, "x", "", "", hash, "test", []store.Binding{{Role: "ipdr", GroupID: &g.ID}}); err == nil {
		t.Error("a group-scoped ipdr role was accepted")
	}

	in := func(name string) *browser {
		b := newBrowser(t, ts.URL)
		if code, out := b.login(name, pw, ""); code != 200 {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		return b
	}
	root, ops, ben, eva, olga := in("root"), in("ops"), in("ben"), in("eva"), in("olga")

	// The role reaches IPDR and its own account, and nothing else; operators do not reach IPDR.
	for path, want := range map[string]int{"/api/v1/ipdr/me": 200, "/api/v1/auth/me": 200, "/api/v1/devices": 403, "/api/v1/audit": 403, "/api/v1/ipdr/settings": 403} {
		if code, _, _ := ben.do("GET", path, "", nil); code != want {
			t.Errorf("ben %s: %d, want %d", path, code, want)
		}
	}
	if code, _, _ := ops.do("GET", "/api/v1/ipdr/me", "", nil); code != 403 {
		t.Errorf("operator: %d", code)
	}

	// Branding is public and per tenant.
	if code, _, _ := olga.csrfDo("PUT", "/api/v1/ipdr/settings", `{"organisation":"Other ISP"}`); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	anon := newBrowser(t, ts.URL)
	if _, b, _ := anon.do("GET", "/api/v1/ipdr/branding", "", map[string]string{TenantHeader: other.ID}); b["organisation"] != "Other ISP" {
		t.Errorf("branding: %v", b)
	}
	if _, b, _ := anon.do("GET", "/api/v1/ipdr/branding", "", nil); b["organisation"] != "" {
		t.Errorf("default branding: %v", b)
	}

	// A case is its owner's, its assignees' and the administrators'.
	code, v, _ := ben.csrfDo("POST", "/api/v1/ipdr/cases", fmt.Sprintf(`{"title":"Letter 7","due":%d}`, time.Now().Add(time.Hour).UnixMilli()))
	if code != 200 {
		t.Fatalf("case: %d %v", code, v)
	}
	cs := v["case"].(map[string]any)
	id := cs["id"].(string)
	if want := fmt.Sprintf("%d-0001", time.Now().UTC().Year()); cs["number"] != want {
		t.Errorf("number %v, want %s", cs["number"], want)
	}
	see := func(b *browser) int { c, _, _ := b.do("GET", "/api/v1/ipdr/cases/"+id, "", nil); return c }
	if a, b, c := see(eva), see(root), see(olga); a != 404 || b != 200 || c != 404 {
		t.Errorf("eva %d, root %d, olga %d", a, b, c)
	}
	if code, out, _ := ben.csrfDo("PATCH", "/api/v1/ipdr/cases/"+id, `{"revision":1,"assignees":["ops"]}`); code != 400 {
		t.Errorf("an operator was assigned: %d %v", code, out)
	}
	if code, out, _ := ben.csrfDo("PATCH", "/api/v1/ipdr/cases/"+id, `{"revision":1,"assignees":["eva"]}`); code != 200 {
		t.Errorf("assign: %d %v", code, out)
	}
	if code, _, _ := ben.csrfDo("PATCH", "/api/v1/ipdr/cases/"+id, `{"revision":1,"status":"closed"}`); code != 409 {
		t.Errorf("an old revision was accepted: %d", code)
	}
	if see(eva) != 200 {
		t.Error("the assignee does not see the case")
	}
	if due, err := st.IPDRCasesDue(ctx, 1); err != nil || len(due) != 1 {
		t.Errorf("due: %v %v", due, err)
	}

	// A search looks in the tenant's devices only, and its evidence verifies.
	code, v, _ = ben.csrfDo("POST", "/api/v1/ipdr/searches", fmt.Sprintf(`{"case_id":%q,"requests":[{"kind":"public","address":"203.0.113.5","port":1024,"at":%d}]}`, id, time.Now().Add(-time.Hour).UnixMilli()))
	if code != 200 || v["search"].(map[string]any)["status"] != "done" {
		t.Fatalf("search: %d %v", code, v)
	}
	for _, d := range q.devices {
		if !strings.Contains(d, d1.ID) || strings.Contains(d, d2.ID) {
			t.Fatalf("searched %s", d)
		}
	}
	sid := v["search"].(map[string]any)["id"].(string)
	resp, err := ben.c.Get(ts.URL + "/api/v1/ipdr/searches/" + sid + "/files/json")
	if err != nil {
		t.Fatal(err)
	}
	var file json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&file)
	_ = resp.Body.Close()
	if code, v, _ := eva.csrfDo("POST", "/api/v1/ipdr/verify", string(file)); code != 200 || v["valid"] != true || v["known"] != true {
		t.Errorf("verify: %d %v", code, v)
	}
	if _, v, _ := eva.csrfDo("POST", "/api/v1/ipdr/verify", strings.Replace(string(file), "203.0.113.5", "203.0.113.6", 1)); v["valid"] != false {
		t.Errorf("a changed file verified: %v", v)
	}
	if code, _, _ := olga.do("GET", "/api/v1/ipdr/searches/"+sid, "", nil); code != 404 {
		t.Errorf("another tenant reads the search: %d", code)
	}
	es, err := st.ListAudit(tenancy.AllTenants(ctx), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	def, _ := st.ListAudit(ctx, 0, 100)
	found := false
	for _, e := range append(es, def...) {
		found = found || e.Action == "ipdr.search" && strings.Contains(string(e.Detail), sid)
	}
	if !found {
		t.Errorf("the search is not in the audit log")
	}

	// Customers.
	if code, v, _ := root.csrfDo("POST", "/api/v1/ipdr/contacts", `{"contacts":{"Alice":{"name":"Alice Smith"}}}`); code/100 != 2 {
		t.Errorf("contacts: %d %v", code, v)
	}
	if names, err := st.IPDR().FindContacts(ctx, "SMITH"); err != nil || len(names) != 1 || names[0] != "alice" {
		t.Errorf("find: %v %v", names, err)
	}
	if names, _ := st.IPDR().FindContacts(octx, "smith"); len(names) != 0 {
		t.Errorf("another tenant's customers: %v", names)
	}

	// Cases and searches stay.
	for _, sql := range []string{`DELETE FROM ipdr_cases`, `DELETE FROM ipdr_searches`} {
		if _, err := pool.Exec(ctx, sql); err == nil {
			t.Errorf("%s worked", sql)
		}
	}
	// A second replica signs with the same key.
	again, err := ipdrhost.New(ctx, ipdrhost.Options{Store: st, Box: box, Query: q, Version: "test"})
	if err != nil || again == nil {
		t.Fatal(err)
	}
}
