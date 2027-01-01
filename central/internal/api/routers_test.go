package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/routers"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/authn"
)

func TestRoutersIntegration(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	rc := routers.New(routers.Config{SyslogAddr: ":5514", RADIUSAddr: ":1813", Store: st, Open: OpenRouterSecret(box)})
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", Routers: RoutersOptions{Collector: rc, NetFlow: ":2055"}})
	srv.limiter.burst = 1000
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = orig })
	const pw = "correct horse battery staple"
	hash, _ := authn.HashPassword(pw)
	for _, r := range []string{"admin", "operator", "ipdr"} {
		if _, err := st.CreateUser(provCtx, r, "", "", hash, "test", []store.Binding{{Role: r}}); err != nil {
			t.Fatal(err)
		}
		if r != "admin" {
			b := newBrowser(t, ts.URL)
			b.login(r, pw, "")
			if code, _, _ := b.do("GET", "/api/v1/ipdr-routers", "", nil); code != 403 {
				t.Errorf("%s: %d", r, code)
			}
		}
	}
	a := newBrowser(t, ts.URL)
	a.login("admin", pw, "")
	code, v, _ := a.csrfDo("POST", "/api/v1/ipdr-routers", `{"name":"mt1","addresses":["192.0.2.1"],"syslog":"mikrotik","api":{"user":"ipdr","password":"pa55"},"radius":true,"radius_secret":"s3cret"}`)
	if code != 201 {
		t.Fatalf("%d %v", code, v)
	}
	id := v["id"].(string)
	x, err := st.Router(ctx, id)
	if err != nil || x.Settings.API == nil || x.Settings.API.PasswordSealed == "" || strings.Contains(x.Settings.API.PasswordSealed, "pa55") || x.Settings.RADIUSSealed == "" {
		t.Fatalf("%+v %v", x.Settings, err)
	}
	_, list, _ := a.do("GET", "/api/v1/ipdr-routers", "", nil)
	if s := strings.ToLower(toJSON(list)); strings.Contains(s, "sealed") || !strings.Contains(s, `"syslog":":5514"`) {
		t.Errorf("list: %s", s)
	}
	// What the flow pages set stays; secrets left out stay.
	if code, v, _ := a.csrfDo("PUT", "/api/v1/flow-sources/"+id, `{"name":"mt1","addresses":["192.0.2.1"],"sampling_rate":10,"interfaces":{"1":"wan"}}`); code != 200 {
		t.Fatalf("%d %v", code, v)
	}
	if code, v, _ := a.csrfDo("PUT", "/api/v1/ipdr-routers/"+id, `{"name":"mt-1","addresses":["192.0.2.1"],"syslog":"mikrotik","api":{"user":"ipdr"},"radius":true}`); code != 200 {
		t.Fatalf("%d %v", code, v)
	}
	y, _ := st.Router(ctx, id)
	f, _ := st.FlowSource(ctx, id)
	if y.Settings.API.PasswordSealed != x.Settings.API.PasswordSealed || y.Settings.RADIUSSealed != x.Settings.RADIUSSealed || f.SamplingRate != 10 || f.Interfaces["1"] != "wan" || y.Name != "mt-1" {
		t.Errorf("%+v %+v", y, f)
	}
	for body, why := range map[string]string{
		`{"name":"mt1","addresses":["192.0.2.1"],"api":{"user":"ipdr","address":"198.51.100.1"}}`: "the password would go to another address",
		`{"name":"mt1","addresses":["198.51.100.1"],"api":{"user":"ipdr"}}`:                       "the password would go to another router",
		`{"name":"mt1","addresses":["192.0.2.1"],"syslog":"cisco"}`:                               "unknown maker",
		`{"name":"mt1","addresses":["192.0.2.1"],"nat_router":"` + tenancy.DefaultID + `"}`:       "no such NAT router",
	} {
		if code, _, _ := a.csrfDo("PUT", "/api/v1/ipdr-routers/"+id, body); code != 422 {
			t.Errorf("%s: %d", why, code)
		}
	}
	code, _, snips := a.do("GET", "/api/v1/ipdr-routers/"+id+"/config?address=192.0.2.10", "", nil)
	if s := toJSON(snips); code != 200 || !strings.Contains(s, "remote-port=5514") || strings.Contains(s, "pa55") || strings.Contains(s, "s3cret") {
		t.Errorf("config: %d %s", code, s)
	}
	if code, _, _ := a.csrfDo("DELETE", "/api/v1/ipdr-routers/"+id, ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
