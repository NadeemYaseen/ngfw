package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/flows"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

type nopWriter struct{}

func (nopWriter) Insert(context.Context, string, []byte) error { return nil }

func TestFlowSourcesAPI(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	col, err := flows.New(flows.Config{Store: st, Writer: nopWriter{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	poller := flows.NewSNMPPoller(st, OpenSNMP(box), slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test",
		Flows: FlowsOptions{Collector: col, SNMP: poller, Listen: FlowCollectorListen{NetFlow: ":2055"}}}))
	defer ts.Close()
	_, admin, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	_, op, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	call := func(token, method, path, body string) (int, map[string]any, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return resp.StatusCode, out, string(b)
	}
	// An exporter sends before it is registered: dropped and listed.
	from := netip.MustParseAddrPort("192.0.2.1:50000")
	v5 := make([]byte, 24+48)
	v5[1], v5[3] = 5, 1
	if rows := col.Handle(v5, from, "netflow"); rows != nil {
		t.Fatal("unregistered exporter stored")
	}
	code, status, raw := call(op, "GET", "/api/v1/flow-collector", "")
	if code != 200 || status["enabled"] != true || !strings.Contains(raw, `"address":"192.0.2.1"`) || !strings.Contains(raw, `"unknown_exporter":1`) {
		t.Fatalf("collector status: %d %s", code, raw)
	}

	for _, bad := range []string{
		`{"name":"r","addresses":[]}`,
		`{"name":"-r","addresses":["192.0.2.1"]}`,
		`{"name":"r","addresses":["not-an-ip"]}`,
		`{"name":"r","addresses":["224.0.0.1"]}`,
		`{"name":"r","addresses":["192.0.2.1"],"sampling_rate":-1}`,
		`{"name":"r","addresses":["192.0.2.1"],"interfaces":{"x":"lan"}}`,
		`{"name":"r","addresses":["192.0.2.1"],"interfaces":{"1":""}}`,
	} {
		if code, _, raw := call(admin, "POST", "/api/v1/flow-sources", bad); code != 422 {
			t.Errorf("%s: %d %s", bad, code, raw)
		}
	}
	if code, _, _ := call(op, "POST", "/api/v1/flow-sources", `{"name":"r","addresses":["192.0.2.1"]}`); code != 403 {
		t.Fatalf("operator creating a source: %d", code)
	}
	code, src, raw := call(admin, "POST", "/api/v1/flow-sources", `{"name":"edge-router","addresses":["192.0.2.1","::ffff:192.0.2.1","2001:db8::1"],"interfaces":{"3":"lan0"}}`)
	if code != 201 || src["enabled"] != true || !strings.Contains(raw, `"addresses":["192.0.2.1","2001:db8::1"]`) {
		t.Fatalf("create: %d %s", code, raw)
	}
	id := src["id"].(string)
	// Registering takes it off the unknown list and the collector accepts it.
	if _, _, raw := call(op, "GET", "/api/v1/flow-collector", ""); strings.Contains(raw, `"address":"192.0.2.1"`) {
		t.Fatalf("still unknown: %s", raw)
	}
	if rows := col.Handle(v5, from, "netflow"); len(rows) != 1 || rows[0].SourceID != id || rows[0].InIfName != "" {
		t.Fatalf("collector after registration: %+v", rows)
	}
	if code, _, raw := call(admin, "POST", "/api/v1/flow-sources", `{"name":"other","addresses":["2001:db8::1"]}`); code != 409 || !strings.Contains(raw, "2001:db8::1") {
		t.Fatalf("taken address: %d %s", code, raw)
	}
	if code, _, raw := call(admin, "PUT", "/api/v1/flow-sources/"+id, `{"name":"edge-router","addresses":["192.0.2.1"],"sampling_rate":512,"enabled":false}`); code != 200 || !strings.Contains(raw, `"sampling_rate":512`) || !strings.Contains(raw, `"enabled":false`) {
		t.Fatalf("update: %d %s", code, raw)
	}
	if rows := col.Handle(v5, from, "netflow"); rows != nil {
		t.Fatal("disabled source stored")
	}

	// SNMP: secrets sealed, never shown; omitted secrets kept; v3 needs both passphrases.
	if code, _, raw := call(admin, "PUT", "/api/v1/flow-sources/"+id+"/snmp", `{"version":"2c"}`); code != 422 {
		t.Fatalf("v2c without community: %d %s", code, raw)
	}
	code, _, raw = call(admin, "PUT", "/api/v1/flow-sources/"+id+"/snmp", `{"version":"2c","community":"s3cret-community","port":16161}`)
	if code != 200 || strings.Contains(raw, "s3cret") || strings.Contains(raw, "sealed\":\"") || !strings.Contains(raw, `"set":["community"]`) {
		t.Fatalf("set snmp: %d %s", code, raw)
	}
	if code, _, raw := call(admin, "PUT", "/api/v1/flow-sources/"+id+"/snmp", `{"version":"2c","port":161}`); code != 200 || !strings.Contains(raw, `"port":161`) {
		t.Fatalf("keep community: %d %s", code, raw)
	}
	f, _ := st.FlowSource(ctx, id)
	creds, err := OpenSNMP(box)(id, f.SNMP)
	if err != nil || creds.Community != "s3cret-community" || creds.Port != 161 {
		t.Fatalf("opened: %+v %v", creds, err)
	}
	if _, err := OpenSNMP(box)("6f1c2a3e-1b2c-4d5e-8f90-000000000000", f.SNMP); err == nil {
		t.Fatal("a secret opened for another source")
	}
	if code, _, raw := call(admin, "PUT", "/api/v1/flow-sources/"+id+"/snmp", `{"version":"3","user":"gc","auth_proto":"SHA256","priv_proto":"AES","auth_pass":"long-enough"}`); code != 422 {
		t.Fatalf("v3 without priv: %d %s", code, raw)
	}
	if code, _, raw := call(admin, "PUT", "/api/v1/flow-sources/"+id+"/snmp", `{"version":"3","user":"gc","auth_proto":"MD5","priv_proto":"AES","auth_pass":"long-enough","priv_pass":"long-enough"}`); code != 422 {
		t.Fatalf("v3 MD5: %d %s", code, raw)
	}
	if code, _, _ := call(op, "POST", "/api/v1/flow-sources/"+id+"/snmp/poll", ""); code != 202 {
		t.Fatalf("poll now: %d", code)
	}
	if code, _, _ := call(admin, "DELETE", "/api/v1/flow-sources/"+id+"/snmp", ""); code != 204 && code != 200 {
		t.Fatalf("delete snmp: %d", code)
	}
	if code, _, _ := call(op, "POST", "/api/v1/flow-sources/"+id+"/snmp/poll", ""); code != 409 {
		t.Fatalf("poll without snmp: %d", code)
	}
	if code, _, _ := call(op, "GET", "/api/v1/flow-sources/"+id+"/traffic", ""); code != 503 {
		t.Fatalf("traffic without ClickHouse: %d", code)
	}
	if code, _, _ := call(admin, "DELETE", "/api/v1/flow-sources/"+id, ""); code != 204 && code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _, raw := call(op, "GET", "/api/v1/flow-sources", ""); code != 200 || strings.TrimSpace(raw) != "[]" {
		t.Fatalf("list after delete: %d %s", code, raw)
	}
}
