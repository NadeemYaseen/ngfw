package alerting

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chtest"
)

func TestQueryParams(t *testing.T) {
	ok := map[string]string{
		`{"query":{"metric":"bytes_down","threshold":5e9,"app":"YouTube"}}`:                     `"op":"above"`,
		`{"query":{"metric":"connections","op":"below","threshold":1},"window_minutes":30}`:     `"per":"device"`,
		`{"query":{"metric":"bytes","threshold":1e9,"per":"client","client":"10.0.0.0/8"}}`:     `"window_minutes":15`,
		`{"query":{"metric":"ids_alerts","threshold":0,"severity":1,"zone":"dmz"}}`:             `"severity":1`,
		`{"query":{"metric":"ids_alerts","threshold":5}}`:                                       `"severity":4`,
		`{"query":{"metric":"blocked","threshold":10,"site":"*.Casino.example","per":"fleet"}}`: `"site":"casino.example"`,
	}
	for in, want := range ok {
		p, err := ParseParams("telemetry_query", json.RawMessage(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if b, _ := json.Marshal(p); !strings.Contains(string(b), want) {
			t.Errorf("%s: %s lacks %s", in, b, want)
		}
	}
	for in, why := range map[string]string{
		`{}`: "no query",
		`{"query":{"metric":"rows","threshold":1}}`:                                  "unknown metric",
		`{"query":{"metric":"bytes","threshold":-1}}`:                                "negative threshold",
		`{"query":{"metric":"bytes","threshold":1,"op":"equals"}}`:                   "bad op",
		`{"query":{"metric":"bytes","threshold":1,"per":"client","op":"below"}}`:     "below per client",
		`{"query":{"metric":"clients","threshold":1,"per":"client"}}`:                "clients per client",
		`{"query":{"metric":"bytes","threshold":1,"app":"a'; DROP TABLE flows --"}}`: "app with quotes",
		`{"query":{"metric":"bytes","threshold":1,"site":"a b"}}`:                    "bad site",
		`{"query":{"metric":"bytes","threshold":1,"client":"10.0.0.0/40"}}`:          "bad client",
		`{"query":{"metric":"bytes","threshold":1,"port":70000}}`:                    "bad port",
		`{"query":{"metric":"ids_alerts","threshold":1,"app":"TLS"}}`:                "app on ids_alerts",
		`{"query":{"metric":"bytes","threshold":1,"severity":2}}`:                    "severity on flows",
		`{"query":{"metric":"bytes","threshold":1},"minutes":5}`:                     "other params",
		`{"query":{"metric":"bytes","threshold":1},"window_minutes":2000}`:           "window",
		`{"query":{"metric":"bytes","threshold":1,"sql":"SELECT 1"}}`:                "unknown field",
	} {
		if _, err := ParseParams("telemetry_query", json.RawMessage(in)); err == nil {
			t.Errorf("%s accepted: %s", why, in)
		}
	}
	if _, err := ParseParams("device_offline", json.RawMessage(`{"query":{"metric":"bytes","threshold":1}}`)); err == nil {
		t.Error("query on another kind accepted")
	}
	// User values travel as parameters only.
	q := Query{Metric: "bytes_down", App: "You'Tube", Zone: "guest", Client: "10.0.0.0/24", Port: 443, Site: "example.com", Per: "client", Op: "above", Threshold: 5}
	sql, params := q.sql([]string{"d1"}, 60)
	for _, v := range []string{"You'Tube", "guest", "example.com", "10.0.0.0"} {
		if strings.Contains(sql, v) {
			t.Errorf("%q in the statement: %s", v, sql)
		}
	}
	if params["app"] != "You'Tube" || params["w"] != "60" || params["devs"] != "['d1']" || params["thr"] != "5" {
		t.Errorf("params %v", params)
	}
}

func chExec(t *testing.T, base, sql string) {
	t.Helper()
	resp, err := http.Post(base+"/?"+url.Values{"query": {sql}}.Encode(), "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 {
		t.Fatalf("%s\n-> %s", sql, b)
	}
}

// TestTelemetryQueryRules needs GENCORE_PG_URL and GENCORE_CH_URL (it recreates gencore).
func TestTelemetryQueryRules(t *testing.T) {
	base := strings.TrimRight(os.Getenv("GENCORE_CH_URL"), "/")
	if base == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, base)
	ctx := tenancy.Default(context.Background())
	st := store.New(pgtest.Migrated(t))
	chExec(t, base, "DROP DATABASE IF EXISTS gencore SYNC")
	if _, err := chmigrate.Migrate(ctx, chmigrate.Config{URL: base}, migrations.ClickHouse, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	east, _ := st.CreateGroup(ctx, "east", "")
	active := "active"
	a, b, c := "6f1c2a3e-1b2c-4d5e-8f90-0000000000a1", "6f1c2a3e-1b2c-4d5e-8f90-0000000000b2", "6f1c2a3e-1b2c-4d5e-8f90-0000000000c3"
	for _, d := range []struct {
		id, name string
		group    *string
	}{{a, "edge-a", &east.ID}, {b, "edge-b", nil}, {c, "edge-c", &east.ID}} {
		if _, err := st.CreateDevice(ctx, store.DeviceInput{ID: d.id, Name: d.name}); err != nil {
			t.Fatal(err)
		}
		_, _ = st.UpdateDevice(ctx, d.id, store.DevicePatch{Status: &active, GroupID: d.group})
	}
	ts := time.Now().UTC().Add(-2 * time.Minute).Format("2006-01-02 15:04:05")
	old := time.Now().UTC().Add(-3 * time.Hour).Format("2006-01-02 15:04:05")
	flow := func(at, dev, zone, dir, src, dst string, sport, dport int, app, sni, verdict string, bytes int) string {
		in, out := zone, "wan"
		if dir == "rev" {
			in, out = "wan", zone
		}
		return fmt.Sprintf("(toDateTime64('%s', 3, 'UTC'), now64(3), now64(3), '%s', '%s', '%s', '%s', 4, 6, toIPv6('%s'), toIPv6('%s'), %d, %d, 1, %d, '%s', '%s', 'Media', '%s', [], '', 'vpp')",
			at, dev, in, out, dir, src, dst, sport, dport, bytes, verdict, app, sni)
	}
	chExec(t, base, "INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, app_category, sni, web_categories, client_user, exporter) VALUES "+strings.Join([]string{
		// edge-a, guest zone: 10.0.0.5 streams YouTube (8000 down), 10.0.0.6 a little (500 down).
		flow(ts, a, "guest", "fwd", "10.0.0.5", "142.250.1.1", 50000, 443, "TLS.YouTube", "www.youtube.com", "allow", 300),
		flow(ts, a, "guest", "rev", "142.250.1.1", "10.0.0.5", 443, 50000, "TLS.YouTube", "www.youtube.com", "allow", 8000),
		flow(ts, a, "guest", "rev", "142.250.1.1", "10.0.0.6", 443, 50001, "TLS.YouTube", "m.youtube.com", "allow", 500),
		flow(ts, a, "guest", "fwd", "10.0.0.5", "6.6.6.6", 50002, 443, "TLS", "casino.example", "deny", 60),
		// edge-b, lan: 3000 down of another app.
		flow(ts, b, "lan", "rev", "1.1.1.1", "10.1.0.9", 443, 50003, "TLS.Cloudflare", "one.one.one.one", "allow", 3000),
		// edge-a hours ago: outside every window.
		flow(old, a, "guest", "rev", "142.250.1.1", "10.0.0.5", 443, 50000, "TLS.YouTube", "www.youtube.com", "allow", 900000),
	}, ", "))
	chExec(t, base, fmt.Sprintf(`INSERT INTO gencore.ids_alerts (ts, device_id, in_zone, out_zone, src_addr, dst_addr, sid, signature, category, severity, action) VALUES
		(toDateTime64('%[1]s', 3, 'UTC'), '%[2]s', 'wan', 'dmz', toIPv6('203.0.113.9'), toIPv6('10.2.0.10'), 1, 'ET SCAN', 'Attempted Recon', 2, 'blocked'),
		(toDateTime64('%[1]s', 3, 'UTC'), '%[2]s', 'wan', 'dmz', toIPv6('203.0.113.9'), toIPv6('10.2.0.10'), 2, 'ET EXPLOIT', 'Attempted Admin', 1, 'blocked')`, ts, b))

	e := &Engine{St: st, CH: &ClickHouse{URL: base}, Log: slog.New(slog.DiscardHandler)}
	defer e.Close()
	type want struct{ subjects, message string }
	cases := []struct {
		name, params string
		group        *string
		want         want
	}{
		{"youtube per device", `{"query":{"metric":"bytes_down","threshold":5000,"app":"YouTube"},"window_minutes":10}`, nil,
			want{"edge-a=8500", "edge-a: download (app YouTube) 8.30 KB above 4.88 KB in 10 minutes"}},
		{"per client", `{"query":{"metric":"bytes","threshold":1000,"per":"client","zone":"guest"},"window_minutes":10}`, nil,
			want{"10.0.0.5 on edge-a=8360", ""}},
		{"client network", `{"query":{"metric":"bytes","threshold":0,"per":"client","client":"10.0.0.6/32"},"window_minutes":10}`, nil,
			want{"10.0.0.6 on edge-a=500", ""}},
		{"silent appliance in the group", `{"query":{"metric":"connections","op":"below","threshold":1},"window_minutes":10}`, &east.ID,
			want{"edge-c=0", "edge-c: connections 0 below 1 in 10 minutes"}},
		{"blocked site fleet-wide", `{"query":{"metric":"blocked","threshold":0,"site":"casino.example","per":"fleet"},"window_minutes":10}`, nil,
			want{"fleet=1", ""}},
		{"server port", `{"query":{"metric":"connections","threshold":0,"port":443,"zone":"guest"},"window_minutes":10}`, nil,
			want{"edge-a=2", ""}},
		{"ids severity 1 on dmz", `{"query":{"metric":"ids_alerts","threshold":0,"severity":1,"zone":"dmz"},"window_minutes":10}`, nil,
			want{"edge-b=1", "edge-b: IDS alerts (zone dmz, severity 1 or worse) 1 above 0 in 10 minutes"}},
		{"ids against a server network", `{"query":{"metric":"ids_alerts","threshold":1,"client":"10.2.0.0/16"},"window_minutes":10}`, nil,
			want{"edge-b=2", ""}},
		{"distinct clients", `{"query":{"metric":"clients","threshold":1},"window_minutes":10}`, nil,
			want{"edge-a=2", ""}},
		{"old traffic is outside the window", `{"query":{"metric":"bytes_down","threshold":100000},"window_minutes":60}`, nil,
			want{"", ""}},
	}
	for _, tc := range cases {
		p, err := ParseParams("telemetry_query", json.RawMessage(tc.params))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		r := store.AlertRule{Name: tc.name, Kind: "telemetry_query", GroupID: tc.group}
		subs, err := e.match(ctx, r, p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, s := range subs {
			got = append(got, fmt.Sprintf("%s=%.0f", s.Name, s.Value))
		}
		sort.Strings(got)
		if strings.Join(got, ",") != tc.want.subjects {
			t.Errorf("%s: subjects %v, want %s", tc.name, got, tc.want.subjects)
		}
		if tc.want.message != "" && len(subs) > 0 {
			if m := message(r, p, subs[0], "firing"); m != tc.want.message {
				t.Errorf("%s: message %q", tc.name, m)
			}
		}
	}

	// Through Evaluate: a stored rule fires once per client and links to its appliance.
	rule, err := st.SaveRule(ctx, "", store.AlertRule{Name: "heavy", Kind: "telemetry_query", Severity: "warning", Enabled: true,
		Params: json.RawMessage(`{"query":{"metric":"bytes","threshold":1000,"per":"client"},"window_minutes":10}`)})
	if err != nil {
		t.Fatal(err)
	}
	e.PublicURL = "https://central.example.com"
	if err := e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	firing, _ := st.FiringFor(ctx, rule.ID)
	var ids []string
	for id := range firing {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if strings.Join(ids, ",") != a+"/10.0.0.5,"+b+"/10.1.0.9" {
		t.Errorf("firing %v", ids)
	}
	n := e.notification(rule, Params{Query: &Query{Metric: "bytes", Op: "above"}}, store.Subject{ID: a + "/10.0.0.5", Name: "10.0.0.5 on edge-a"}, "firing")
	if n.Link != "https://central.example.com/devices/"+a {
		t.Errorf("link %q", n.Link)
	}
}
