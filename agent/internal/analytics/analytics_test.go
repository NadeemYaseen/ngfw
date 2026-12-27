package analytics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeCH struct {
	mu      sync.Mutex
	queries []string
	params  []map[string]string
	methods []string
	fail    bool
}

func (f *fakeCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	q := r.URL.Query()
	f.queries = append(f.queries, q.Get("query"))
	f.methods = append(f.methods, r.Method)
	p := map[string]string{}
	for k, v := range q {
		if strings.HasPrefix(k, "param_") {
			p[strings.TrimPrefix(k, "param_")] = v[0]
		}
	}
	f.params = append(f.params, p)
	fail := f.fail
	f.mu.Unlock()
	if fail {
		http.Error(w, "Code: 60. DB::Exception: Table gencore.app_stats_1m does not exist", http.StatusNotFound)
		return
	}
	query := q.Get("query")
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.Contains(query, "FROM user_stats_1m") && strings.Contains(query, "AS addr"):
		_, _ = w.Write([]byte(`{"data":[{"addr":"::ffff:10.20.0.7","bytes":900,"flows":4,"last_seen":2000},{"addr":"2001:db8::7","bytes":100,"flows":1,"last_seen":1500}]}`))
	case strings.Contains(query, "FROM user_stats_1m") && strings.Contains(query, "AS app"):
		_, _ = w.Write([]byte(`{"data":[{"app":"TLS.YouTube","bytes":800,"flows":3}]}`))
	case strings.Contains(query, "FROM user_stats_1m") && strings.Contains(query, "AS ts"):
		_, _ = w.Write([]byte(`{"data":[{"ts":1000,"bytes":1000}]}`))
	case strings.Contains(query, "FROM user_stats_1m"):
		_, _ = w.Write([]byte(`{"data":[{"bytes":1000,"flows":5}]}`))
	case strings.Contains(query, "FROM file_events"):
		_, _ = w.Write([]byte(`{"data":[{"ts":1766800000000,"direction":"received","peer":"::ffff:203.0.113.80","peer_port":80,"app_proto":"http","filename":"/report.pdf","type":"PDF document, version 1.4","size":31,"state":"CLOSED","complete":true,"sha256":"360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285","host":"files.example","url":"/report.pdf","mail_from":""}]}`))
	case strings.Contains(query, "FROM email_events"):
		_, _ = w.Write([]byte(`{"data":[{"ts":2000,"server":"::ffff:203.0.113.25","port":25,"mail_from":"alice@corp.example","rcpt_to":["bob@partner.example"],"from":"Alice <alice@corp.example>","to":["bob@partner.example"],"cc":null,"subject":"Q4","attachments":["q4.pdf"]}]}`))
	case strings.Contains(query, "AS site"):
		_, _ = w.Write([]byte(`{"data":[{"site":"casino.example","hosts":["www.casino.example"],"categories":["gambling"],"first":1000,"last":2000,"bytes":500,"flows":3,"blocked":3}]}`))
	case strings.Contains(query, "ARRAY JOIN web_categories"):
		_, _ = w.Write([]byte(`{"data":[{"category":"gambling","bytes":500,"flows":3,"blocked":3}]}`))
	case strings.Contains(query, "AS zone"):
		_, _ = w.Write([]byte(`{"data":[{"t":1000,"zone":"lan","bps":800},{"t":1000,"zone":"wan","bps":200},{"t":2000,"zone":"lan","bps":900},{"t":2000,"zone":"wan","bps":100}]}`))
	case strings.Contains(query, "FROM app_stats_1m") && strings.Contains(query, "AS label"):
		_, _ = w.Write([]byte(`{"data":[{"label":"TLS.YouTube","value":5000},{"label":"Unknown","value":10}]}`))
	case strings.Contains(query, "FROM country_stats_1m") && strings.Contains(query, "AS label"):
		_, _ = w.Write([]byte(`{"data":[{"label":"US","value":9500},{"label":"GB","value":200}]}`))
	case strings.Contains(query, "FROM client_stats_1m") && strings.Contains(query, "AS label"):
		_, _ = w.Write([]byte(`{"data":[{"label":"::ffff:10.20.10.5","value":4000},{"label":"2001:db8::5","value":3}]}`))
	case strings.Contains(query, "FROM ids_alerts") && strings.Contains(query, "signature"):
		_, _ = w.Write([]byte(`{"data":[{"ts":1763283600123,"severity":1,"signature":"ET EXPLOIT x","category":"Attempted Admin","src":"::ffff:203.0.113.9","dst":"::ffff:10.20.10.5","dst_port":445,"action":"blocked","sid":2024217}]}`))
	default:
		_, _ = w.Write([]byte(`{"data":[{"bytes_window":5010,"flows_window":12,"sessions_window":6,"alerts_24h":1,"blocked_24h":7,"active_clients":2}]}`))
	}
}

func client(t *testing.T, ch *fakeCH) *Client {
	t.Helper()
	srv := httptest.NewServer(ch)
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDashboard(t *testing.T) {
	ch := &fakeCH{}
	c := client(t, ch)
	d, err := c.Dashboard(context.Background(), "1h")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Traffic) != 2 || d.Traffic[0].Name != "lan" || len(d.Traffic[0].Points) != 2 || d.Totals.CurrentBps != 1000 {
		t.Fatalf("traffic = %+v current=%v", d.Traffic, d.Totals.CurrentBps)
	}
	if d.TopApps[0].Label != "TLS.YouTube" || d.TopClients[0].Label != "10.20.10.5" || d.TopClients[1].Label != "2001:db8::5" {
		t.Fatalf("top = %+v %+v", d.TopApps, d.TopClients)
	}
	if len(d.Alerts) != 1 || d.Alerts[0].Src != "203.0.113.9" || d.Alerts[0].Action != "blocked" {
		t.Fatalf("alerts = %+v", d.Alerts)
	}
	if d.Totals.Blocked24h != 7 || d.Totals.Alerts24h != 1 || d.Totals.BytesWindow != 5010 || d.Totals.ActiveClients != 2 || d.Totals.SessionsWindow != 6 {
		t.Fatalf("totals = %+v", d.Totals)
	}
	// Every query is a GET (read-only) bound to this device, with no caller text in the SQL.
	if len(d.TopCountries) != 2 || d.TopCountries[0].Label != "US" || d.TopCountries[0].Value != 9500 {
		t.Fatalf("countries = %+v", d.TopCountries)
	}
	if len(ch.queries) != 6 {
		t.Fatalf("queries = %d", len(ch.queries))
	}
	for i, q := range ch.queries {
		if ch.methods[i] != http.MethodGet || ch.params[i]["device"] != "dev-1" || !strings.Contains(q, "{device:String}") {
			t.Fatalf("query %d not parameterised: %s %v", i, ch.methods[i], ch.params[i])
		}
	}
}

func TestWindowsAndErrors(t *testing.T) {
	ch := &fakeCH{}
	c := client(t, ch)
	if _, err := c.Dashboard(context.Background(), "1h; DROP TABLE flows"); !errors.Is(err, ErrBadWindow) {
		t.Fatalf("bad window: %v", err)
	}
	if len(ch.queries) != 0 {
		t.Fatal("a bad window must not reach ClickHouse")
	}
	ch.fail = true
	_, err := c.Dashboard(context.Background(), "15m")
	var qe *QueryError
	if !errors.As(err, &qe) || qe.Status != 404 {
		t.Fatalf("clickhouse error: %v", err)
	}
	if bucketFor(15) != 60 || bucketFor(1440) != 900 || bucketFor(10080) != 10800 {
		t.Fatalf("buckets: %d %d %d", bucketFor(15), bucketFor(1440), bucketFor(10080))
	}
	if _, err := New(Config{URL: "clickhouse:8123"}); err == nil {
		t.Fatal("bad url accepted")
	}
}

func TestClientWeb(t *testing.T) {
	ch := &fakeCH{}
	c := client(t, ch)
	w, err := c.ClientWeb(context.Background(), "10.20.0.7", "365d", "Casino", "gambling", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Sites) != 1 || w.Sites[0].Site != "casino.example" || w.Sites[0].Blocked != 3 || w.Categories[0].Category != "gambling" {
		t.Fatalf("web = %+v", w)
	}
	// Flows are kept 30 days: a longer window is cut, and said so. Caller text is bound.
	if w.DetailWindow != "30d" || ch.params[0]["minutes"] != "43200" || ch.params[0]["text"] != "casino" || ch.params[0]["category"] != "gambling" {
		t.Fatalf("params = %v detail %q", ch.params[0], w.DetailWindow)
	}
	// An address as the name is its own site, not the last two octets (checked in clickhouse
	// local 25.8: 10.2.0.10 → 10.2.0.10, www.example.co.uk → example.co.uk, localhost → localhost).
	if q := ch.queries[0]; !strings.Contains(q, "isIPv4String(sni)") || !strings.Contains(q, "isIPv6String(") {
		t.Fatalf("site of an address not kept whole: %s", q)
	}
	if _, err := c.ClientWeb(context.Background(), "10.20.0.7", "24h", "", "x'); DROP", 0); !errors.Is(err, ErrBadFilter) {
		t.Fatalf("bad category: %v", err)
	}
}

// TestClientEmail (ADR-0149): the sender's messages; addresses unmapped, empty lists not null,
// the window cut to the 30 days kept.
func TestClientEmail(t *testing.T) {
	ch := &fakeCH{}
	c := client(t, ch)
	e, err := c.ClientEmail(context.Background(), "192.168.1.20", "365d", "Bob@", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Messages) != 1 || e.Messages[0].Server != "203.0.113.25" || e.Messages[0].Subject != "Q4" || e.Messages[0].Cc == nil || e.DetailWindow != "30d" {
		t.Fatalf("email = %+v", e)
	}
	if p := ch.params[0]; p["minutes"] != "43200" || p["text"] != "bob@" || p["ip"] != "::ffff:192.168.1.20" || p["limit"] != "200" {
		t.Fatalf("params = %v", p)
	}
	if _, err := c.ClientEmail(context.Background(), "", "24h", "", 0); !errors.Is(err, ErrBadFilter) {
		t.Fatalf("no ip: %v", err)
	}
}

func TestClientFiles(t *testing.T) {
	ch := &fakeCH{}
	c := client(t, ch)
	a, err := c.ClientFiles(context.Background(), "192.168.1.20", "7d", "REPORT", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Files) != 1 || a.Files[0].Peer != "203.0.113.80" || a.Files[0].Direction != "received" || !a.Files[0].Complete || a.DetailWindow != "" {
		t.Fatalf("files = %+v", a)
	}
	if p := ch.params[0]; p["minutes"] != "10080" || p["text"] != "report" || p["ip"] != "::ffff:192.168.1.20" || p["limit"] != "200" {
		t.Fatalf("params = %v", p)
	}
	if _, err := c.ClientFiles(context.Background(), "", "24h", "", 0); !errors.Is(err, ErrBadFilter) {
		t.Fatalf("no ip: %v", err)
	}
}

// One user's rollup (TEL-07): every address the user's traffic came from, a year at most.
func TestUserDetail(t *testing.T) {
	ch := &fakeCH{}
	c := client(t, ch)
	d, err := c.UserDetail(context.Background(), "alice", "365d")
	if err != nil {
		t.Fatal(err)
	}
	if d.Bytes != 1000 || d.Flows != 5 || len(d.Apps) != 1 || len(d.Timeline) != 1 || len(d.Monthly) != 1 ||
		len(d.Addresses) != 2 || d.Addresses[0].Addr != "10.20.0.7" || d.Addresses[1].Addr != "2001:db8::7" {
		t.Fatalf("detail = %+v", d)
	}
	for _, p := range ch.params {
		if p["user"] != "alice" || p["minutes"] != "525600" {
			t.Fatalf("params = %v", p)
		}
	}
	if _, err := c.UserDetail(context.Background(), "", "24h"); !errors.Is(err, ErrBadFilter) {
		t.Fatalf("no user: %v", err)
	}
	if _, err := c.UserDetail(context.Background(), "bob\x00", "24h"); !errors.Is(err, ErrBadFilter) {
		t.Fatalf("control character: %v", err)
	}
}
