// Package integration holds tests that need real external services. They are skipped unless the
// service address is given in the environment:
//
//	GENCORE_CH_URL=http://127.0.0.1:8123 go test ./agent/internal/integration/
//
// The ClickHouse test applies central/migrations/clickhouse/*.sql to a throwaway database server,
// writes rows through the agent's telemetry sink using the real row types of the IPFIX collector,
// the EVE consumer and the health source, and runs the dashboard query catalogue against them.
package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/eve"
	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/chschema"
)

func chURL(t *testing.T) string {
	u := os.Getenv("GENCORE_CH_URL")
	if u == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	return u
}

func exec(t *testing.T, base, sql string) string {
	t.Helper()
	resp, err := http.Post(base+"/?"+url.Values{"query": {sql}}.Encode(), "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s\n-> %s", sql, b)
	}
	return string(b)
}

// applySchema runs every migration statement. With GENCORE_CH_CLUSTER set, GENCORE_CH_URL is a
// node of that cluster and the statements are rewritten for it, so the same tests check the
// queries over Distributed tables (CEN-06, ADR-0107).
func applySchema(t *testing.T, base string) {
	t.Helper()
	files, _ := filepath.Glob("../../../central/migrations/clickhouse/*.sql")
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatal("no migrations found")
	}
	cluster := os.Getenv("GENCORE_CH_CLUSTER")
	rewrite := func(stmt string) []string { return []string{stmt} }
	if cluster != "" {
		exec(t, base, "DROP DATABASE IF EXISTS gencore ON CLUSTER "+cluster+" SYNC")
		exec(t, base, "DROP DATABASE IF EXISTS "+chschema.LocalDB+" ON CLUSTER "+cluster+" SYNC")
		rewrite = func(stmt string) []string {
			out, err := chschema.ClusterStatements(stmt, cluster)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
	} else {
		exec(t, base, "DROP DATABASE IF EXISTS gencore SYNC")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range chschema.Statements(string(b)) {
			for _, s := range rewrite(stmt) {
				exec(t, base, s)
			}
		}
	}
}

func TestTelemetryRowsAndDashboardQueries(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	stamp := now.Format("2006-01-02T15:04:05.000Z07:00")
	write := func(table string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(j)
			b.WriteByte('\n')
		}
		if err := sink.Write(ctx, table, []byte(b.String()), len(rows)); err != nil {
			t.Fatalf("insert %s: %v", table, err)
		}
	}

	flow := func(src, app, zone, verdict string, bytes uint64) ipfix.FlowRow {
		return ipfix.FlowRow{
			TS: stamp, FlowStart: stamp, FlowEnd: stamp, DeviceID: "dev-1", SessionID: 42, InIf: "eth1", OutIf: "wan0",
			InZone: zone, OutZone: "wan", Direction: "fwd", IPVersion: 4, Proto: 6, SrcAddr: "::ffff:" + src, DstAddr: "::ffff:1.1.1.1",
			SrcPort: 51000, DstPort: 443, NATSrcAddr: "::", NATDstAddr: "::", Packets: 10, Bytes: bytes, Verdict: verdict,
			App: app, AppCategory: "Web", DPIRisks: []string{"TLS_MISSING_SNI"}, Exporter: "vpp",
		}
	}
	write("flows",
		flow("10.20.10.5", "TLS.YouTube", "lan", "allow", 9000),
		flow("10.20.10.6", "TLS.Cloudflare", "lan", "allow", 1000),
		flow("10.20.10.6", "", "dmz", "deny", 60),
	)
	write("ids_alerts", eve.AlertRow{
		TS: stamp, DeviceID: "dev-1", FlowID: 7, SrcAddr: "::ffff:203.0.113.9", DstAddr: "::ffff:10.20.10.5", SrcPort: 4444, DstPort: 445,
		Proto: "TCP", AppProto: "smb", SID: 2024217, GID: 1, Rev: 3, Signature: "ET EXPLOIT test", Category: "Attempted Admin",
		Severity: 1, Action: "blocked", Ruleset: "et-open", Metadata: map[string]string{"k": "v"}, PayloadPrintable: "x", Raw: "{}",
	})
	write("dns_events", eve.DNSRow{TS: stamp, DeviceID: "dev-1", SrcAddr: "::ffff:10.20.10.5", DstAddr: "::ffff:9.9.9.9", Query: "example.com", QType: "A", RCode: "NOERROR", Answers: []string{"93.184.216.34"}, TTL: 60})
	write("tls_events", eve.TLSRow{TS: stamp, DeviceID: "dev-1", SrcAddr: "::ffff:10.20.10.5", DstAddr: "::ffff:1.1.1.1", DstPort: 443, SNI: "one.one.one.one", Version: "TLS 1.3", CertFingerprint: strings.Repeat("ab", 20), CertNotBefore: "2026-01-01T00:00:00Z", CertNotAfter: "2027-01-01T00:00:00Z", Risks: []string{}})
	write("http_events", eve.HTTPRow{TS: stamp, DeviceID: "dev-1", SrcAddr: "::ffff:10.20.10.5", DstAddr: "::ffff:203.0.113.9", DstPort: 80, Host: "example.org", URL: "/", Method: "GET", Status: 200})
	write("client_identity", identity.Row{DeviceID: "dev-1", IP: "::ffff:10.20.10.5", UpdatedAt: stamp, MAC: "52:54:00:12:34:56", Hostname: "printer", UserSource: "dhcp", VLAN: 10, Zone: "lan", ValidUntil: now.Add(12 * time.Hour).Format("2006-01-02T15:04:05.000Z07:00")})
	write("device_health", telemetry.HealthRow{TS: now.Format(time.RFC3339), DeviceID: "dev-1", Metric: "if.rx_bytes", Labels: map[string]string{"if": "eth0"}, Value: 100})

	for table, want := range map[string]string{"flows": "3", "ids_alerts": "1", "dns_events": "1", "tls_events": "1", "http_events": "1", "device_health": "1", "client_identity": "1", "app_stats_1m": "3", "client_stats_1m": "3"} {
		if got := strings.TrimSpace(exec(t, base, fmt.Sprintf("SELECT count() FROM gencore.%s", table))); got != want {
			t.Errorf("%s rows = %s, want %s", table, got, want)
		}
	}

	c, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.Dashboard(ctx, "1h")
	if err != nil {
		t.Fatalf("dashboard queries against real ClickHouse: %v", err)
	}
	if len(d.TopApps) != 3 || d.TopApps[0].Label != "TLS.YouTube" || d.TopApps[0].Value != 9000 {
		t.Fatalf("top apps = %+v", d.TopApps)
	}
	if len(d.TopClients) != 2 || d.TopClients[0].Label != "10.20.10.5" {
		t.Fatalf("top clients = %+v", d.TopClients)
	}
	if len(d.Alerts) != 1 || d.Alerts[0].Src != "203.0.113.9" || d.Alerts[0].Action != "blocked" || d.Alerts[0].SID != 2024217 {
		t.Fatalf("alerts = %+v", d.Alerts)
	}
	if d.Totals.BytesWindow != 10060 || d.Totals.FlowsWindow != 3 || d.Totals.Alerts24h != 1 || d.Totals.Blocked24h != 1 || d.Totals.ActiveClients != 2 {
		t.Fatalf("totals = %+v", d.Totals)
	}
	zones := map[string]bool{}
	for _, s := range d.Traffic {
		zones[s.Name] = true
		if len(s.Points) == 0 {
			t.Fatalf("empty series %s", s.Name)
		}
	}
	if !zones["lan"] || !zones["dmz"] || d.Totals.CurrentBps <= 0 {
		t.Fatalf("traffic = %+v current=%v", d.Traffic, d.Totals.CurrentBps)
	}
	// Rule tuning (ADR-0105): the signature with its counts and busiest endpoints.
	sigs, err := c.Signatures(ctx, "1h", 0)
	if err != nil || len(sigs) != 1 || sigs[0].SID != 2024217 || sigs[0].Alerts != 1 || sigs[0].Blocked != 1 ||
		sigs[0].TopSource != "203.0.113.9" || sigs[0].TopDest != "10.20.10.5" || sigs[0].Sources != 1 || sigs[0].Last == 0 || sigs[0].Signature != "ET EXPLOIT test" {
		t.Fatalf("signatures = %+v %v", sigs, err)
	}
	// Another device sees nothing.
	other, _ := analytics.New(analytics.Config{URL: base, DeviceID: "dev-2"})
	d2, err := other.Dashboard(ctx, "1h")
	if err != nil || len(d2.TopApps) != 0 || d2.Totals.BytesWindow != 0 {
		t.Fatalf("device isolation: %+v %v", d2, err)
	}
}

func TestClientDetailQueries(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	ms := now.Format("2006-01-02T15:04:05.000Z07:00")
	flow := func(dir, src, dst string, bytes uint64, app, sni, country string, risks []string) ipfix.FlowRow {
		r := ipfix.FlowRow{TS: ms, FlowStart: ms, FlowEnd: ms, DeviceID: "dev-1", Direction: dir, IPVersion: 4, Proto: 6,
			SrcAddr: "::ffff:" + src, DstAddr: "::ffff:" + dst, SrcPort: 51000, DstPort: 443, NATSrcAddr: "::", NATDstAddr: "::",
			Packets: 10, Bytes: bytes, Verdict: "allow", App: app, SNI: sni, DPIRisks: risks, Exporter: "vpp", JA4: "t13d1516h2_8daaf6152771"}
		if dir == "fwd" {
			r.DstCountry, r.DstASN = country, 15169
		} else {
			r.SrcCountry, r.SrcASN = country, 15169
			r.JA4 = ""
		}
		return r
	}
	rows := []any{
		flow("fwd", "10.0.0.5", "142.250.1.1", 2000, "TLS.YouTube", "www.youtube.com", "US", []string{"TLS_MISSING_SNI"}),
		flow("rev", "142.250.1.1", "10.0.0.5", 90000, "", "", "US", []string{}),
		flow("fwd", "10.0.0.6", "1.1.1.1", 500, "DNS", "", "AU", []string{}), // another client
	}
	var b strings.Builder
	for _, r := range rows {
		j, _ := json.Marshal(r)
		b.Write(j)
		b.WriteByte('\n')
	}
	if err := sink.Write(ctx, "flows", []byte(b.String()), len(rows)); err != nil {
		t.Fatal(err)
	}
	id := identity.Row{DeviceID: "dev-1", IP: "::ffff:10.0.0.5", UpdatedAt: ms, MAC: "52:54:00:aa:bb:cc", Hostname: "laptop-5", UserSource: "dhcp", ValidUntil: ms}
	j, _ := json.Marshal(id)
	if err := sink.Write(ctx, "client_identity", append(j, '\n'), 1); err != nil {
		t.Fatal(err)
	}
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := ac.ClientDetail(ctx, "10.0.0.5", "1h")
	if err != nil {
		t.Fatal(err)
	}
	if d.IP != "10.0.0.5" || d.BytesUp != 2000 || d.BytesDown != 90000 || d.Flows != 2 {
		t.Fatalf("totals: %+v", d)
	}
	if d.Identity == nil || d.Identity.Hostname != "laptop-5" {
		t.Fatalf("identity: %+v", d.Identity)
	}
	// Nothing names this device; its MAC (QEMU's prefix) is locally administered (ADR-0100).
	if d.Device.Type != "" || !d.Device.RandomMAC || d.Device.Evidence == nil {
		t.Fatalf("device: %+v", d.Device)
	}
	if len(d.Apps) != 1 || d.Apps[0].App != "TLS.YouTube" || len(d.Destinations) != 1 || d.Destinations[0].Addr != "142.250.1.1" ||
		d.Destinations[0].Country != "US" || d.Destinations[0].SNI != "www.youtube.com" || d.Destinations[0].Bytes != 92000 {
		t.Fatalf("apps/destinations: %+v %+v", d.Apps, d.Destinations)
	}
	if len(d.Risks) != 1 || d.Risks[0].Risk != "TLS_MISSING_SNI" || len(d.JA4) != 1 || len(d.Timeline) == 0 {
		t.Fatalf("risks/ja4/timeline: %+v %+v %+v", d.Risks, d.JA4, d.Timeline)
	}
	// A year: traffic from client_traffic_1h (migration 006), destinations from the flows kept.
	y, err := ac.ClientDetail(ctx, "10.0.0.5", "365d")
	if err != nil {
		t.Fatal(err)
	}
	if y.BytesUp != 2000 || y.BytesDown != 90000 || y.Flows != 2 || len(y.Timeline) != 1 || y.DetailWindow != "30d" {
		t.Fatalf("365d: %+v", y)
	}
	if len(y.Apps) != 1 || y.Apps[0].Bytes != 2000 || len(y.Destinations) != 1 || len(y.Monthly) != 1 || y.Monthly[0].Down != 90000 {
		t.Fatalf("365d apps/destinations/monthly: %+v %+v %+v", y.Apps, y.Destinations, y.Monthly)
	}
	if _, err := ac.Clients(ctx, analytics.Filter{Window: "365d"}); err == nil {
		t.Fatal("a long window accepted outside one client's history")
	}
	if _, err := ac.ClientDetail(ctx, "not-an-ip", "1h"); err == nil {
		t.Fatal("bad ip accepted")
	}
	// The raw records (UI-06): both directions of the client's flow, JA4 searchable.
	fl, err := ac.Flows(ctx, analytics.Filter{IP: "10.0.0.5", Window: "1h"}, 0)
	if err != nil || len(fl) != 2 || fl[0].Src == "" || fl[0].Risks == nil {
		t.Fatalf("flows = %+v %v", fl, err)
	}
	if fl, _ = ac.Flows(ctx, analytics.Filter{IP: "10.0.0.5", Text: "t13d1516", Window: "1h"}, 0); len(fl) != 1 || fl[0].Direction != "fwd" || fl[0].DstCountry != "US" {
		t.Fatalf("flows by JA4 = %+v", fl)
	}
	if fl, _ = ac.Flows(ctx, analytics.Filter{Window: "1h"}, 12345); len(fl) != 0 {
		t.Fatalf("flows of another session = %+v", fl)
	}
}
