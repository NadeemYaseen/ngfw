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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/dnsfilter"
	"github.com/gencore/ngfw/agent/internal/eve"
	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/chschema"
	"github.com/gencore/ngfw/pkg/chtest"
)

func chURL(t *testing.T) string {
	u := os.Getenv("GENCORE_CH_URL")
	if u == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, u)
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
	// Sessions (TEL-06) count once whatever their versions; countries come from their table
	// (its view from flows is checked by tools/ch-validate.sh).
	exec(t, base, "INSERT INTO gencore.sessions (session_id, device_id, version, start_ts, end_ts, closed) VALUES (77, 'dev-1', 1, now64(3), now64(3), 0), (77, 'dev-1', 2, now64(3), now64(3), 1)")
	exec(t, base, "INSERT INTO gencore.country_stats_1m (ts, device_id, country, bytes, flows) VALUES (toStartOfMinute(now()), 'dev-1', 'US', 700, 1), (toStartOfMinute(now()), 'dev-1', 'GB', 300, 1)")
	d, err = c.Dashboard(ctx, "1h")
	if err != nil || d.Totals.SessionsWindow != 1 || len(d.TopCountries) != 2 || d.TopCountries[0].Label != "US" || d.TopCountries[0].Value != 700 {
		t.Fatalf("sessions %v, countries %+v, %v", d.Totals.SessionsWindow, d.TopCountries, err)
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

// TestDHCPAndDNSQueries checks gdpi's DHCP and DNS rows (migration 013, ADR-0129): the device
// rollup per MAC, the client page's DHCP identity and classification, the clients list's device
// type, and the DNS answers.
func TestDHCPAndDNSQueries(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05.000Z07:00") }
	write := func(table string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, _ := json.Marshal(r)
			b.Write(j)
			b.WriteByte('\n')
		}
		if err := sink.Write(ctx, table, []byte(b.String()), len(rows)); err != nil {
			t.Fatal(err)
		}
	}
	const win, iphone = "1,3,6,15,31,33,43,44,46,47,119,121,249,252", "1,121,3,6,15,108,114,119,252"
	dhcp := func(d time.Duration, mac, typ, host, vendor, fp, addr string) ipfix.DHCPRow {
		return ipfix.DHCPRow{TS: at(d), DeviceID: "dev-1", MAC: mac, MsgType: typ, Hostname: host, VendorClass: vendor, Fingerprint: fp,
			Addr: addr, RequestedAddr: "::", SrcAddr: "::ffff:0.0.0.0", DstAddr: "::ffff:255.255.255.255", Exporter: "vpp"}
	}
	write("dhcp_events",
		// A Windows laptop with a lease (identity by MAC), seen two days ago and now.
		dhcp(-48*time.Hour, "00:1b:21:12:34:56", "discover", "OLDNAME", "MSFT 5.0", win, "::"),
		dhcp(-time.Minute, "00:1b:21:12:34:56", "request", "DESKTOP-4F7QK2M", "MSFT 5.0", win, "::"),
		dhcp(-time.Minute+time.Second, "00:1b:21:12:34:56", "ack", "", "", "", "::ffff:10.0.0.7"),
		// An iPhone with a private MAC and no identity row: found by the address its ack gave.
		dhcp(-time.Minute, "8a:1f:00:11:22:33", "request", "phone", "", iphone, "::"),
		dhcp(-time.Minute+time.Second, "8a:1f:00:11:22:33", "ack", "", "", "", "::ffff:10.0.0.8"),
	)
	ms := at(0)
	flow := func(src string) ipfix.FlowRow {
		return ipfix.FlowRow{TS: ms, FlowStart: ms, FlowEnd: ms, DeviceID: "dev-1", Direction: "fwd", IPVersion: 4, Proto: 6,
			SrcAddr: "::ffff:" + src, DstAddr: "::ffff:1.1.1.1", SrcPort: 51000, DstPort: 443, NATSrcAddr: "::", NATDstAddr: "::",
			Packets: 1, Bytes: 100, Verdict: "allow", DPIRisks: []string{}, Exporter: "vpp"}
	}
	write("flows", flow("10.0.0.7"), flow("10.0.0.8"))
	id := identity.Row{DeviceID: "dev-1", IP: "::ffff:10.0.0.7", UpdatedAt: ms, MAC: "00:1b:21:12:34:56", UserSource: "dhcp", ValidUntil: ms}
	write("client_identity", id)
	write("dns_answers",
		ipfix.DNSAnswerRow{TS: at(-time.Second), DeviceID: "dev-1", ClientAddr: "::ffff:10.0.0.7", ClientPort: 40000, ServerAddr: "::ffff:1.1.1.1",
			Query: "www.example.com", QType: "A", Rcode: "NOERROR", Answers: []string{"::ffff:93.184.215.14"}, CNAME: "edge.example.net", TTL: 300, Exporter: "vpp"},
		ipfix.DNSAnswerRow{TS: at(0), DeviceID: "dev-1", ClientAddr: "::ffff:10.0.0.8", ClientPort: 40001, ServerAddr: "::ffff:1.1.1.1",
			Query: "nx.example.com", QType: "AAAA", Rcode: "NXDOMAIN", Answers: []string{}, Exporter: "vpp"},
	)
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}

	devs, err := ac.DHCPDevices(ctx, analytics.Filter{Window: "7d"})
	if err != nil || len(devs) != 2 {
		t.Fatalf("dhcp devices = %+v %v", devs, err)
	}
	var w analytics.DHCPDevice
	for _, d := range devs {
		if d.MAC == "00:1b:21:12:34:56" {
			w = d
		}
	}
	if w.Hostname != "DESKTOP-4F7QK2M" || w.VendorClass != "MSFT 5.0" || w.Fingerprint != win || w.Addr != "10.0.0.7" || w.Messages != 3 ||
		w.OSFamily != "Windows" || w.DeviceType != "computer" || w.LastSeen-w.FirstSeen < int64(47*time.Hour/time.Millisecond) {
		t.Fatalf("windows device = %+v", w)
	}
	if d, _ := ac.DHCPDevices(ctx, analytics.Filter{Window: "7d", Text: "desktop"}); len(d) != 1 || d[0].MAC != w.MAC {
		t.Fatalf("dhcp devices by name = %+v", d)
	}
	if d, _ := ac.DHCPDevices(ctx, analytics.Filter{Window: "7d", IP: "10.0.0.8"}); len(d) != 1 || d[0].OSFamily != "iOS" {
		t.Fatalf("dhcp devices by address = %+v", d)
	}

	// The client page: by the identity's MAC, and by the ack's address without an identity.
	cd, err := ac.ClientDetail(ctx, "10.0.0.7", "1h")
	if err != nil || cd.DHCP == nil || cd.DHCP.Hostname != "DESKTOP-4F7QK2M" || cd.Identity == nil || cd.Identity.DHCPFingerprint != win ||
		cd.Device.OS != "Windows" || cd.Device.Type != "computer" || cd.Device.Confidence != "high" {
		t.Fatalf("client 10.0.0.7 = %+v %+v %+v %v", cd, cd.DHCP, cd.Device, err)
	}
	cd, err = ac.ClientDetail(ctx, "10.0.0.8", "1h")
	if err != nil || cd.DHCP == nil || cd.DHCP.MAC != "8a:1f:00:11:22:33" || cd.Device.OS != "iOS" || cd.Device.Vendor != "Apple" || !cd.Device.RandomMAC {
		t.Fatalf("client 10.0.0.8 = %+v %+v %v", cd.DHCP, cd.Device, err)
	}

	// The clients list: type and OS, the DHCP host name (by MAC or by address).
	cl, err := ac.Clients(ctx, analytics.Filter{Window: "1h"})
	if err != nil || len(cl) != 2 {
		t.Fatalf("clients = %+v %v", cl, err)
	}
	byIP := map[string]analytics.ClientStat{}
	for _, c := range cl {
		byIP[c.IP] = c
	}
	if c := byIP["10.0.0.7"]; c.DHCPHostname != "DESKTOP-4F7QK2M" || c.OS != "Windows" || c.DeviceType != "computer" || c.MAC != w.MAC {
		t.Fatalf("client list 10.0.0.7 = %+v", c)
	}
	if c := byIP["10.0.0.8"]; c.DHCPHostname != "phone" || c.OS != "iOS" || c.MAC != "8a:1f:00:11:22:33" {
		t.Fatalf("client list 10.0.0.8 = %+v", c)
	}
	if c, _ := ac.Clients(ctx, analytics.Filter{Window: "1h", Text: "desktop-4f"}); len(c) != 1 || c[0].IP != "10.0.0.7" {
		t.Fatalf("clients by DHCP name = %+v", c)
	}

	// DNS answers: by client, by answer address, by name.
	ans, err := ac.DNSAnswers(ctx, analytics.Filter{Window: "1h"})
	if err != nil || len(ans) != 2 || ans[0].Query != "nx.example.com" || ans[0].Rcode != "NXDOMAIN" || ans[0].Answers == nil {
		t.Fatalf("dns answers = %+v %v", ans, err)
	}
	if a, _ := ac.DNSAnswers(ctx, analytics.Filter{Window: "1h", IP: "93.184.215.14"}); len(a) != 1 || a[0].Client != "10.0.0.7" ||
		a[0].Answers[0] != "93.184.215.14" || a[0].CNAME != "edge.example.net" || a[0].TTL != 300 || a[0].QType != "A" {
		t.Fatalf("dns answers by address = %+v", a)
	}
	if a, _ := ac.DNSAnswers(ctx, analytics.Filter{Window: "1h", Text: "EDGE.example"}); len(a) != 1 {
		t.Fatalf("dns answers by cname = %+v", a)
	}
}

// TestFileAndEmailQueries runs the client page's file and e-mail queries on real ClickHouse
// (IDS-05 ADR-0150, TEL-14 ADR-0149): rows as the EVE consumer writes them, the client on
// either side of a file, the hash shown only for a complete file, the filters.
func TestFileAndEmailQueries(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05.000Z07:00") }
	write := func(table string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, _ := json.Marshal(r)
			b.Write(j)
			b.WriteByte('\n')
		}
		if err := sink.Write(ctx, table, []byte(b.String()), len(rows)); err != nil {
			t.Fatal(err)
		}
	}
	const sum = "360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285"
	client, server := "::ffff:10.0.9.20", "::ffff:203.0.113.80"
	write("file_events",
		// A download: the server sends.
		eve.FileRow{TS: at(-2 * time.Minute), DeviceID: "dev-1", FlowID: 1, SrcAddr: server, SrcPort: 80, DstAddr: client, DstPort: 48002, Proto: "TCP", AppProto: "http",
			Filename: "/report.pdf", Magic: "PDF document, version 1.4", Size: 31, State: "CLOSED", SHA256: sum, Host: "files.example", URL: "/report.pdf", ContentType: "application/pdf"},
		// A download past the tracking limit: its hash covers part of the file.
		eve.FileRow{TS: at(-time.Minute), DeviceID: "dev-1", FlowID: 2, SrcAddr: server, SrcPort: 80, DstAddr: client, DstPort: 48004, Proto: "TCP", AppProto: "http",
			Filename: "/big.bin", Magic: "data", Size: 102400, State: "TRUNCATED", SHA256: strings.Repeat("ab", 32), Host: "files.example", URL: "/big.bin"},
		// An attachment: the client sends; no hash given.
		eve.FileRow{TS: at(0), DeviceID: "dev-1", FlowID: 3, SrcAddr: client, SrcPort: 40556, DstAddr: "::ffff:203.0.113.25", DstPort: 25, Proto: "TCP", AppProto: "smtp",
			Filename: "q4.pdf", Size: 13, State: "CLOSED", Gaps: 1, MailFrom: "alice@corp.example"},
	)
	write("email_events", eve.EmailRow{TS: at(0), DeviceID: "dev-1", FlowID: 3, SrcAddr: client, SrcPort: 40556, DstAddr: "::ffff:203.0.113.25", DstPort: 25,
		Helo: "ws12", MailFrom: "alice@corp.example", RcptTo: []string{"bob@partner.example"}, HdrFrom: "Alice <alice@corp.example>",
		HdrTo: []string{"bob@partner.example"}, HdrCc: []string{}, Subject: "Q4 figures", Attachments: []string{"q4.pdf"}, Status: "PARSE_DONE"})
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	fa, err := ac.ClientFiles(ctx, "10.0.9.20", "1h", "", 0)
	if err != nil || len(fa.Files) != 3 {
		t.Fatalf("files = %+v %v", fa, err)
	}
	mail, big, pdf := fa.Files[0], fa.Files[1], fa.Files[2]
	if pdf.Direction != "received" || pdf.Peer != "203.0.113.80" || pdf.PeerPort != 80 || !pdf.Complete || pdf.SHA256 != sum ||
		pdf.Type != "PDF document, version 1.4" || pdf.Host != "files.example" || pdf.URL != "/report.pdf" || pdf.Size != 31 {
		t.Fatalf("download = %+v", pdf)
	}
	if big.Complete || big.SHA256 != "" || big.State != "TRUNCATED" {
		t.Fatalf("truncated download = %+v", big)
	}
	if mail.Direction != "sent" || mail.Peer != "203.0.113.25" || mail.PeerPort != 25 || mail.Complete || mail.SHA256 != "" || mail.MailFrom != "alice@corp.example" {
		t.Fatalf("attachment = %+v", mail)
	}
	if f, err := ac.ClientFiles(ctx, "10.0.9.20", "1h", sum[:12], 0); err != nil || len(f.Files) != 1 || f.Files[0].Filename != "/report.pdf" {
		t.Fatalf("by hash prefix = %+v %v", f, err)
	}
	if f, _ := ac.ClientFiles(ctx, "10.0.9.20", "1h", "FILES.example", 0); len(f.Files) != 2 {
		t.Fatalf("by host = %+v", f)
	}
	if f, _ := ac.ClientFiles(ctx, "203.0.113.80", "1h", "", 0); len(f.Files) != 2 || f.Files[0].Direction != "sent" {
		t.Fatalf("the server's view = %+v", f)
	}
	em, err := ac.ClientEmail(ctx, "10.0.9.20", "1h", "q4", 0)
	if err != nil || len(em.Messages) != 1 || em.Messages[0].Server != "203.0.113.25" || em.Messages[0].Attachments[0] != "q4.pdf" {
		t.Fatalf("email = %+v %v", em, err)
	}
}

// The DNS filter log (ADR-0153): rows as the agent writes them, the summary and one client's
// blocks.
func TestDNSBlockQueries(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()
	var b strings.Builder
	for i, blk := range []dnsfilter.Block{
		{Client: netip.MustParseAddr("10.0.9.20"), QName: "x.bad.example", QType: "A", ListKind: "feed", List: "kids", Rule: "*.bad.example", Action: "nxdomain"},
		{Client: netip.MustParseAddr("10.0.9.20"), QName: "x.bad.example", QType: "AAAA", ListKind: "feed", List: "kids", Rule: "*.bad.example", Action: "nxdomain"},
		{Client: netip.MustParseAddr("10.0.9.21"), QName: "x.bad.example", QType: "A", ListKind: "feed", List: "kids", Rule: "*.bad.example", Action: "nxdomain"},
		{Client: netip.MustParseAddr("2001:db8::7"), QName: "casino.example", QType: "A", ListKind: "category", List: "gambling", Rule: "casino.example", Action: "drop"},
	} {
		j, _ := json.Marshal(dnsfilter.RowOf(blk, now.Add(time.Duration(i-5)*time.Second), "dev-b"))
		b.Write(j)
		b.WriteByte('\n')
	}
	if err := sink.Write(ctx, dnsfilter.Table, []byte(b.String()), 4); err != nil {
		t.Fatal(err)
	}
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-b"})
	if err != nil {
		t.Fatal(err)
	}
	all, err := ac.DNSBlocks(ctx, "", "1h", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 4 || all.Names[0].Key != "x.bad.example" || all.Names[0].Blocks != 3 || all.Names[0].Clients != 2 ||
		all.Clients[0].Key != "10.0.9.20" || all.Lists[0].Key != "kids" || all.Lists[1].ListKind != "category" ||
		len(all.Recent) != 4 || all.Recent[0].Client != "2001:db8::7" || all.Recent[0].Action != "drop" {
		t.Fatalf("summary %+v", all)
	}
	one, err := ac.DNSBlocks(ctx, "10.0.9.21", "1h", "bad", 10)
	if err != nil || one.Total != 1 || len(one.Recent) != 1 || one.Recent[0].Client != "10.0.9.21" || one.IP != "10.0.9.21" {
		t.Fatalf("one client %+v %v", one, err)
	}
}
