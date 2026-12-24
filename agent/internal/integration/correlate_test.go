package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/eve"
	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/correlate"
)

type sessionRow struct {
	SessionID     uint64   `json:"session_id"`
	Closed        uint8    `json:"closed"`
	CloseReason   string   `json:"close_reason"`
	InZone        string   `json:"in_zone"`
	OutZone       string   `json:"out_zone"`
	Src           string   `json:"src"`
	Dst           string   `json:"dst"`
	SrcPort       uint16   `json:"src_port"`
	DstPort       uint16   `json:"dst_port"`
	NATSrc        string   `json:"nat_src"`
	RuleID        string   `json:"rule_id"`
	RuleName      string   `json:"rule_name"`
	Verdict       string   `json:"verdict"`
	App           string   `json:"app"`
	SNI           string   `json:"sni"`
	Risks         []string `json:"dpi_risks"`
	ClientMAC     string   `json:"client_mac"`
	ClientHost    string   `json:"client_host"`
	ClientUser    string   `json:"client_user"`
	PktsFwd       uint64   `json:"pkts_fwd"`
	PktsRev       uint64   `json:"pkts_rev"`
	BytesFwd      uint64   `json:"bytes_fwd"`
	BytesRev      uint64   `json:"bytes_rev"`
	AlertCount    uint32   `json:"ids_alert_count"`
	AlertSeverity uint8    `json:"ids_max_severity"`
	IPSAction     string   `json:"ips_action"`
}

func sessions(t *testing.T, base string) []sessionRow {
	t.Helper()
	out := exec(t, base, `SELECT session_id, closed, close_reason, in_zone, out_zone, IPv6NumToString(src_addr) AS src, IPv6NumToString(dst_addr) AS dst,
	  src_port, dst_port, IPv6NumToString(nat_src_addr) AS nat_src, rule_id, rule_name, toString(verdict) AS verdict, app, sni, dpi_risks,
	  client_mac, client_host, client_user, pkts_fwd, pkts_rev, bytes_fwd, bytes_rev, ids_alert_count, ids_max_severity, ips_action
	FROM gencore.sessions FINAL WHERE device_id = 'dev-1' ORDER BY session_id FORMAT JSONEachRow SETTINGS output_format_json_quote_64bit_integers = 0`)
	var rows []sessionRow
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l == "" {
			continue
		}
		var r sessionRow
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		rows = append(rows, r)
	}
	return rows
}

func TestCorrelationEngine(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	ms := func(t time.Time) string { return t.Format("2006-01-02T15:04:05.000Z07:00") }
	write := func(table string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, _ := json.Marshal(r)
			b.Write(j)
			b.WriteByte('\n')
		}
		if err := sink.Write(ctx, table, []byte(b.String()), len(rows)); err != nil {
			t.Fatalf("insert %s: %v", table, err)
		}
	}
	flow := func(dir, src, dst string, sport, dport uint16, bytes uint64, session uint64) ipfix.FlowRow {
		r := ipfix.FlowRow{
			TS: ms(now), FlowStart: ms(now.Add(-20 * time.Second)), FlowEnd: ms(now), DeviceID: "dev-1", SessionID: session,
			InIf: "eth1", OutIf: "wan0", InZone: "lan", OutZone: "wan", Direction: dir, IPVersion: 4, Proto: 6,
			SrcAddr: "::ffff:" + src, DstAddr: "::ffff:" + dst, SrcPort: sport, DstPort: dport, NATSrcAddr: "::", NATDstAddr: "::",
			Packets: bytes / 100, Bytes: bytes, Verdict: "allow", App: "TLS.YouTube", AppCategory: "Media", AppConfidence: 6, SNI: "www.youtube.com",
			DPIRisks: []string{"TLS_MISSING_SNI"}, Exporter: "vpp", RuleID: "11111111-1111-4111-8111-111111111111",
		}
		if dir == "rev" {
			r.InZone, r.OutZone, r.InIf, r.OutIf = "wan", "lan", "wan0", "eth1"
			r.App, r.SNI = "", ""
		} else {
			r.NATSrcAddr, r.NATSrcPort = "::ffff:203.0.113.2", 40000
		}
		return r
	}
	// The collector stamps the client's user on both directions (ADR-0055).
	withUser := func(r ipfix.FlowRow, u string) ipfix.FlowRow { r.ClientUser = u; return r }
	write("flows",
		withUser(flow("fwd", "10.20.10.5", "142.250.1.1", 51000, 443, 2000, 0), "alice"),
		withUser(flow("rev", "142.250.1.1", "10.20.10.5", 443, 51000, 90000, 0), "alice"),
		flow("fwd", "10.20.10.6", "1.1.1.1", 52000, 53, 300, 777), // data-plane session id
	)
	write("ids_alerts", eve.AlertRow{TS: ms(now), DeviceID: "dev-1", SrcAddr: "::ffff:142.250.1.1", DstAddr: "::ffff:10.20.10.5", SrcPort: 443, DstPort: 51000,
		Proto: "TCP", SID: 1, GID: 1, Signature: "test", Severity: 2, Action: "blocked", Metadata: map[string]string{}})
	write("client_identity", identity.Row{DeviceID: "dev-1", IP: "::ffff:10.20.10.5", UpdatedAt: ms(now), MAC: "52:54:00:12:34:56", Hostname: "laptop-1", UserSource: "dhcp", ValidUntil: ms(now.Add(time.Hour))})

	time.Sleep(50 * time.Millisecond) // let the inserts' ingested_at fall behind the window end
	clock := time.Now()
	eng, err := correlate.New(correlate.Options{
		URL: base, DeviceID: "dev-1", Now: func() time.Time { return clock }, IdleTimeout: 5 * time.Minute,
		Lateness: 10 * time.Millisecond, Interval: time.Minute,
		Rules: func() map[string]string {
			return map[string]string{"11111111-1111-4111-8111-111111111111": "lan to internet"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Tick(ctx); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	rows := sessions(t, base)
	if len(rows) != 2 {
		t.Fatalf("sessions = %+v", rows)
	}
	var yt, dns sessionRow
	for _, r := range rows {
		if r.SessionID == 777 {
			dns = r
		} else {
			yt = r
		}
	}
	if yt.Src != "::ffff:10.20.10.5" || yt.Dst != "::ffff:142.250.1.1" || yt.SrcPort != 51000 || yt.DstPort != 443 {
		t.Fatalf("direction normalisation: %+v", yt)
	}
	if yt.InZone != "lan" || yt.OutZone != "wan" || yt.BytesFwd != 2000 || yt.BytesRev != 90000 || yt.PktsRev != 900 || yt.App != "TLS.YouTube" || yt.SNI != "www.youtube.com" {
		t.Fatalf("merged flows: %+v", yt)
	}
	if yt.NATSrc != "::ffff:203.0.113.2" || yt.RuleName != "lan to internet" || yt.Verdict != "allow" || len(yt.Risks) != 1 {
		t.Fatalf("context: %+v", yt)
	}
	if yt.ClientMAC != "52:54:00:12:34:56" || yt.ClientHost != "laptop-1" || yt.ClientUser != "alice" {
		t.Fatalf("identity join: %+v", yt)
	}
	if yt.AlertCount != 1 || yt.AlertSeverity != 2 || yt.IPSAction != "drop" {
		t.Fatalf("alert join: %+v", yt)
	}
	if dns.SessionID != 777 || dns.BytesFwd != 300 || dns.Closed != 0 {
		t.Fatalf("gfw session: %+v", dns)
	}

	// Explorer queries over the correlated data.
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := ac.Sessions(ctx, analytics.Filter{IP: "10.20.10.5"})
	if err != nil {
		t.Fatalf("sessions query: %v", err)
	}
	if len(ss) != 1 || ss[0].Src != "10.20.10.5" || ss[0].ClientHost != "laptop-1" || ss[0].App != "TLS.YouTube" || ss[0].NATSrc != "203.0.113.2" || ss[0].BytesRev != 90000 {
		t.Fatalf("sessions = %+v", ss)
	}
	if ss, _ = ac.Sessions(ctx, analytics.Filter{Port: 53}); len(ss) != 1 || ss[0].SessionID != 777 {
		t.Fatalf("port filter = %+v", ss)
	}
	if ss, _ = ac.Sessions(ctx, analytics.Filter{Text: "LAPTOP", Verdict: "allow", Zone: "lan"}); len(ss) != 1 || ss[0].ClientHost != "laptop-1" {
		t.Fatalf("text/verdict/zone filter = %+v", ss)
	}
	if ss, _ = ac.Sessions(ctx, analytics.Filter{Verdict: "deny"}); len(ss) != 0 {
		t.Fatalf("deny filter = %+v", ss)
	}
	al, err := ac.Alerts(ctx, analytics.Filter{Severity: 2})
	if err != nil || len(al) != 1 || al[0].Src != "142.250.1.1" || al[0].SrcPort != 443 {
		t.Fatalf("alerts = %+v %v", al, err)
	}
	if al, _ = ac.Alerts(ctx, analytics.Filter{Severity: 1}); len(al) != 0 {
		t.Fatalf("severity filter = %+v", al)
	}
	cl, err := ac.Clients(ctx, analytics.Filter{})
	if err != nil || len(cl) != 2 {
		t.Fatalf("clients (servers must not appear) = %+v %v", cl, err)
	}
	if cl[0].IP != "10.20.10.5" || cl[0].Bytes != 92000 || cl[0].Hostname != "laptop-1" || cl[0].MAC != "52:54:00:12:34:56" || cl[0].TopApp != "TLS.YouTube" {
		t.Fatalf("top client = %+v", cl[0])
	}
	if cl, _ = ac.Clients(ctx, analytics.Filter{Text: "laptop"}); len(cl) != 1 {
		t.Fatalf("client text filter = %+v", cl)
	}
	// Users (TEL-13, ADR-0055): stamped on flows, aggregated per user and filterable.
	if cl[0].User != "alice" {
		t.Fatalf("client user = %+v", cl[0])
	}
	if cl, _ = ac.Clients(ctx, analytics.Filter{User: "alice"}); len(cl) != 1 || cl[0].IP != "10.20.10.5" {
		t.Fatalf("client user filter = %+v", cl)
	}
	if ss, _ = ac.Sessions(ctx, analytics.Filter{User: "alice"}); len(ss) != 1 || ss[0].ClientUser != "alice" {
		t.Fatalf("session user filter = %+v", ss)
	}
	us, err := ac.Users(ctx, analytics.Filter{})
	if err != nil || len(us) != 1 || us[0].User != "alice" || us[0].Bytes != 92000 || us[0].Flows != 2 ||
		len(us[0].Addresses) != 1 || us[0].Addresses[0] != "10.20.10.5" || us[0].TopApp != "TLS.YouTube" {
		t.Fatalf("users = %+v %v", us, err)
	}
	if us, _ = ac.Users(ctx, analytics.Filter{Text: "bob"}); len(us) != 0 {
		t.Fatalf("users text filter = %+v", us)
	}
	// One user's rollup (TEL-07), a year back.
	ud, err := ac.UserDetail(ctx, "alice", "365d")
	if err != nil || ud.Bytes != 92000 || ud.Flows != 2 || len(ud.Apps) != 1 || ud.Apps[0].App != "TLS.YouTube" ||
		len(ud.Addresses) != 1 || ud.Addresses[0].Addr != "10.20.10.5" || ud.Addresses[0].LastSeen == 0 ||
		len(ud.Timeline) != 1 || len(ud.Monthly) != 1 || ud.Monthly[0].Bytes != 92000 {
		t.Fatalf("user detail = %+v %v", ud, err)
	}

	// A second export interval for the same session adds bytes once; nothing is double counted.
	write("flows", flow("fwd", "10.20.10.5", "142.250.1.1", 51000, 443, 500, 0))
	time.Sleep(1100 * time.Millisecond) // the next tick needs a later version (seconds resolution)
	clock = time.Now()
	if err := eng.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	if err := eng.Tick(ctx); err != nil { // empty window: must change nothing
		t.Fatalf("third tick: %v", err)
	}
	for _, r := range sessions(t, base) {
		if r.SessionID != 777 && (r.BytesFwd != 2500 || r.BytesRev != 90000) {
			t.Fatalf("incremental merge: %+v", r)
		}
	}

	// After the idle timeout both sessions are closed.
	time.Sleep(1100 * time.Millisecond)
	clock = time.Now().Add(10 * time.Minute)
	if err := eng.Tick(ctx); err != nil {
		t.Fatalf("close tick: %v", err)
	}
	for _, r := range sessions(t, base) {
		if r.Closed != 1 || r.CloseReason != "timeout" {
			t.Fatalf("not closed: %+v", r)
		}
	}
}

// The data plane's session ends close sessions with their reason (ADR-0101): an end ingested
// before its flows still closes the session; a short flow gets its application from the end;
// flowprobe's late records add counters but do not reopen it; a policy block is a deny.
func TestSessionEnds(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	ms := func(t time.Time) string { return t.Format("2006-01-02T15:04:05.000Z07:00") }
	write := func(table string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, _ := json.Marshal(r)
			b.Write(j)
			b.WriteByte('\n')
		}
		if err := sink.Write(ctx, table, []byte(b.String()), len(rows)); err != nil {
			t.Fatalf("insert %s: %v", table, err)
		}
	}
	flow := func(src string, sport uint16, app string, bytes uint64, session uint64) ipfix.FlowRow {
		return ipfix.FlowRow{
			TS: ms(now), FlowStart: ms(now.Add(-20 * time.Second)), FlowEnd: ms(now), DeviceID: "dev-1", SessionID: session,
			InIf: "eth1", OutIf: "wan0", InZone: "lan", OutZone: "wan", Direction: "fwd", IPVersion: 4, Proto: 6,
			SrcAddr: "::ffff:" + src, DstAddr: "::ffff:142.250.1.1", SrcPort: sport, DstPort: 443, NATSrcAddr: "::", NATDstAddr: "::",
			Packets: 10, Bytes: bytes, Verdict: "allow", App: app, DPIRisks: []string{}, Exporter: "vpp",
		}
	}
	end := func(src string, sport uint16, reason, app string) ipfix.SessionEndRow {
		return ipfix.SessionEndRow{
			TS: ms(now.Add(time.Second)), DeviceID: "dev-1", SessionID: 1, StartTS: ms(now.Add(-20 * time.Second)), Reason: reason,
			IPVersion: 4, Proto: 6, SrcAddr: "::ffff:" + src, SrcPort: sport, DstAddr: "::ffff:142.250.1.1", DstPort: 443,
			App: app, AppCategory: "Web", DPIRisks: []string{"TLS_SUSPICIOUS_ESNI_USAGE"}, BytesFwd: 1000, BytesRev: 9000, PktsFwd: 9, PktsRev: 12, Exporter: "vpp",
		}
	}
	clock := time.Now()
	eng, err := correlate.New(correlate.Options{URL: base, DeviceID: "dev-1", Now: func() time.Time { return clock },
		Lateness: 10 * time.Millisecond, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		time.Sleep(1100 * time.Millisecond) // a later window and version (seconds resolution)
		clock = time.Now()
		if err := eng.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	byPort := func() map[uint16]sessionRow {
		out := map[uint16]sessionRow{}
		for _, r := range sessions(t, base) {
			out[r.SrcPort] = r
		}
		return out
	}

	// 1. Ends of three flows arrive before any of their flows.
	write("session_ends",
		end("10.0.0.5", 50001, "fin", "TLS.YouTube"),
		end("10.0.0.5", 50002, "policy", "TLS.TikTok"),
		end("10.0.0.6", 50003, "rst", "TLS.Google"),
	)
	tick()
	if n := len(sessions(t, base)); n != 0 {
		t.Fatalf("sessions before flows = %d", n)
	}
	// 2. Their flows (the second unclassified on the flow record) and an unrelated open one.
	write("flows",
		flow("10.0.0.5", 50001, "TLS.YouTube", 1000, 0),
		flow("10.0.0.5", 50002, "", 500, 0),
		flow("10.0.0.6", 50003, "TLS.Google", 700, 0),
		flow("10.0.0.7", 50004, "TLS.Google", 300, 0),
	)
	tick()
	s := byPort()
	if r := s[50001]; r.Closed != 1 || r.CloseReason != "fin" || r.BytesFwd != 1000 || r.App != "TLS.YouTube" {
		t.Fatalf("fin: %+v", r)
	}
	if r := s[50002]; r.Closed != 1 || r.CloseReason != "policy" || r.Verdict != "deny" || r.App != "TLS.TikTok" || len(r.Risks) != 1 {
		t.Fatalf("policy: %+v", r)
	}
	if r := s[50003]; r.Closed != 1 || r.CloseReason != "rst" {
		t.Fatalf("rst: %+v", r)
	}
	if r := s[50004]; r.Closed != 0 {
		t.Fatalf("open session closed: %+v", r)
	}
	// 3. flowprobe's last record of an ended flow adds its bytes and keeps it closed.
	write("flows", flow("10.0.0.5", 50001, "TLS.YouTube", 200, 0))
	tick()
	if r := byPort()[50001]; r.Closed != 1 || r.CloseReason != "fin" || r.BytesFwd != 1200 {
		t.Fatalf("late flow: %+v", r)
	}
}

// TestCaptureRef: a session whose packets are in the capture index gets the first segment's id
// in capture_ref, also when the index row arrives after the session's flows (CAP-03).
func TestCaptureRef(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	ms := func(t time.Time) string { return t.Format("2006-01-02T15:04:05.000Z07:00") }
	write := func(table string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, _ := json.Marshal(r)
			b.Write(j)
			b.WriteByte('\n')
		}
		if err := sink.Write(ctx, table, []byte(b.String()), len(rows)); err != nil {
			t.Fatalf("insert %s: %v", table, err)
		}
	}
	flow := func(sport uint16, session uint64) ipfix.FlowRow {
		return ipfix.FlowRow{
			TS: ms(now), FlowStart: ms(now.Add(-20 * time.Second)), FlowEnd: ms(now), DeviceID: "dev-1", SessionID: session,
			InIf: "eth1", OutIf: "wan0", InZone: "lan", OutZone: "wan", Direction: "fwd", IPVersion: 4, Proto: 6,
			SrcAddr: "::ffff:10.0.0.5", DstAddr: "::ffff:142.250.1.1", SrcPort: sport, DstPort: 443, NATSrcAddr: "::", NATDstAddr: "::",
			Packets: 10, Bytes: 100, Verdict: "allow", DPIRisks: []string{}, Exporter: "vpp",
		}
	}
	clock := time.Now()
	eng, err := correlate.New(correlate.Options{URL: base, DeviceID: "dev-1", Now: func() time.Time { return clock },
		Lateness: 10 * time.Millisecond, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		time.Sleep(1100 * time.Millisecond)
		clock = time.Now()
		if err := eng.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	refs := func() map[uint64]string {
		out := exec(t, base, `SELECT session_id, capture_ref FROM gencore.sessions FINAL WHERE device_id = 'dev-1' ORDER BY session_id FORMAT TSV`)
		m := map[uint64]string{}
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			var id uint64
			var ref string
			if f := strings.SplitN(l, "\t", 2); len(f) == 2 {
				_, _ = fmt.Sscan(f[0], &id)
				ref = f[1]
			}
			m[id] = ref
		}
		return m
	}
	write("flows", flow(50001, 7001), flow(50002, 7002))
	tick()
	if r := refs(); len(r) != 2 || r[7001] != "" {
		t.Fatalf("before the capture index: %v", r)
	}
	// Session 7001 was captured in two segments; the index arrives after its flows.
	idx := func(file string, at time.Time) map[string]any {
		return map[string]any{"device_id": "dev-1", "profile": "p", "file_id": file, "file_path": "/x/" + file, "seq": 1,
			"first_ts": at.Format("2006-01-02 15:04:05.000000"), "last_ts": at.Format("2006-01-02 15:04:05.000000"),
			"session_id": 7001, "offset": 0, "packets": 3, "bytes": 300, "trigger": "alert:2010935"}
	}
	write("capture_index", idx("22222222-2222-4222-8222-222222222222", now.Add(-5*time.Second)), idx("11111111-1111-4111-8111-111111111111", now.Add(-10*time.Second)))
	tick()
	r := refs()
	if r[7001] != "11111111-1111-4111-8111-111111111111" || r[7002] != "" {
		t.Fatalf("after the capture index: %v", r)
	}
	// Later flows keep the reference.
	write("flows", flow(50001, 7001))
	tick()
	if r := refs(); r[7001] != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("after more flows: %v", r)
	}
}
