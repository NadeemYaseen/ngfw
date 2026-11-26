package integration

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/pkg/correlate"
)

// TestNATLog covers the NAT event log (ADR-0039) on a real ClickHouse: the correlation engine
// takes a session's public address and port from the create event of its inside endpoint, and
// the NAT log query answers "who used public address X, port Y at time T".
func TestNATLog(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	at := func(d time.Duration) string { return t0.Add(d).Format("2006-01-02 15:04:05.000") }
	ms := func(d time.Duration) int64 { return t0.Add(d).UnixMilli() }
	ev := func(d time.Duration, kind, src string, sport uint16, pub string, pport uint16) string {
		return "('" + at(d) + "','dev-1','" + kind + "',4,6,toIPv6('" + src + "')," + itoa(sport) + ",toIPv6('" + pub + "')," + itoa(pport) + ",'vpp')"
	}
	// Client .10:50000 had public :1024 from 0 s to 60 s; client .20:40000 reused :1024 from
	// 120 s to 180 s; client .10:50001 has had :1025 since 200 s.
	exec(t, base, `INSERT INTO gencore.nat_events (ts, device_id, event, ip_version, proto, src_addr, src_port, nat_src_addr, nat_src_port, exporter) VALUES `+
		strings.Join([]string{
			ev(0, "create", "192.168.1.10", 50000, "203.0.113.5", 1024),
			ev(60*time.Second, "delete", "192.168.1.10", 50000, "203.0.113.5", 1024),
			ev(120*time.Second, "create", "192.168.1.20", 40000, "203.0.113.5", 1024),
			ev(180*time.Second, "delete", "192.168.1.20", 40000, "203.0.113.5", 1024),
			ev(200*time.Second, "create", "192.168.1.10", 50001, "203.0.113.5", 1025),
		}, ","))
	// The flow of client .20's connection, as flowprobe sees it on the inside interface.
	exec(t, base, `INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, sni, exporter)
	VALUES ('`+at(170*time.Second)+`','`+at(120*time.Second)+`','`+at(170*time.Second)+`','dev-1','fwd',4,6,toIPv6('192.168.1.20'),toIPv6('198.51.100.7'),40000,443,5,500,'allow','example.org','vpp')`)

	time.Sleep(50 * time.Millisecond)
	clock := time.Now()
	eng, err := correlate.New(correlate.Options{URL: base, DeviceID: "dev-1", Now: func() time.Time { return clock },
		Lateness: 10 * time.Millisecond, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(exec(t, base, `SELECT IPv6NumToString(nat_src_addr), nat_src_port FROM gencore.sessions FINAL WHERE device_id = 'dev-1' FORMAT TSV`)); got != "::ffff:203.0.113.5\t1024" {
		t.Fatalf("session NAT = %q", got)
	}

	c, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	// Who had 203.0.113.5:1024 at t0+150 s? Client .20, with the destination of its session.
	got, err := c.NATLog(ctx, analytics.NATFilter{From: ms(150 * time.Second), To: ms(150 * time.Second), Public: "203.0.113.5", PublicPort: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Inside != "192.168.1.20" || got[0].InsidePort != 40000 || got[0].End != ms(180*time.Second) ||
		got[0].Dst != "198.51.100.7" || got[0].DstPort != 443 || got[0].SNI != "example.org" || got[0].LastPacket != ms(170*time.Second) {
		t.Fatalf("at 150 s: %+v", got)
	}
	// At t0+30 s it was client .10, whose session is unknown: no destination.
	got, _ = c.NATLog(ctx, analytics.NATFilter{From: ms(30 * time.Second), To: ms(30 * time.Second), Public: "203.0.113.5", PublicPort: 1024})
	if len(got) != 1 || got[0].Inside != "192.168.1.10" || got[0].Dst != "" {
		t.Fatalf("at 30 s: %+v", got)
	}
	// A translation still open is found after its create, with End 0.
	got, _ = c.NATLog(ctx, analytics.NATFilter{From: ms(25 * time.Minute), To: ms(26 * time.Minute), Public: "203.0.113.5"})
	if len(got) != 1 || got[0].PublicPort != 1025 || got[0].End != 0 {
		t.Fatalf("open: %+v", got)
	}
	// Everything client .10 did in the period.
	if got, _ = c.NATLog(ctx, analytics.NATFilter{From: ms(0), To: ms(30 * time.Minute), Inside: "192.168.1.10"}); len(got) != 2 {
		t.Fatalf("inside: %+v", got)
	}
	if _, err := c.NATLog(ctx, analytics.NATFilter{From: ms(0), To: ms(40 * 24 * time.Hour)}); err == nil {
		t.Fatal("a range over 31 days must be refused")
	}
}

func itoa(v uint16) string { return strconv.Itoa(int(v)) }
