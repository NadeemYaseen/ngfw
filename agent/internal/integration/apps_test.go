package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
)

// TestApplicationsQuery runs the Applications page query (UI-07) on a real ClickHouse: per
// application bytes, flows and distinct clients, and the series of the top five.
func TestApplicationsQuery(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	ts := time.Now().UTC().Add(-2 * time.Minute).Format("2006-01-02 15:04:05.000")
	row := func(src, app, cat string, bytes int) string {
		return "('" + ts + "','" + ts + "','" + ts + "','dev-1','fwd',4,6,toIPv6('" + src + "'),toIPv6('142.250.1.1'),40000,443,10," +
			itoa(uint16(bytes/100)) + "00,'allow','" + app + "','" + cat + "','vpp')"
	}
	exec(t, base, `INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, app_category, exporter) VALUES `+
		strings.Join([]string{
			row("10.1.0.10", "TLS.YouTube", "Media", 50000),
			row("10.1.0.11", "TLS.YouTube", "Media", 30000),
			row("10.1.0.10", "DNS", "Network", 1000),
			row("10.1.0.12", "", "", 2000),
		}, ","))
	c, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Applications(context.Background(), "1h")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Applications) != 3 {
		t.Fatalf("applications = %+v", got.Applications)
	}
	yt := got.Applications[0]
	if yt.App != "TLS.YouTube" || yt.Category != "Media" || yt.Bytes != 80000 || yt.Flows != 2 || yt.Clients != 2 {
		t.Fatalf("youtube = %+v", yt)
	}
	if got.Applications[2].App != "DNS" || got.Applications[1].App != "Unknown" {
		t.Fatalf("order = %+v", got.Applications)
	}
	if len(got.Top) != 3 || got.Top[0].Name != "TLS.YouTube" || len(got.Top[0].Points) < 10 {
		t.Fatalf("series = %+v", got.Top)
	}
	nonzero := 0
	for _, p := range got.Top[0].Points {
		if p[1] > 0 {
			nonzero++
		}
	}
	if nonzero != 1 {
		t.Fatalf("youtube has %d non-zero buckets, want 1 (others zero-filled)", nonzero)
	}
}
