package integration

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/analytics"
)

// TestWebReport checks the appliance-wide web report (TEL-14) on flows rolled up into sites_1h
// by its materialized view.
func TestWebReport(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	const cols = `INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto,
  src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, sni, web_categories, client_user, exporter) VALUES `
	row := func(client, sni, cats, user, verdict string, bytes int) string {
		return "(now64(3), now64(3), now64(3), 'dev-w', 'lan', 'wan', 'fwd', 4, 6, toIPv6('" + client + "'), toIPv6('93.184.216.34'), 40000, 443, 10, " +
			strconv.Itoa(bytes) + ", '" + verdict + "', '" + sni + "', " + cats + ", '" + user + "', 'x')"
	}
	exec(t, base, cols+strings.Join([]string{
		row("10.0.7.20", "www.news.example", "['news']", "alice", "allow", 5000),
		row("10.0.7.20", "cdn.news.example", "['news']", "alice", "allow", 1000),
		row("10.0.7.21", "news.example", "['news']", "", "allow", 2000),
		row("10.0.7.21", "casino.example", "['gambling']", "", "deny", 100),
		row("10.0.7.22", "10.2.0.10", "[]", "bob", "allow", 300),
	}, ", "))
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-w"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, err := ac.WebReport(ctx, analytics.WebReportFilter{Window: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Totals.Sites != 3 || r.Totals.Clients != 3 || r.Totals.Bytes != 8400 || r.Totals.Blocked != 1 {
		t.Fatalf("totals %+v", r.Totals)
	}
	if len(r.Sites) != 3 || r.Sites[0].Site != "news.example" || r.Sites[0].Clients != 2 || r.Sites[0].Users != 1 ||
		r.Sites[0].Bytes != 8000 || r.Sites[0].Flows != 3 || strings.Join(r.Sites[0].Categories, ",") != "news" || r.Sites[0].First == 0 {
		t.Fatalf("sites %+v", r.Sites)
	}
	if r.Sites[2].Site != "casino.example" || r.Sites[2].Blocked != 1 || r.Sites[1].Site != "10.2.0.10" {
		t.Fatalf("sites %+v", r.Sites)
	}
	if len(r.Categories) != 2 || r.Categories[0].Category != "news" || r.Categories[0].Sites != 1 || r.Categories[1].Blocked != 1 || r.Clients != nil {
		t.Fatalf("categories %+v clients %+v", r.Categories, r.Clients)
	}
	one, err := ac.WebReport(ctx, analytics.WebReportFilter{Window: "7d", Site: "news.example", Text: "NEWS"})
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Sites) != 1 || len(one.Clients) != 2 || one.Clients[0].IP != "10.0.7.20" || one.Clients[0].User != "alice" ||
		one.Clients[0].Bytes != 6000 || one.Clients[1].IP != "10.0.7.21" || one.Clients[1].User != "" {
		t.Fatalf("site clients %+v", one)
	}
	gam, err := ac.WebReport(ctx, analytics.WebReportFilter{Category: "gambling", User: "", Zone: "lan"})
	if err != nil || len(gam.Sites) != 1 || gam.Sites[0].Site != "casino.example" {
		t.Fatalf("category filter %+v %v", gam, err)
	}
	bob, err := ac.WebReport(ctx, analytics.WebReportFilter{User: "bob"})
	if err != nil || len(bob.Sites) != 1 || bob.Totals.Clients != 1 {
		t.Fatalf("user filter %+v %v", bob, err)
	}
	if _, err := ac.WebReport(ctx, analytics.WebReportFilter{Window: "1h"}); err == nil {
		t.Fatal("window 1h accepted")
	}
}
