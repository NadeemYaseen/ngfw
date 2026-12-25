package chmigrate

import (
	"context"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chschema"
	"github.com/gencore/ngfw/pkg/chtest"
)

// TestSitesAddressFixIntegration checks migration 014 on data the old sites_1h view wrote: an
// address or a single label as the site was ” or "0.10" before; after 014 they are their own
// site, the byte totals are unchanged, applying the file again (as the appliance installer does)
// adds nothing, and new flows are named right. It runs on one server (GENCORE_CH_URL) or, when
// GENCORE_CH_CLUSTER is set, on that cluster. It drops the gencore database.
func TestSitesAddressFixIntegration(t *testing.T) {
	u, c := os.Getenv("GENCORE_CH_URL"), os.Getenv("GENCORE_CH_CLUSTER")
	if v := os.Getenv("GENCORE_CH_CLUSTER_URL"); c != "" && v != "" {
		u = v
	}
	if u == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, u)
	ctx := context.Background()
	cfg := Config{URL: u, Cluster: c}
	q := func(sql string) string {
		t.Helper()
		out, err := cfg.exec(ctx, sql)
		if err != nil {
			t.Fatalf("%.120s: %v", sql, err)
		}
		return strings.TrimSpace(out)
	}
	on := ""
	if c != "" {
		on = " ON CLUSTER " + c
	}
	for _, d := range []string{"gencore", chschema.LocalDB} {
		q("DROP DATABASE IF EXISTS " + d + on + " SYNC")
	}
	// Up to 013: the old view.
	before := fstest.MapFS{}
	files, err := fs.ReadDir(migrations.ClickHouse, "clickhouse")
	if err != nil {
		t.Fatal(err)
	}
	var fix string
	for _, f := range files {
		b, _ := fs.ReadFile(migrations.ClickHouse, "clickhouse/"+f.Name())
		if strings.HasPrefix(f.Name(), "014_") {
			fix = string(b)
			continue
		}
		before["clickhouse/"+f.Name()] = &fstest.MapFile{Data: b}
	}
	if fix == "" {
		t.Fatal("014 not found")
	}
	if _, err := Migrate(ctx, cfg, before, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	// 8 devices (spread over the shards), 6 hours, 6 names: 1,440 flows of 100 bytes.
	insert := func(n int, hours string) {
		q(`INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, in_zone, src_addr, dst_addr, nat_src_addr, nat_dst_addr, verdict, app, bytes, packets, sni, web_categories)
SELECT now64(3) - toIntervalHour(intDiv(number, 48) % ` + hours + `), now64(3), now64(3), 'dev-' || toString(number % 8), 'fwd', 'lan', toIPv6('::ffff:10.0.0.1'), toIPv6('::ffff:1.1.1.1'), toIPv6('::'), toIPv6('::'), 'allow', 'TLS', 100, 1,
       ['www.example.co.uk', '10.2.0.10', 'printer', '2001:db8::1', '[2001:db8::2]', 'mail.example.com'][intDiv(number, 8) % 6 + 1], ['news']
FROM numbers(` + strconv.Itoa(n) + `)`)
	}
	insert(1440, "6")
	sites := func() string {
		return q("SELECT site, sum(bytes), sum(flows) FROM gencore.sites_1h GROUP BY site ORDER BY site FORMAT CSV")
	}
	const old = "\"\",72000,720\n\"0.10\",24000,240\n\"example.co.uk\",24000,240\n\"example.com\",24000,240"
	if got := sites(); got != old {
		t.Fatalf("before 014 (the old view's names expected):\n%s", got)
	}
	const fixed = "\"10.2.0.10\",24000,240\n\"2001:db8::1\",24000,240\n\"[2001:db8::2]\",24000,240\n\"example.co.uk\",24000,240\n\"example.com\",24000,240\n\"printer\",24000,240"
	// The view's creation time has a resolution of one second: flows of that second are not
	// rebuilt. These flows are older, as an appliance's are.
	time.Sleep(1100 * time.Millisecond)
	if _, err := Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	if got := sites(); got != fixed {
		t.Fatalf("after 014:\n%s", got)
	}
	// The appliance installer applies every file on each install and upgrade.
	for _, stmt := range chschema.Statements(fix) {
		stmts := []string{stmt}
		if c != "" {
			if stmts, err = chschema.ClusterStatements(stmt, c); err != nil {
				t.Fatal(err)
			}
		}
		for _, s := range stmts {
			q(s)
		}
	}
	if got := sites(); got != fixed {
		t.Fatalf("014 applied again:\n%s", got)
	}
	// New flows through the new view.
	insert(48, "1")
	if got := q("SELECT sum(bytes) FROM gencore.sites_1h WHERE site IN ('10.2.0.10', 'printer')"); got != "49600" {
		t.Fatalf("new flows: %s", got)
	}
	if got := q("SELECT count() FROM gencore.sites_1h WHERE site = '' OR match(site, '^[0-9]+\\\\.[0-9]+$')"); got != "0" {
		t.Fatalf("misnamed rows left: %s", got)
	}
}
