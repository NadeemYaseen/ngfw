package integration

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/retention"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Retention per data set (TEL-15, ADR-0110): the configured days become the tables' TTLs,
// data sets left out keep theirs, and shortening drops what is older at once.
func TestRetentionApplyAndStatus(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	if os.Getenv("GENCORE_CH_CLUSTER") != "" {
		t.Skip("appliance retention runs on a single-node store")
	}
	applySchema(t, base)
	exec(t, base, `INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, exporter) VALUES
		(now64(3) - INTERVAL 10 DAY, now64(3), now64(3), 'dev-1', 'fwd', 4, 6, toIPv6('10.0.0.1'), toIPv6('1.1.1.1'), 1, 443, 1, 100, 'allow', 'TLS', 'vpp'),
		(now64(3), now64(3), now64(3), 'dev-1', 'fwd', 4, 6, toIPv6('10.0.0.1'), toIPv6('1.1.1.1'), 1, 443, 1, 200, 'allow', 'TLS', 'vpp')`)
	m := retention.New(retention.Config{URL: base})
	ctx := context.Background()

	byID := func(st retention.Status) map[string]retention.DatasetStatus {
		out := map[string]retention.DatasetStatus{}
		for _, d := range st.Datasets {
			out[d.ID] = d
		}
		return out
	}
	st, err := m.Status(ctx, appconfig.Retention{})
	if err != nil {
		t.Fatal(err)
	}
	ds := byID(st)
	want := map[string]int{"flows": 30, "sessions": 90, "web": 30, "alerts": 180, "nat": 180, "stats": 365, "traffic": 730, "summaries": 730, "health": 90, "zeek": 30}
	for id, days := range want {
		if ds[id].EffectiveDays != days {
			t.Errorf("%s: installed %d days, want %d", id, ds[id].EffectiveDays, days)
		}
	}
	if f := ds["flows"]; f.Rows != 2 || f.Bytes == 0 || f.Oldest == nil || f.BytesPerDay == 0 {
		t.Errorf("flows status: %+v", f)
	}
	if st.DiskTotal == 0 {
		t.Errorf("no disk size: %+v", st)
	}

	cfg := appconfig.Retention{FlowsDays: 7, StatsDays: 400, ZeekDays: 14}
	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(ctx, cfg); err != nil { // idempotent
		t.Fatal(err)
	}
	st, err = m.Status(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ds = byID(st)
	if ds["flows"].EffectiveDays != 7 || ds["flows"].ConfiguredDays != 7 || ds["stats"].EffectiveDays != 400 || ds["sessions"].EffectiveDays != 90 || ds["zeek"].EffectiveDays != 14 {
		t.Fatalf("after apply: %+v", st.Datasets)
	}
	if got := strings.TrimSpace(exec(t, base, "SELECT sum(bytes) FROM gencore.flows")); got != "200" {
		t.Fatalf("the 10-day-old flow outlived a 7-day retention: sum %s", got)
	}
	if got := strings.TrimSpace(exec(t, base, "SELECT sum(bytes_up) FROM gencore.usage_1h")); got != "300" {
		t.Fatalf("hourly summary lost data with the flows: %s", got)
	}
	if st.LastError != "" {
		t.Fatal(st.LastError)
	}
}
