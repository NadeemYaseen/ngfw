package alerting

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"os"
	"slices"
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

func TestScore(t *testing.T) {
	med, z, ok := score(9000, []float64{1000, 1200, 900, 1100})
	if !ok || med != 1050 || math.Abs(z-(9000-1050)/(1.4826*100)) > 1e-9 {
		t.Fatalf("median %v z %v", med, z)
	}
	// A flat history: the deviation is at least 10 % of the median.
	if _, z, _ := score(110, []float64{100, 100, 100, 100}); math.Abs(z-1) > 1e-9 {
		t.Fatalf("flat history z %v", z)
	}
	// Not enough history (fewer than half of the periods with data).
	if _, _, ok := score(500, []float64{0, 0, 0, 100}); ok {
		t.Fatal("scored without history")
	}
	// A past anomaly barely moves the median.
	if med, _, _ := score(1000, []float64{1000, 1000, 50000, 1000}); med != 1000 {
		t.Fatalf("median pulled by an outlier: %v", med)
	}
}

func TestAnomalyParams(t *testing.T) {
	p, err := ParseParams("telemetry_anomaly", json.RawMessage(`{"query":{"metric":"bytes_down","threshold":1000}}`))
	if err != nil || p.Baseline.Season != "weekly" || p.Baseline.Periods != 4 || p.Baseline.Sensitivity != 3 || p.WindowMinutes != 15 {
		t.Fatalf("defaults %+v %v", p.Baseline, err)
	}
	p, err = ParseParams("telemetry_anomaly", json.RawMessage(`{"query":{"metric":"connections"},"baseline":{"season":"daily"}}`))
	if err != nil || p.Baseline.Periods != 7 {
		t.Fatalf("daily %+v %v", p.Baseline, err)
	}
	for _, bad := range []string{
		`{"query":{"metric":"bytes"},"baseline":{"periods":5}}`,                   // weekly beyond the flow retention
		`{"query":{"metric":"bytes"},"baseline":{"season":"daily","periods":40}}`, // likewise
		`{"query":{"metric":"bytes"},"baseline":{"sensitivity":0.5}}`,
		`{"query":{"metric":"bytes"},"window_minutes":2}`,
		`{"query":{"metric":"bytes","op":"below","per":"client"}}`,
		`{"baseline":{}}`,
	} {
		if _, err := ParseParams("telemetry_anomaly", json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseParams("telemetry_query", json.RawMessage(`{"query":{"metric":"bytes"},"baseline":{}}`)); err == nil {
		t.Error("baseline accepted on a query rule")
	}
}

func TestTelemetryAnomalyRules(t *testing.T) {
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
	active := "active"
	a, b, c := "6f1c2a3e-1b2c-4d5e-8f90-0000000000a1", "6f1c2a3e-1b2c-4d5e-8f90-0000000000b2", "6f1c2a3e-1b2c-4d5e-8f90-0000000000c3"
	for _, d := range []struct{ id, name string }{{a, "edge-a"}, {b, "edge-b"}, {c, "edge-c"}} {
		if _, err := st.CreateDevice(ctx, store.DeviceInput{ID: d.id, Name: d.name}); err != nil {
			t.Fatal(err)
		}
		_, _ = st.UpdateDevice(ctx, d.id, store.DevicePatch{Status: &active})
	}
	now := time.Now().UTC()
	at := func(weeks int) string {
		return now.Add(-time.Duration(weeks)*7*24*time.Hour - 5*time.Minute).Format("2006-01-02 15:04:05")
	}
	var rows []string
	flow := func(ts, dev, dir, client string, bytes int) {
		src, dst := client, "142.250.1.1"
		if dir == "rev" {
			src, dst = dst, client
		}
		rows = append(rows, fmt.Sprintf("(toDateTime64('%s', 3, 'UTC'), now64(3), now64(3), '%s', 'lan', 'wan', '%s', 4, 6, toIPv6('%s'), toIPv6('%s'), 50000, 443, 1, %d, 'allow', 'TLS', 'Web', '', [], '', 'vpp')",
			ts, dev, dir, src, dst, bytes))
	}
	// edge-a: 10.0.0.5 usually downloads about 1 KB in this window, now 9 KB; 10.0.0.6 is
	// steady; 10.0.0.7 is new (no history).
	for k, v := range map[int]int{1: 1000, 2: 1200, 3: 900, 4: 1100} {
		flow(at(k), a, "rev", "10.0.0.5", v)
		flow(at(k), a, "rev", "10.0.0.6", 1000)
	}
	flow(at(0), a, "rev", "10.0.0.5", 9000)
	flow(at(0), a, "rev", "10.0.0.6", 1100)
	flow(at(0), a, "rev", "10.0.0.7", 50000)
	// edge-b: usually 10 connections in this window, none now. edge-c: one week of history only.
	for k := 1; k <= 4; k++ {
		for range 10 {
			flow(at(k), b, "fwd", "10.1.0.9", 100)
		}
	}
	for range 10 {
		flow(at(2), c, "fwd", "10.2.0.9", 100)
	}
	chExec(t, base, "INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, app_category, sni, web_categories, client_user, exporter) VALUES "+strings.Join(rows, ", "))

	e := &Engine{St: st, CH: &ClickHouse{URL: base}, Log: slog.New(slog.DiscardHandler)}
	defer e.Close()
	cases := []struct {
		name, params string
		subjects     []string
		message      string
	}{
		{"client far above its usual download", `{"query":{"metric":"bytes_down","threshold":5000,"per":"client"}}`,
			[]string{"10.0.0.5 on edge-a=9000/1050"},
			"10.0.0.5 on edge-a: download 8.79 KB in 15 minutes, usually 1.03 KB (median, same time, last 4 weeks)"},
		{"the floor suppresses it", `{"query":{"metric":"bytes_down","threshold":20000,"per":"client"}}`, nil, ""},
		{"still an anomaly at sensitivity 10", `{"query":{"metric":"bytes_down","per":"client"},"baseline":{"sensitivity":10}}`,
			[]string{"10.0.0.5 on edge-a=9000/1050"}, ""},
		{"appliance gone quiet", `{"query":{"metric":"connections","op":"below","threshold":5}}`,
			[]string{"edge-b=0/10"}, "edge-b: connections 0 in 15 minutes, usually 10 (median, same time, last 4 weeks)"},
		{"daily baseline without daily history", `{"query":{"metric":"bytes_down","per":"client"},"baseline":{"season":"daily","periods":3}}`, nil, ""},
	}
	for _, tc := range cases {
		p, err := ParseParams("telemetry_anomaly", json.RawMessage(tc.params))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		r := store.AlertRule{Name: tc.name, Kind: "telemetry_anomaly"}
		subs, err := e.match(ctx, r, p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, s := range subs {
			got = append(got, fmt.Sprintf("%s=%.0f/%.0f", s.Name, s.Value, s.Baseline))
		}
		if !slices.Equal(got, tc.subjects) {
			t.Errorf("%s: subjects %v, want %v", tc.name, got, tc.subjects)
			continue
		}
		if tc.message != "" {
			if m := message(r, p, subs[0], "firing"); m != tc.message {
				t.Errorf("%s: message %q, want %q", tc.name, m, tc.message)
			}
			if m := message(r, p, subs[0], "resolved"); !strings.HasPrefix(m, "resolved: ") || !strings.Contains(m, "usual range") {
				t.Errorf("%s: resolved message %q", tc.name, m)
			}
		}
	}
}
