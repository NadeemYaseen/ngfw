package vppmetrics

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestGfwCollector(t *testing.T) {
	calls := 0
	g := GfwCounters{Available: true, Mode: "enforce", MaxSessions: 262144, Judged: 10, Rejudged: 2,
		Verdicts: map[string]uint64{"allow_rule": 7, "deny_default": 3}, Unjudged: map[string]uint64{"fragment": 1},
		ALG: map[string]uint64{"expected": 1}, Sync: map[string]uint64{"imported": 4}, SingleJudged: 5, SingleDenied: 1}
	var err error
	c := NewGfwCollector(func(context.Context) (GfwCounters, error) { calls++; return g, err })
	now := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return now }
	want := `
# HELP gencore_gfw_v2_mode 1 for the engine's current mode.
# TYPE gencore_gfw_v2_mode gauge
gencore_gfw_v2_mode{mode="enforce"} 1
gencore_gfw_v2_mode{mode="off"} 0
gencore_gfw_v2_mode{mode="shadow"} 0
# HELP gencore_gfw_v2_verdicts_total Connections by verdict.
# TYPE gencore_gfw_v2_verdicts_total counter
gencore_gfw_v2_verdicts_total{verdict="allow_rule"} 7
gencore_gfw_v2_verdicts_total{verdict="deny_default"} 3
# HELP gencore_gfw_v2_session_sync_total HA session sync on this node, by event.
# TYPE gencore_gfw_v2_session_sync_total counter
gencore_gfw_v2_session_sync_total{event="imported"} 4
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "gencore_gfw_v2_mode", "gencore_gfw_v2_verdicts_total", "gencore_gfw_v2_session_sync_total"); err != nil {
		t.Fatal(err)
	}
	if n := testutil.CollectAndCount(c); n != 14 {
		t.Errorf("%d metrics", n)
	}
	if calls != 1 {
		t.Errorf("%d reads within the cache interval, want 1", calls)
	}
	// The data plane goes away: only available 0.
	now = now.Add(3 * time.Second)
	err = errors.New("data plane not connected")
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	if err := testutil.GatherAndCompare(reg, strings.NewReader(`
# HELP gencore_gfw_v2_available 1 when gfw v2 (the session firewall) is loaded and its counters could be read.
# TYPE gencore_gfw_v2_available gauge
gencore_gfw_v2_available 0
`)); err != nil {
		t.Fatal(err)
	}
}
