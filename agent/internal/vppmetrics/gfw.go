package vppmetrics

import (
	"context"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// GfwCounters are gfw v2's counters (the session firewall, ADR-0130), as gfw_v2_get reads them.
type GfwCounters struct {
	Available   bool
	Mode        string // off, shadow, enforce
	MaxSessions uint32
	Judged      uint64
	Rejudged    uint64
	// Verdicts by kind: allow_rule, allow_default, deny_rule, deny_default, deny_state, to_self,
	// no_dst_zone.
	Verdicts map[string]uint64
	// Packets passed unjudged, by reason: icmp_error, fragment, other, overflow.
	Unjudged map[string]uint64
	// ALG data connections: expected, allowed, refused.
	ALG map[string]uint64
	// HA session sync on this node: imported, refreshed, failed, took_over, adopted.
	Sync map[string]uint64
	// Packets without a session judged one by one, and of those denied.
	SingleJudged, SingleDenied uint64
}

// GfwSource reads gfw v2's counters; an error means the data plane is not connected.
type GfwSource func(ctx context.Context) (GfwCounters, error)

// GfwCollector exports gfw v2's counters (TEL-01). It reads them at most every MinInterval
// (default 2 s), so scrapes do not multiply API calls to VPP. Without gfw v2, or with the data
// plane down, only gencore_gfw_v2_available is exported (0).
type GfwCollector struct {
	src         GfwSource
	minInterval time.Duration
	timeout     time.Duration
	now         func() time.Time

	mu     sync.Mutex
	last   GfwCounters
	ok     bool
	lastAt time.Time

	available, mode, maxSessions, judged, rejudged, verdicts, unjudged, alg, syncD, single, singleDenied *prometheus.Desc
}

// NewGfwCollector returns a collector reading src.
func NewGfwCollector(src GfwSource) *GfwCollector {
	d := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("gencore_gfw_v2_"+name, help, labels, nil)
	}
	return &GfwCollector{src: src, minInterval: 2 * time.Second, timeout: 3 * time.Second, now: time.Now,
		available:    d("available", "1 when gfw v2 (the session firewall) is loaded and its counters could be read."),
		mode:         d("mode", "1 for the engine's current mode.", "mode"),
		maxSessions:  d("session_table_size", "Sessions the session table holds at most."),
		judged:       d("judged_total", "Connections judged by policy."),
		rejudged:     d("rejudged_total", "Connections judged again after a policy change."),
		verdicts:     d("verdicts_total", "Connections by verdict.", "verdict"),
		unjudged:     d("unjudged_packets_total", "Packets passed to stage 1 unjudged, by reason.", "reason"),
		alg:          d("alg_total", "ALG data connections: announced, allowed as announced, refused.", "event"),
		syncD:        d("session_sync_total", "HA session sync on this node, by event.", "event"),
		single:       d("sessionless_judged_total", "Packets without a session judged one by one."),
		singleDenied: d("sessionless_denied_total", "Packets without a session denied."),
	}
}

// Describe implements prometheus.Collector.
func (c *GfwCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{c.available, c.mode, c.maxSessions, c.judged, c.rejudged, c.verdicts, c.unjudged, c.alg, c.syncD, c.single, c.singleDenied} {
		ch <- d
	}
}

func (c *GfwCollector) read() (GfwCounters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lastAt.IsZero() && c.now().Sub(c.lastAt) < c.minInterval {
		return c.last, c.ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	g, err := c.src(ctx)
	c.last, c.ok, c.lastAt = g, err == nil && g.Available, c.now()
	return c.last, c.ok
}

// Collect implements prometheus.Collector.
func (c *GfwCollector) Collect(ch chan<- prometheus.Metric) {
	g, ok := c.read()
	if !ok {
		ch <- prometheus.MustNewConstMetric(c.available, prometheus.GaugeValue, 0)
		return
	}
	gauge := func(d *prometheus.Desc, v float64, l ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, l...)
	}
	counter := func(d *prometheus.Desc, v uint64, l ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), l...)
	}
	gauge(c.available, 1)
	for _, m := range []string{"off", "shadow", "enforce"} {
		v := 0.0
		if g.Mode == m {
			v = 1
		}
		gauge(c.mode, v, m)
	}
	gauge(c.maxSessions, float64(g.MaxSessions))
	counter(c.judged, g.Judged)
	counter(c.rejudged, g.Rejudged)
	counter(c.single, g.SingleJudged)
	counter(c.singleDenied, g.SingleDenied)
	for _, x := range []struct {
		d *prometheus.Desc
		m map[string]uint64
	}{{c.verdicts, g.Verdicts}, {c.unjudged, g.Unjudged}, {c.alg, g.ALG}, {c.syncD, g.Sync}} {
		for k, v := range x.m {
			counter(x.d, v, k)
		}
	}
}
