package telemetry

import (
	"context"
	"runtime"
	"time"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

// HealthRow is one sample of gencore.device_health.
type HealthRow struct {
	TS       string            `json:"ts"` // RFC 3339 UTC (ClickHouse best_effort parsing)
	DeviceID string            `json:"device_id"`
	Metric   string            `json:"metric"`
	Labels   map[string]string `json:"labels"`
	Value    float64           `json:"value"`
}

// CounterReader supplies interface counters; *vppconn.Stats satisfies it.
type CounterReader interface {
	InterfaceCounters(ctx context.Context) ([]vppconn.InterfaceCounter, error)
}

// HealthSource samples VPP interface counters and agent process metrics into device_health.
type HealthSource struct {
	Counters CounterReader // nil = no data-plane metrics (VPP absent)
	Interval time.Duration // default 10s
	Now      func() time.Time
	Policy   Policy
}

// Name implements Source.
func (s *HealthSource) Name() string { return "health" }

// Run implements Source.
func (s *HealthSource) Run(ctx context.Context, p *Pipeline) error {
	interval := s.Interval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	policy := s.Policy
	if policy.MaxRows == 0 {
		policy = Policy{MaxRows: 2000, FlushEvery: interval, DropNewest: true}
	}
	t, err := p.Table("device_health", policy)
	if err != nil {
		return err
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		s.sample(ctx, t, p.DeviceID(), now().UTC())
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (s *HealthSource) sample(ctx context.Context, t *Table, device string, ts time.Time) {
	stamp := ts.Format(time.RFC3339)
	push := func(metric string, labels map[string]string, v float64) {
		if labels == nil {
			labels = map[string]string{}
		}
		_ = t.Push(HealthRow{TS: stamp, DeviceID: device, Metric: metric, Labels: labels, Value: v})
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	push("agent.goroutines", nil, float64(runtime.NumGoroutine()))
	push("agent.heap_bytes", nil, float64(ms.HeapAlloc))
	if s.Counters == nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	counters, err := s.Counters.InterfaceCounters(cctx)
	if err != nil {
		push("vpp.stats_available", nil, 0)
		return
	}
	push("vpp.stats_available", nil, 1)
	for _, c := range counters {
		l := map[string]string{"if": c.Name}
		push("if.rx_packets", l, float64(c.RxPackets))
		push("if.rx_bytes", l, float64(c.RxBytes))
		push("if.tx_packets", l, float64(c.TxPackets))
		push("if.tx_bytes", l, float64(c.TxBytes))
		push("if.rx_errors", l, float64(c.RxErrors))
		push("if.tx_errors", l, float64(c.TxErrors))
		push("if.drops", l, float64(c.Drops))
	}
}
