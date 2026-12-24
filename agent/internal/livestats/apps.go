package livestats

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

// AppSource reads gdpi's per-application counters; *vppconn.Stats implements it.
type AppSource interface {
	AppCounters(ctx context.Context) ([]vppconn.AppCounter, error)
}

// AppRate is one application's live traffic (ADR-0104): totals since VPP started and the rates
// over the last sampling interval.
type AppRate struct {
	Name    string `json:"name"`
	Flows   uint64 `json:"flows"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
	// Bps is bits per second, Pps packets per second, FlowsPerS new flows per second.
	Bps       float64 `json:"bps"`
	Pps       float64 `json:"pps"`
	FlowsPerS float64 `json:"flows_per_s"`
}

// AppsLive is the response of GET /firewall/applications/live.
type AppsLive struct {
	IntervalMs int64 `json:"interval_ms"`
	Now        int64 `json:"now"`
	// Available is false when gdpi is not running (no interface with DPI, or VPP down).
	Available    bool      `json:"available"`
	Applications []AppRate `json:"applications"`
}

// AppSampler samples the per-application counters and keeps the latest rates.
type AppSampler struct {
	src      AppSource
	interval time.Duration
	now      func() time.Time

	mu     sync.Mutex
	prev   map[uint32]vppconn.AppCounter
	prevAt time.Time
	rates  []AppRate
	up     bool
}

// NewApps creates an application sampler reading every interval (default 2 s).
func NewApps(src AppSource, interval time.Duration) *AppSampler {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	return &AppSampler{src: src, interval: interval, now: time.Now}
}

// Run samples until ctx ends.
func (s *AppSampler) Run(ctx context.Context) {
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		s.sample(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *AppSampler) sample(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, s.interval)
	cs, err := s.src.AppCounters(cctx)
	cancel()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || len(cs) == 0 {
		// VPP down, or gdpi not enabled yet: rates restart when the counters are back.
		s.up, s.prev, s.rates = false, nil, nil
		return
	}
	dt := now.Sub(s.prevAt).Seconds()
	rates := make([]AppRate, 0, len(cs))
	cur := make(map[uint32]vppconn.AppCounter, len(cs))
	for _, c := range cs {
		cur[c.ID] = c
		r := AppRate{Name: c.Name, Flows: c.Flows, Packets: c.Packets, Bytes: c.Bytes}
		if p, ok := s.prev[c.ID]; ok && dt > 0 && c.Bytes >= p.Bytes && c.Packets >= p.Packets && c.Flows >= p.Flows {
			r.Bps = float64(c.Bytes-p.Bytes) * 8 / dt
			r.Pps = float64(c.Packets-p.Packets) / dt
			r.FlowsPerS = float64(c.Flows-p.Flows) / dt
		}
		rates = append(rates, r)
	}
	sort.Slice(rates, func(a, b int) bool {
		if rates[a].Bps != rates[b].Bps {
			return rates[a].Bps > rates[b].Bps
		}
		if rates[a].Bytes != rates[b].Bytes {
			return rates[a].Bytes > rates[b].Bytes
		}
		return rates[a].Name < rates[b].Name
	})
	s.prev, s.prevAt, s.rates, s.up = cur, now, rates, true
}

// Apps returns the latest rates, fastest first.
func (s *AppSampler) Apps() AppsLive {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := AppsLive{IntervalMs: s.interval.Milliseconds(), Now: s.now().UnixMilli(), Available: s.up, Applications: []AppRate{}}
	out.Applications = append(out.Applications, s.rates...)
	return out
}
