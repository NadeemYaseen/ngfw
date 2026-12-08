// Package livestats samples the data-plane interface counters once a second and keeps the last
// few minutes of rates in memory, for the live graphs of the dashboard (ADR-0064 §1).
package livestats

import (
	"context"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

// Source reads the interface counters; *vppconn.Stats implements it.
type Source interface {
	InterfaceCounters(ctx context.Context) ([]vppconn.InterfaceCounter, error)
}

// Point is [unix ms, received bits/s, transmitted bits/s].
type Point [3]float64

// Interface is one interface's current rates and recent series.
type Interface struct {
	Name  string  `json:"name"`
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
	RxPps float64 `json:"rx_pps"`
	TxPps float64 `json:"tx_pps"`
	// Points newer than the request's `after`, oldest first.
	Points []Point `json:"points"`
}

// Rates is the response of GET /system/dataplane/rates.
type Rates struct {
	IntervalMs int64       `json:"interval_ms"`
	Now        int64       `json:"now"`
	Interfaces []Interface `json:"interfaces"`
}

// internal matches VPP's own interfaces, which are not the operator's: local0, the host TAPs of
// linux-cp and the IDS mirror, memif, and the slots of removed interfaces ("deleted").
var internal = regexp.MustCompile(`^(local0$|tap\d+$|memif|deleted$)`)

type series struct {
	prev         vppconn.InterfaceCounter
	prevAt       time.Time
	have         bool
	pts          []Point // ring, oldest at head
	head, n      int
	rxPps, txPps float64
}

// Sampler keeps the rates. Run it with Run; read it with Rates.
type Sampler struct {
	src      Source
	interval time.Duration
	keep     int
	now      func() time.Time

	mu     sync.Mutex
	byName map[string]*series
	up     bool
}

// New creates a sampler reading every interval (default 1 s) and keeping keep points (default
// 300).
func New(src Source, interval time.Duration, keep int) *Sampler {
	if interval <= 0 {
		interval = time.Second
	}
	if keep <= 0 {
		keep = 300
	}
	return &Sampler{src: src, interval: interval, keep: keep, now: time.Now, byName: map[string]*series{}}
}

// Run samples until ctx ends.
func (s *Sampler) Run(ctx context.Context) {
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

func (s *Sampler) sample(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, s.interval)
	ifs, err := s.src.InterfaceCounters(cctx)
	cancel()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		// VPP is down or restarting: the series restart when it is back.
		s.up = false
		clear(s.byName)
		return
	}
	s.up = true
	seen := make(map[string]bool, len(ifs))
	for _, c := range ifs {
		if internal.MatchString(c.Name) {
			continue
		}
		seen[c.Name] = true
		sr := s.byName[c.Name]
		if sr == nil {
			sr = &series{pts: make([]Point, s.keep)}
			s.byName[c.Name] = sr
		}
		if sr.have && c.RxBytes >= sr.prev.RxBytes && c.TxBytes >= sr.prev.TxBytes &&
			c.RxPackets >= sr.prev.RxPackets && c.TxPackets >= sr.prev.TxPackets {
			if dt := now.Sub(sr.prevAt).Seconds(); dt > 0 {
				p := Point{float64(now.UnixMilli()),
					float64(c.RxBytes-sr.prev.RxBytes) * 8 / dt,
					float64(c.TxBytes-sr.prev.TxBytes) * 8 / dt}
				sr.rxPps = float64(c.RxPackets-sr.prev.RxPackets) / dt
				sr.txPps = float64(c.TxPackets-sr.prev.TxPackets) / dt
				sr.push(p)
			}
		} else if sr.have {
			// A counter went backwards: VPP restarted or the interface was recreated.
			sr.head, sr.n = 0, 0
		}
		sr.prev, sr.prevAt, sr.have = c, now, true
	}
	for name := range s.byName {
		if !seen[name] {
			delete(s.byName, name)
		}
	}
}

func (sr *series) push(p Point) {
	k := len(sr.pts)
	if sr.n < k {
		sr.pts[(sr.head+sr.n)%k] = p
		sr.n++
		return
	}
	sr.pts[sr.head] = p
	sr.head = (sr.head + 1) % k
}

// Up reports whether the last read of the counters succeeded.
func (s *Sampler) Up() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.up
}

// Rates returns every interface's current rates and its points newer than afterMs (all points
// when afterMs is 0), interfaces sorted by name.
func (s *Sampler) Rates(afterMs int64) Rates {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Rates{IntervalMs: s.interval.Milliseconds(), Now: s.now().UnixMilli(), Interfaces: []Interface{}}
	for name, sr := range s.byName {
		i := Interface{Name: name, Points: []Point{}}
		k := len(sr.pts)
		for j := 0; j < sr.n; j++ {
			p := sr.pts[(sr.head+j)%k]
			if int64(p[0]) > afterMs {
				i.Points = append(i.Points, p)
			}
		}
		if sr.n > 0 {
			last := sr.pts[(sr.head+sr.n-1)%k]
			i.RxBps, i.TxBps, i.RxPps, i.TxPps = last[1], last[2], sr.rxPps, sr.txPps
		}
		out.Interfaces = append(out.Interfaces, i)
	}
	sort.Slice(out.Interfaces, func(a, b int) bool { return out.Interfaces[a].Name < out.Interfaces[b].Name })
	return out
}
