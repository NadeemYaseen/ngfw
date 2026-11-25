package vppconn

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"go.fd.io/govpp/adapter"
	"go.fd.io/govpp/adapter/statsclient"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"
)

// InterfaceCounter is a view of per-interface counters from the VPP stats segment.
type InterfaceCounter struct {
	Index     uint32 `json:"index"`
	Name      string `json:"name"`
	RxPackets uint64 `json:"rx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxPackets uint64 `json:"tx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxErrors  uint64 `json:"rx_errors"`
	TxErrors  uint64 `json:"tx_errors"`
	Drops     uint64 `json:"drops"`
	Punts     uint64 `json:"punts"`
	RxNoBuf   uint64 `json:"rx_no_buf"`
	RxMiss    uint64 `json:"rx_miss"`
}

// SystemCounters are the global data-plane gauges.
type SystemCounters struct {
	VectorRate          uint64   `json:"vector_rate"`
	InputRate           uint64   `json:"input_rate"`
	Workers             uint64   `json:"workers"`
	VectorRatePerWorker []uint64 `json:"vector_rate_per_worker"`
	Heartbeat           uint64   `json:"heartbeat"`
}

// ErrorCounter is one non-zero VPP error counter, summed over threads ("node/reason").
type ErrorCounter struct {
	Name  string `json:"name"`
	Value uint64 `json:"value"`
}

// BufferPool is one VPP buffer pool.
type BufferPool struct {
	Name      string  `json:"name"`
	Cached    float64 `json:"cached"`
	Used      float64 `json:"used"`
	Available float64 `json:"available"`
}

// NodeCounter is one graph node's runtime counters (only nodes that ran).
type NodeCounter struct {
	Name    string `json:"name"`
	Calls   uint64 `json:"calls"`
	Vectors uint64 `json:"vectors"`
	Clocks  uint64 `json:"clocks"`
}

// Snapshot is a consistent-enough read of the stats segment taken in one call.
type Snapshot struct {
	TakenAt    time.Time          `json:"taken_at"`
	System     SystemCounters     `json:"system"`
	Interfaces []InterfaceCounter `json:"interfaces"`
	Errors     []ErrorCounter     `json:"errors"`
	Buffers    []BufferPool       `json:"buffers"`
	Nodes      []NodeCounter      `json:"nodes,omitempty"`
}

// Stats reads the VPP stats shared-memory segment. It connects lazily on first use and drops the
// connection after any read error so the next call reconnects (the segment is recreated when VPP
// restarts).
type Stats struct {
	socket string
	mu     sync.Mutex
	conn   *core.StatsConnection
	raw    adapter.StatsAPI // generic counters (/acl/<n>/matches) need the raw adapter
}

// RuleCounter is a per-ACL-rule match counter (FW-05, ADR-0030).
type RuleCounter struct {
	Packets, Bytes uint64
}

// ACLMatches returns the match counters of every ACL, by acl_index then rule index, summed over
// workers. The counters only count once acl_stats_intf_counters_enable is on (the renderer does
// it on every connect). Packets matched by an existing session are not counted: for permit rules
// the counter is the packets that opened connections, for deny rules the packets dropped.
func (s *Stats) ACLMatches(ctx context.Context) (map[uint32][]RuleCounter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raw == nil {
		c := statsclient.NewStatsClient(s.socket)
		if err := c.Connect(); err != nil {
			return nil, fmt.Errorf("vpp stats %s: %w", s.socket, err)
		}
		s.raw = c
	}
	entries, err := s.raw.DumpStats(`^/acl/[0-9]+/matches$`)
	if err != nil {
		_ = s.raw.Disconnect()
		s.raw = nil
		return nil, fmt.Errorf("vpp stats: acl matches: %w", err)
	}
	out := map[uint32][]RuleCounter{}
	for _, e := range entries {
		var idx uint32
		if _, err := fmt.Sscanf(string(e.Name), "/acl/%d/matches", &idx); err != nil {
			continue
		}
		data, ok := e.Data.(adapter.CombinedCounterStat)
		if !ok {
			continue
		}
		var sums []RuleCounter
		for _, perThread := range data {
			for rule, c := range perThread {
				for len(sums) <= rule {
					sums = append(sums, RuleCounter{})
				}
				sums[rule].Packets += c.Packets()
				sums[rule].Bytes += c.Bytes()
			}
		}
		out[idx] = sums
	}
	return out, nil
}

// NewStats creates a lazy stats reader for the given stats socket path.
func NewStats(socket string) *Stats {
	if socket == "" {
		socket = statsclient.DefaultSocketName
	}
	return &Stats{socket: socket}
}

func (s *Stats) ensure() (*core.StatsConnection, error) {
	if s.conn != nil {
		return s.conn, nil
	}
	c, err := core.ConnectStats(statsclient.NewStatsClient(s.socket))
	if err != nil {
		return nil, fmt.Errorf("vpp stats %s: %w", s.socket, err)
	}
	s.conn = c
	return c, nil
}

func (s *Stats) drop() {
	if s.raw != nil {
		_ = s.raw.Disconnect()
		s.raw = nil
	}
	if s.conn != nil {
		s.conn.Disconnect()
		s.conn = nil
	}
}

// InterfaceCounters returns counters for all interfaces known to the stats segment.
func (s *Stats) InterfaceCounters(ctx context.Context) ([]InterfaceCounter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.ensure()
	if err != nil {
		return nil, err
	}
	var st api.InterfaceStats
	if err := c.GetInterfaceStats(&st); err != nil {
		s.drop()
		return nil, fmt.Errorf("vpp stats: interface counters: %w", err)
	}
	out := make([]InterfaceCounter, 0, len(st.Interfaces))
	for _, i := range st.Interfaces {
		out = append(out, InterfaceCounter{
			Index:     i.InterfaceIndex,
			Name:      i.InterfaceName,
			RxPackets: i.Rx.Packets,
			RxBytes:   i.Rx.Bytes,
			TxPackets: i.Tx.Packets,
			TxBytes:   i.Tx.Bytes,
			RxErrors:  i.RxErrors,
			TxErrors:  i.TxErrors,
			Drops:     i.Drops,
			Punts:     i.Punts,
			RxNoBuf:   i.RxNoBuf,
			RxMiss:    i.RxMiss,
		})
	}
	return out, nil
}

// Snapshot reads system, interface, error and buffer counters (and node runtimes when
// withNodes) in one locked pass. Only non-zero error counters and nodes that ran are returned,
// which keeps the result small (VPP registers thousands of counters).
func (s *Stats) Snapshot(ctx context.Context, withNodes bool) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ifs, err := s.InterfaceCounters(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.ensure()
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{TakenAt: time.Now().UTC(), Interfaces: ifs, Errors: []ErrorCounter{}, Buffers: []BufferPool{}}
	var sys api.SystemStats
	if err := c.GetSystemStats(&sys); err != nil {
		s.drop()
		return nil, fmt.Errorf("vpp stats: system: %w", err)
	}
	snap.System = SystemCounters{VectorRate: sys.VectorRate, InputRate: sys.InputRate, Workers: sys.NumWorkerThreads, VectorRatePerWorker: sys.VectorRatePerWorker, Heartbeat: sys.Heartbeat}
	var es api.ErrorStats
	if err := c.GetErrorStats(&es); err != nil {
		s.drop()
		return nil, fmt.Errorf("vpp stats: errors: %w", err)
	}
	for _, e := range es.Errors {
		var sum uint64
		for _, v := range e.Values {
			sum += v
		}
		if sum > 0 {
			snap.Errors = append(snap.Errors, ErrorCounter{Name: e.CounterName, Value: sum})
		}
	}
	var bs api.BufferStats
	if err := c.GetBufferStats(&bs); err != nil {
		s.drop()
		return nil, fmt.Errorf("vpp stats: buffers: %w", err)
	}
	for name, b := range bs.Buffer {
		snap.Buffers = append(snap.Buffers, BufferPool{Name: name, Cached: b.Cached, Used: b.Used, Available: b.Available})
	}
	sort.Slice(snap.Buffers, func(i, j int) bool { return snap.Buffers[i].Name < snap.Buffers[j].Name })
	sort.Slice(snap.Errors, func(i, j int) bool { return snap.Errors[i].Name < snap.Errors[j].Name })
	if withNodes {
		var ns api.NodeStats
		if err := c.GetNodeStats(&ns); err != nil {
			s.drop()
			return nil, fmt.Errorf("vpp stats: nodes: %w", err)
		}
		for _, n := range ns.Nodes {
			if n.Calls > 0 {
				snap.Nodes = append(snap.Nodes, NodeCounter{Name: n.NodeName, Calls: n.Calls, Vectors: n.Vectors, Clocks: n.Clocks})
			}
		}
	}
	return snap, nil
}

// Close releases the stats connection if open.
func (s *Stats) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop()
}
