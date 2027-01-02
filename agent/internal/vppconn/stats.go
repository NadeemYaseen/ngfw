package vppconn

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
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
	// RxBroadcast and RxMulticast are received broadcast and multicast packets (FW-14).
	RxBroadcast uint64 `json:"rx_broadcast"`
	RxMulticast uint64 `json:"rx_multicast"`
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
	entries, err := s.dumpLocked(`^/acl/[0-9]+/matches$`)
	if err != nil {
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

// dumpLocked reads the entries matching the patterns afresh through the raw adapter. The core
// connection's cached directory does not refresh symlinked entries: VPP's error counters
// (/err/<node>/<reason>) are symlinks into the node error vector, and GoVPP 0.13's UpdateDir skips
// them because their directory type (symlink) differs from their data type, so they would stay
// at their first reading.
func (s *Stats) dumpLocked(patterns ...string) ([]adapter.StatEntry, error) {
	if s.raw == nil {
		c := statsclient.NewStatsClient(s.socket)
		if err := c.Connect(); err != nil {
			return nil, fmt.Errorf("vpp stats %s: %w", s.socket, err)
		}
		s.raw = c
	}
	entries, err := s.raw.DumpStats(patterns...)
	if err != nil {
		_ = s.raw.Disconnect()
		s.raw = nil
		return nil, err
	}
	return entries, nil
}

// errorsLocked returns the error counters matching the patterns, summed over threads.
func (s *Stats) errorsLocked(patterns ...string) (map[string]uint64, error) {
	entries, err := s.dumpLocked(patterns...)
	if err != nil {
		return nil, fmt.Errorf("vpp stats: errors: %w", err)
	}
	out := make(map[string]uint64, len(entries))
	for _, e := range entries {
		var sum uint64
		switch d := e.Data.(type) {
		case adapter.ErrorStat:
			for _, v := range d {
				sum += uint64(v)
			}
		case adapter.SimpleCounterStat:
			for _, perThread := range d {
				for _, v := range perThread {
					sum += uint64(v)
				}
			}
		default:
			continue
		}
		out[string(e.Name)] = sum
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

			RxBroadcast: i.RxBroadcast.Packets,
			RxMulticast: i.RxMulticast.Packets,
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
	errs, err := s.errorsLocked(`^/err/`)
	if err != nil {
		return nil, err
	}
	for name, sum := range errs {
		if sum > 0 {
			snap.Errors = append(snap.Errors, ErrorCounter{Name: name, Value: sum})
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

// ErrorValues returns the named error counters ("/err/<node>/<reason>"), summed over threads;
// absent names are left out (FW-14).
func (s *Stats) ErrorValues(ctx context.Context, names ...string) (map[string]uint64, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return map[string]uint64{}, nil
	}
	patterns := make([]string, len(names))
	for i, n := range names {
		patterns[i] = "^" + regexp.QuoteMeta(n) + "$"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.errorsLocked(patterns...)
}

// BootTime is when the running VPP started, by the clock of that moment. It connects anew: the
// segment of a VPP that has stopped stays readable through an open connection.
func (s *Stats) BootTime() (time.Time, error) {
	c := statsclient.NewStatsClient(s.socket)
	if err := c.Connect(); err != nil {
		return time.Time{}, fmt.Errorf("vpp stats %s: %w", s.socket, err)
	}
	defer func() { _ = c.Disconnect() }()
	es, err := c.DumpStats("^/sys/boottime$")
	if err != nil {
		return time.Time{}, fmt.Errorf("vpp stats: boot time: %w", err)
	}
	for _, e := range es {
		if v, ok := e.Data.(adapter.ScalarStat); ok && v > 0 {
			return time.Unix(int64(v), 0), nil
		}
	}
	return time.Time{}, errors.New("vpp stats: no boot time")
}

// Close releases the stats connection if open.
func (s *Stats) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop()
}

// AppCounter is one application's counters from gdpi (ADR-0104), summed over threads: flows
// classified as it, and the packets and bytes of those flows in both directions.
type AppCounter struct {
	ID      uint32 `json:"id"`
	Name    string `json:"name"`
	Flows   uint64 `json:"flows"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// AppCounters returns gdpi's per-application counters, those with any flow or traffic. Before
// gdpi is enabled on an interface the counters do not exist: the result is empty.
func (s *Stats) AppCounters(ctx context.Context) ([]AppCounter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	entries, err := s.dumpLocked(`^/gdpi/app/`)
	s.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("vpp stats: application counters: %w", err)
	}
	var names []string
	var flows []uint64
	var pkts, bytes []uint64
	grow := func(v []uint64, n int) []uint64 {
		for len(v) < n {
			v = append(v, 0)
		}
		return v
	}
	for _, e := range entries {
		switch d := e.Data.(type) {
		case adapter.NameStat:
			names = make([]string, len(d))
			for i, n := range d {
				names[i] = string(n)
			}
		case adapter.SimpleCounterStat:
			for _, perThread := range d {
				flows = grow(flows, len(perThread))
				for i, v := range perThread {
					flows[i] += uint64(v)
				}
			}
		case adapter.CombinedCounterStat:
			for _, perThread := range d {
				pkts, bytes = grow(pkts, len(perThread)), grow(bytes, len(perThread))
				for i, c := range perThread {
					pkts[i] += c.Packets()
					bytes[i] += c.Bytes()
				}
			}
		}
	}
	n := max(len(flows), len(pkts))
	flows, pkts, bytes = grow(flows, n), grow(pkts, n), grow(bytes, n)
	out := []AppCounter{}
	for i := 0; i < n; i++ {
		if flows[i] == 0 && pkts[i] == 0 {
			continue
		}
		name := ""
		if i < len(names) {
			name = strings.TrimRight(names[i], "\x00")
		}
		out = append(out, AppCounter{ID: uint32(i), Name: name, Flows: flows[i], Packets: pkts[i], Bytes: bytes[i]})
	}
	return out, nil
}
