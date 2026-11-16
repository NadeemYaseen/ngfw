package vppmetrics

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

type fakeSource struct {
	calls atomic.Int32
	err   error
	nodes atomic.Bool
}

func (f *fakeSource) Snapshot(_ context.Context, withNodes bool) (*vppconn.Snapshot, error) {
	f.calls.Add(1)
	f.nodes.Store(withNodes)
	if f.err != nil {
		return nil, f.err
	}
	return &vppconn.Snapshot{
		System: vppconn.SystemCounters{VectorRate: 12, InputRate: 1500000, Workers: 2, VectorRatePerWorker: []uint64{10, 14}},
		Interfaces: []vppconn.InterfaceCounter{
			{Index: 1, Name: "eth0", RxPackets: 100, RxBytes: 6400, TxPackets: 90, TxBytes: 5760, Drops: 3},
			{Index: 2, Name: "", RxPackets: 1},
			{Index: 3, Name: "eth0", RxPackets: 7}, // duplicate name → index label
		},
		Errors:  []vppconn.ErrorCounter{{Name: "/err/ip4-input/ip4 ttl <= 1", Value: 5}},
		Buffers: []vppconn.BufferPool{{Name: "default-numa-0", Cached: 10, Used: 200, Available: 16000}},
		Nodes:   []vppconn.NodeCounter{{Name: "ip4-lookup", Calls: 10, Vectors: 120, Clocks: 9000}, {Name: "ip4-lookup", Calls: 1}},
	}, nil
}

func TestCollectorExportsSnapshot(t *testing.T) {
	src := &fakeSource{}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	e := New(Options{Source: src, Nodes: true, Now: func() time.Time { return now }})
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(e)
	want := `
# HELP gencore_vpp_interface_rx_packets_total Packets received.
# TYPE gencore_vpp_interface_rx_packets_total counter
gencore_vpp_interface_rx_packets_total{interface="eth0"} 100
gencore_vpp_interface_rx_packets_total{interface="sw_if_index_2"} 1
gencore_vpp_interface_rx_packets_total{interface="sw_if_index_3"} 7
# HELP gencore_vpp_stats_up 1 when the VPP stats segment could be read.
# TYPE gencore_vpp_stats_up gauge
gencore_vpp_stats_up 1
# HELP gencore_vpp_worker_vector_rate Vector rate per worker thread.
# TYPE gencore_vpp_worker_vector_rate gauge
gencore_vpp_worker_vector_rate{worker="0"} 10
gencore_vpp_worker_vector_rate{worker="1"} 14
# HELP gencore_vpp_errors_total Non-zero VPP error counters summed over threads.
# TYPE gencore_vpp_errors_total counter
gencore_vpp_errors_total{counter="/err/ip4-input/ip4 ttl <= 1"} 5
# HELP gencore_vpp_buffer_pool_available Available buffers per pool.
# TYPE gencore_vpp_buffer_pool_available gauge
gencore_vpp_buffer_pool_available{pool="default-numa-0"} 16000
# HELP gencore_vpp_node_vectors_total Vectors processed by the node.
# TYPE gencore_vpp_node_vectors_total counter
gencore_vpp_node_vectors_total{node="ip4-lookup"} 120
`
	if err := testutil.GatherAndCompare(reg, strings.NewReader(want),
		"gencore_vpp_interface_rx_packets_total", "gencore_vpp_stats_up", "gencore_vpp_worker_vector_rate",
		"gencore_vpp_errors_total", "gencore_vpp_buffer_pool_available", "gencore_vpp_node_vectors_total"); err != nil {
		t.Fatal(err)
	}
	if !src.nodes.Load() {
		t.Fatal("node stats not requested")
	}
	// Cached: a second scrape inside MinInterval does not read the segment again.
	before := src.calls.Load()
	if _, err := reg.Gather(); err != nil {
		t.Fatal(err)
	}
	if src.calls.Load() != before {
		t.Fatal("snapshot not cached")
	}
	now = now.Add(3 * time.Second)
	if _, err := e.Snapshot(context.Background()); err != nil || src.calls.Load() != before+1 {
		t.Fatalf("snapshot not refreshed after MinInterval: %v", err)
	}
}

func TestCollectorWithoutVPP(t *testing.T) {
	src := &fakeSource{err: errors.New("no stats socket")}
	e := New(Options{Source: src})
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(e)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(mfs) != 1 || mfs[0].GetName() != "gencore_vpp_stats_up" || mfs[0].GetMetric()[0].GetGauge().GetValue() != 0 {
		t.Fatalf("metrics without VPP = %v", mfs)
	}
}
