// Package vppmetrics exports the VPP stats segment as Prometheus metrics and serves cached
// snapshots to the management API (TEL-01).
//
// One snapshot is read per scrape at most every MinInterval; concurrent scrapes and API calls
// share it, so a busy Prometheus or several open dashboards never multiply the reads of the
// shared-memory segment. When VPP is absent the collector reports gencore_vpp_stats_up 0 and
// nothing else.
package vppmetrics

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

// Source reads a snapshot; *vppconn.Stats implements it.
type Source interface {
	Snapshot(ctx context.Context, withNodes bool) (*vppconn.Snapshot, error)
}

// Options configures the exporter.
type Options struct {
	Source Source
	// MinInterval is the snapshot cache lifetime (default 2s).
	MinInterval time.Duration
	// Timeout bounds one stats read (default 3s).
	Timeout time.Duration
	// Nodes exports per-node runtime counters (higher cardinality; off by default).
	Nodes bool
	Now   func() time.Time
}

// Exporter is a prometheus.Collector and a snapshot provider for the API.
type Exporter struct {
	opts Options

	mu      sync.Mutex
	last    *vppconn.Snapshot
	lastErr error
	lastAt  time.Time

	up, ifRxPkts, ifRxBytes, ifTxPkts, ifTxBytes, ifRxErr, ifTxErr, ifDrops, ifPunts, ifNoBuf, ifMiss *prometheus.Desc
	vecRate, inRate, workers, workerRate, errDesc, bufCached, bufUsed, bufAvail                       *prometheus.Desc
	nodeCalls, nodeVectors, nodeClocks                                                                *prometheus.Desc
}

// New creates an exporter.
func New(opts Options) *Exporter {
	if opts.MinInterval <= 0 {
		opts.MinInterval = 2 * time.Second
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	d := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("gencore_vpp_"+name, help, labels, nil)
	}
	return &Exporter{
		opts:        opts,
		up:          d("stats_up", "1 when the VPP stats segment could be read."),
		ifRxPkts:    d("interface_rx_packets_total", "Packets received.", "interface"),
		ifRxBytes:   d("interface_rx_bytes_total", "Bytes received.", "interface"),
		ifTxPkts:    d("interface_tx_packets_total", "Packets transmitted.", "interface"),
		ifTxBytes:   d("interface_tx_bytes_total", "Bytes transmitted.", "interface"),
		ifRxErr:     d("interface_rx_errors_total", "Receive errors.", "interface"),
		ifTxErr:     d("interface_tx_errors_total", "Transmit errors.", "interface"),
		ifDrops:     d("interface_drops_total", "Packets dropped.", "interface"),
		ifPunts:     d("interface_punts_total", "Packets punted to the host.", "interface"),
		ifNoBuf:     d("interface_rx_no_buffer_total", "Receives that found no buffer.", "interface"),
		ifMiss:      d("interface_rx_miss_total", "NIC receive misses.", "interface"),
		vecRate:     d("vector_rate", "Average vector size over the last stats interval."),
		inRate:      d("input_rate", "Input packet rate (packets/s) over the last stats interval."),
		workers:     d("worker_threads", "Number of VPP worker threads."),
		workerRate:  d("worker_vector_rate", "Vector rate per worker thread.", "worker"),
		errDesc:     d("errors_total", "Non-zero VPP error counters summed over threads.", "counter"),
		bufCached:   d("buffer_pool_cached", "Cached buffers per pool.", "pool"),
		bufUsed:     d("buffer_pool_used", "Used buffers per pool.", "pool"),
		bufAvail:    d("buffer_pool_available", "Available buffers per pool.", "pool"),
		nodeCalls:   d("node_calls_total", "Graph node calls.", "node"),
		nodeVectors: d("node_vectors_total", "Vectors processed by the node.", "node"),
		nodeClocks:  d("node_clocks_total", "CPU clocks spent in the node.", "node"),
	}
}

// Snapshot returns the cached snapshot, refreshing it when older than MinInterval.
func (e *Exporter) Snapshot(ctx context.Context) (*vppconn.Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.opts.Now()
	if !e.lastAt.IsZero() && now.Sub(e.lastAt) < e.opts.MinInterval {
		return e.last, e.lastErr
	}
	cctx, cancel := context.WithTimeout(ctx, e.opts.Timeout)
	defer cancel()
	snap, err := e.opts.Source.Snapshot(cctx, e.opts.Nodes)
	e.last, e.lastErr, e.lastAt = snap, err, now
	return snap, err
}

// Describe implements prometheus.Collector.
func (e *Exporter) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		e.up, e.ifRxPkts, e.ifRxBytes, e.ifTxPkts, e.ifTxBytes, e.ifRxErr, e.ifTxErr, e.ifDrops, e.ifPunts, e.ifNoBuf, e.ifMiss,
		e.vecRate, e.inRate, e.workers, e.workerRate, e.errDesc, e.bufCached, e.bufUsed, e.bufAvail,
		e.nodeCalls, e.nodeVectors, e.nodeClocks,
	} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (e *Exporter) Collect(ch chan<- prometheus.Metric) {
	snap, err := e.Snapshot(context.Background())
	if err != nil || snap == nil {
		ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 1)
	c := func(d *prometheus.Desc, v uint64, l string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), l)
	}
	g := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	seen := map[string]bool{}
	for _, i := range snap.Interfaces {
		name := i.Name
		if name == "" || seen[name] {
			name = "sw_if_index_" + strconv.FormatUint(uint64(i.Index), 10)
		}
		seen[name] = true
		c(e.ifRxPkts, i.RxPackets, name)
		c(e.ifRxBytes, i.RxBytes, name)
		c(e.ifTxPkts, i.TxPackets, name)
		c(e.ifTxBytes, i.TxBytes, name)
		c(e.ifRxErr, i.RxErrors, name)
		c(e.ifTxErr, i.TxErrors, name)
		c(e.ifDrops, i.Drops, name)
		c(e.ifPunts, i.Punts, name)
		c(e.ifNoBuf, i.RxNoBuf, name)
		c(e.ifMiss, i.RxMiss, name)
	}
	g(e.vecRate, float64(snap.System.VectorRate))
	g(e.inRate, float64(snap.System.InputRate))
	g(e.workers, float64(snap.System.Workers))
	for w, r := range snap.System.VectorRatePerWorker {
		g(e.workerRate, float64(r), strconv.Itoa(w))
	}
	for _, er := range snap.Errors {
		c(e.errDesc, er.Value, er.Name)
	}
	for _, b := range snap.Buffers {
		g(e.bufCached, b.Cached, b.Name)
		g(e.bufUsed, b.Used, b.Name)
		g(e.bufAvail, b.Available, b.Name)
	}
	seenNode := map[string]bool{}
	for _, n := range snap.Nodes {
		if n.Name == "" || seenNode[n.Name] {
			continue
		}
		seenNode[n.Name] = true
		c(e.nodeCalls, n.Calls, n.Name)
		c(e.nodeVectors, n.Vectors, n.Name)
		c(e.nodeClocks, n.Clocks, n.Name)
	}
}
