package vppconn

import (
	"context"
	"fmt"
	"sync"

	"go.fd.io/govpp/adapter/statsclient"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"
)

// InterfaceCounter is a minimal view of per-interface counters from the VPP stats segment.
type InterfaceCounter struct {
	Index     uint32
	Name      string
	RxPackets uint64
	RxBytes   uint64
	TxPackets uint64
	TxBytes   uint64
	RxErrors  uint64
	TxErrors  uint64
	Drops     uint64
}

// Stats reads the VPP stats shared-memory segment. It connects lazily on first use and drops the
// connection after any read error so the next call reconnects (the segment is recreated when VPP
// restarts).
type Stats struct {
	socket string
	mu     sync.Mutex
	conn   *core.StatsConnection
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
		})
	}
	return out, nil
}

// Close releases the stats connection if open.
func (s *Stats) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop()
}
