package identity

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// The neighbor source (TEL-05): clients of zoned interfaces, not the outside zone's router, not
// link-local or incomplete entries, not leased addresses; changes at once, the rest on refresh.
func TestNeighborsPoll(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	tbl, _ := p.Table("client_identity", telemetry.Policy{})
	cfg := &appconfig.Config{Policy: &policy.Policy{
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1", "eth1.20"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		NATRules: []policy.NATRule{{Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{ToZone: "wan"}}},
	}}
	cfg.Network.VLANs = []appconfig.VLAN{{Name: "eth1.20", ID: 20}}
	table := []Neighbor{
		{Interface: "eth1", Addr: netip.MustParseAddr("192.168.1.20"), MAC: "02:00:00:00:00:20"},
		{Interface: "eth1.20", Addr: netip.MustParseAddr("2001:db8:20::abcd"), MAC: "02:00:00:00:00:21"},
		{Interface: "eth1", Addr: netip.MustParseAddr("fe80::1"), MAC: "02:00:00:00:00:22"},      // link-local
		{Interface: "eth1", Addr: netip.MustParseAddr("192.168.1.30"), MAC: "00:00:00:00:00:00"}, // incomplete
		{Interface: "eth1", Addr: netip.MustParseAddr("192.168.1.40"), MAC: "02:00:00:00:00:40"}, // leased
		{Interface: "eth2", Addr: netip.MustParseAddr("203.0.113.1"), MAC: "02:00:00:00:00:99"},  // ISP router
		{Interface: "", Addr: netip.MustParseAddr("10.9.9.9"), MAC: "02:00:00:00:00:98"},         // not ours
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	n := NewNeighbors(NeighborOptions{
		Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return now },
		Neighbors: func(context.Context) ([]Neighbor, error) { return table, nil },
		Leased:    func(a netip.Addr) bool { return a == netip.MustParseAddr("192.168.1.40") },
		Config:    func() *appconfig.Config { return cfg },
	})
	ctx := context.Background()
	poll := func() []Row {
		t.Helper()
		if err := n.Poll(ctx, tbl, "dev-1"); err != nil {
			t.Fatal(err)
		}
		p.Flush(ctx, "client_identity")
		rows := sink.take()
		slices.SortFunc(rows, func(a, b Row) int {
			if a.IP < b.IP {
				return -1
			}
			return 1
		})
		return rows
	}
	rows := poll()
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	v6, v4 := rows[0], rows[1]
	if v4.IP != "::ffff:192.168.1.20" || v4.UserSource != "arp" || v4.Zone != "lan" || v4.MAC != "02:00:00:00:00:20" ||
		v4.ValidUntil != "2026-12-24T12:15:00.000Z" {
		t.Fatalf("IPv4 row = %+v", v4)
	}
	if v6.IP != "2001:db8:20::abcd" || v6.UserSource != "nd" || v6.VLAN != 20 || v6.Zone != "lan" {
		t.Fatalf("IPv6 row = %+v", v6)
	}

	// Unchanged: nothing until the refresh; a new MAC at once.
	now = now.Add(time.Minute)
	if rows = poll(); len(rows) != 0 {
		t.Fatalf("unchanged rows = %+v", rows)
	}
	table[0].MAC = "02:00:00:00:00:2f"
	if rows = poll(); len(rows) != 1 || rows[0].MAC != "02:00:00:00:00:2f" {
		t.Fatalf("changed rows = %+v", rows)
	}
	now = now.Add(5 * time.Minute)
	if rows = poll(); len(rows) != 2 {
		t.Fatalf("refresh rows = %+v", rows)
	}
	// Gone, then back: emitted again at once.
	saved := table
	table = nil
	_ = poll()
	table = saved
	if rows = poll(); len(rows) != 2 {
		t.Fatalf("returning rows = %+v", rows)
	}
}
