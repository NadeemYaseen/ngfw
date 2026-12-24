package integration

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/l2guard"
	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// TestL2Events writes the L2 guard's rows for a spoof and a storm into a real ClickHouse and
// reads them back through the API's query (FW-14, ADR-0103).
func TestL2Events(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ns := []l2guard.Neighbor{{Interface: "lan", Addr: netip.MustParseAddr("192.168.1.20"), MAC: "02:00:00:00:00:20"}}
	bcast := uint64(0)
	g := l2guard.New(l2guard.Options{
		Neighbors: func(context.Context) ([]l2guard.Neighbor, error) { return ns, nil },
		Ports: func(context.Context) ([]l2guard.Port, error) {
			return []l2guard.Port{{Name: "lan", RxBroadcast: bcast}}, nil
		},
		Now: func() time.Time { return now },
	})
	g.Poll(ctx)
	now = now.Add(2 * time.Second)
	ns[0].MAC = "02:00:00:00:00:99"
	bcast = 10000
	alerts := g.Poll(ctx)
	if len(alerts) != 2 {
		t.Fatalf("alerts = %+v", alerts)
	}
	var b strings.Builder
	for _, a := range alerts {
		j, _ := json.Marshal(l2guard.RowOf(a, p.DeviceID()))
		b.Write(j)
		b.WriteByte('\n')
	}
	if err := sink.Write(ctx, "l2_events", []byte(b.String()), len(alerts)); err != nil {
		t.Fatal(err)
	}
	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	all, err := ac.L2Events(ctx, analytics.Filter{Window: "1h"}, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("events = %+v %v", all, err)
	}
	crit, _ := ac.L2Events(ctx, analytics.Filter{Window: "1h"}, "critical")
	if len(crit) != 1 || crit[0].Kind != l2guard.KindStorm || crit[0].Interface != "lan" || crit[0].Rate != 5000 {
		t.Fatalf("critical = %+v", crit)
	}
	one, _ := ac.L2Events(ctx, analytics.Filter{Window: "1h", IP: "192.168.1.20", Text: ":99"}, "")
	if len(one) != 1 || one[0].Kind != l2guard.KindMACChanged || one[0].PrevMAC != "02:00:00:00:00:20" || one[0].TS == 0 {
		t.Fatalf("by address = %+v", one)
	}
	if _, err := ac.L2Events(ctx, analytics.Filter{Window: "1h"}, "bogus"); err == nil {
		t.Fatal("bad severity accepted")
	}
}
