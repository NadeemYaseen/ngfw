package l2guard

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

type fake struct {
	ns    []Neighbor
	errs  map[string]uint64
	ports []Port
	now   time.Time
}

func (f *fake) guard(cfg *appconfig.Config, lease map[string]string) (*Guard, *[]Alert) {
	var got []Alert
	g := New(Options{
		Neighbors: func(context.Context) ([]Neighbor, error) { return f.ns, nil },
		Errors:    func(context.Context) (map[string]uint64, error) { return f.errs, nil },
		Ports:     func(context.Context) ([]Port, error) { return f.ports, nil },
		LeaseMAC: func(a netip.Addr) (string, bool) {
			m, ok := lease[a.String()]
			return m, ok
		},
		Config:  func() *appconfig.Config { return cfg },
		OnAlert: func(a Alert) { got = append(got, a) },
		Now:     func() time.Time { return f.now },
	})
	return g, &got
}

func nb(addr, mac string) Neighbor {
	return Neighbor{Interface: "lan", Addr: netip.MustParseAddr(addr), MAC: mac}
}

func kinds(as []Alert) []string {
	out := []string{}
	for _, a := range as {
		out = append(out, a.Kind+":"+a.Severity)
	}
	return out
}

func TestNeighborChanges(t *testing.T) {
	cfg := &appconfig.Config{}
	cfg.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "0.0.0.0/0", NextHop: "192.168.1.254"}}
	cfg.Security.L2Guard.Protected = []string{"192.168.1.10"}
	f := &fake{now: time.Unix(1000, 0), errs: map[string]uint64{}}
	g, got := f.guard(cfg, map[string]string{"192.168.1.50": "02:00:00:00:00:50"})
	f.ns = []Neighbor{nb("192.168.1.20", "02:00:00:00:00:20"), nb("192.168.1.254", "02:00:00:00:00:fe"),
		nb("192.168.1.10", "02:00:00:00:00:10"), nb("192.168.1.50", "02:00:00:00:00:50"), nb("192.168.1.30", "00:00:00:00:00:00")}
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("first poll = %v", kinds(a))
	}
	// A client changes MAC: a warning; it goes back within the window: a flip-flop.
	f.now = f.now.Add(2 * time.Second)
	f.ns[0].MAC = "02:00:00:00:00:99"
	if a := g.Poll(context.Background()); len(a) != 1 || a[0].Kind != KindMACChanged || a[0].PrevMAC != "02:00:00:00:00:20" || a[0].Addr != "192.168.1.20" {
		t.Fatalf("changed = %+v", a)
	}
	f.now = f.now.Add(2 * time.Second)
	f.ns[0].MAC = "02:00:00:00:00:20"
	// The hold-down is per kind: the flip-flop is a new alert.
	if a := g.Poll(context.Background()); len(a) != 1 || a[0].Kind != KindFlipFlop || a[0].Severity != Critical {
		t.Fatalf("flip-flop = %+v", a)
	}
	// The route's gateway and the protected server changing MAC are critical.
	f.now = f.now.Add(2 * time.Second)
	f.ns[1].MAC = "02:00:00:00:00:66"
	f.ns[2].MAC = "02:00:00:00:00:67"
	if a := g.Poll(context.Background()); len(a) != 2 || a[0].Kind != KindGatewayChanged || a[1].Kind != KindGatewayChanged {
		t.Fatalf("gateway = %v", kinds(a))
	}
	// A host answering for a leased address with another MAC; held down while it lasts.
	f.now = f.now.Add(2 * time.Second)
	f.ns[3].MAC = "02:00:00:00:00:51"
	if a := g.Poll(context.Background()); len(a) != 2 || a[0].Kind != KindMACChanged || a[1].Kind != KindLeaseConflict || a[1].PrevMAC != "02:00:00:00:00:50" {
		t.Fatalf("lease conflict = %+v", a)
	}
	f.now = f.now.Add(2 * time.Second)
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("held down = %v", kinds(a))
	}
	f.now = f.now.Add(6 * time.Minute)
	if a := g.Poll(context.Background()); len(a) != 1 || a[0].Kind != KindLeaseConflict {
		t.Fatalf("repeat after hold = %v", kinds(a))
	}
	if r := g.Recent(); len(*got) != 7 || len(r) != 7 || r[0].Kind != KindLeaseConflict {
		t.Fatalf("recent = %v, on alert %d", kinds(r), len(*got))
	}
	// A change long after the previous one is not a flip-flop.
	f.now = f.now.Add(20 * time.Minute)
	f.ns[3].MAC = "02:00:00:00:00:50" // the conflicting host left
	g.Poll(context.Background())
	f.ns[0].MAC = "02:00:00:00:00:99"
	f.now = f.now.Add(2 * time.Second)
	g.Poll(context.Background())
	f.ns[0].MAC = "02:00:00:00:00:20"
	f.now = f.now.Add(15 * time.Minute)
	if a := g.Poll(context.Background()); len(a) != 1 || a[0].Kind != KindMACChanged {
		t.Fatalf("late change back = %v", kinds(a))
	}
}

func TestCounters(t *testing.T) {
	cfg := &appconfig.Config{}
	cfg.Security.L2Guard.StormPPS = 1000
	f := &fake{now: time.Unix(1000, 0), errs: map[string]uint64{CounterOwnAddress: 7, CounterMACMoves: 100},
		ports: []Port{{Name: "lan", RxBroadcast: 50000}, {Name: "wan", RxBroadcast: 10}}}
	g, _ := f.guard(cfg, nil)
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("baseline = %v", kinds(a))
	}
	// 2 s: lan +4000 broadcast (2000/s, a storm), wan +100; 3 ARP packets with our address; 30 MAC moves (15/s, below 20).
	f.now = f.now.Add(2 * time.Second)
	f.ports = []Port{{Name: "lan", RxBroadcast: 54000}, {Name: "wan", RxBroadcast: 110}}
	f.errs = map[string]uint64{CounterOwnAddress: 10, CounterMACMoves: 130}
	a := g.Poll(context.Background())
	if len(a) != 2 || a[0].Kind != KindOwnAddress || a[0].Rate != 3 || a[1].Kind != KindStorm || a[1].Interface != "lan" || a[1].Rate != 2000 {
		t.Fatalf("alerts = %+v", a)
	}
	// MAC flapping at 50/s; counters reset (VPP restart) do not alert.
	f.now = f.now.Add(2 * time.Second)
	f.errs = map[string]uint64{CounterOwnAddress: 10, CounterMACMoves: 230}
	f.ports = []Port{{Name: "lan", RxBroadcast: 5}, {Name: "wan", RxBroadcast: 0}}
	if a := g.Poll(context.Background()); len(a) != 1 || a[0].Kind != KindMACFlapping || a[0].Rate != 50 {
		t.Fatalf("flapping = %+v", a)
	}
	// Polls closer than a second apart: the claim is reported, rates wait for the second.
	f.now = f.now.Add(100 * time.Millisecond)
	f.errs = map[string]uint64{CounterOwnAddress: 11, CounterMACMoves: 240}
	f.ports = []Port{{Name: "lan", RxBroadcast: 1005}, {Name: "wan", RxBroadcast: 0}}
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("own address held down, no rates yet = %+v", a)
	}
	f.now = f.now.Add(900 * time.Millisecond)
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("storm still on lan: held down = %+v", a)
	}
	// Turned off: nothing, and the baseline restarts when it is on again.
	cfg.Security.L2Guard.Disabled = true
	f.now = f.now.Add(2 * time.Second)
	f.errs = map[string]uint64{CounterOwnAddress: 99, CounterMACMoves: 230}
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("disabled = %v", kinds(a))
	}
	cfg.Security.L2Guard.Disabled = false
	f.now = f.now.Add(10 * time.Minute)
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("re-enabled baseline = %v", kinds(a))
	}
}

// TestInternalLinksIgnored reproduces the chaos test's false alarm (2026-12-24): after a VPP
// restart the flow-export TAP's host end has a new MAC, and the guard raised mac_changed for
// 169.254.255.2. Addresses of the internal links are not watched; others still are.
func TestInternalLinksIgnored(t *testing.T) {
	f := &fake{now: time.Unix(1000, 0), errs: map[string]uint64{}}
	g, _ := f.guard(&appconfig.Config{}, nil)
	g.o.Internal = []netip.Prefix{netip.MustParsePrefix("169.254.255.0/30")}
	f.ns = []Neighbor{nb("169.254.255.2", "02:fe:c4:45:2f:76"), nb("192.168.1.20", "02:00:00:00:00:20")}
	g.Poll(context.Background())
	f.now = f.now.Add(2 * time.Second)
	f.ns[0].MAC = "02:fe:d6:38:06:c2"
	if a := g.Poll(context.Background()); len(a) != 0 {
		t.Fatalf("internal link reported: %+v", a)
	}
	f.now = f.now.Add(2 * time.Second)
	f.ns[1].MAC = "02:00:00:00:00:99"
	if a := g.Poll(context.Background()); len(a) != 1 || a[0].Kind != KindMACChanged {
		t.Fatalf("client change = %+v", a)
	}
}
