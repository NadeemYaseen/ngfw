package vpprender

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/l2guard"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveL2Guard checks the L2 guard's data-plane signals (FW-14, ADR-0103) with the
// tools/vpp-dev hosts: h1 changing its MAC and answering from it is mac_changed, going back is
// flip_flop; h1 sending ARP from the appliance's own address (10.0.1.1) is own_address; h1
// flooding broadcast past the storm threshold is broadcast_storm on eth1, counted by the detailed
// interface stats the guard turns on once. Each is raised by the first polls after the traffic,
// inside the 5 s of the acceptance criterion.
func TestLiveL2Guard(t *testing.T) {
	ctx, vpp, ping, _ := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.L2Guard.StormPPS = 500
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	mac := sh("ip -n h1 link show veth-ap | awk '/link\\/ether/ {print $2}'")
	t.Cleanup(func() { sh("ip -n h1 link set veth-ap address " + mac) })

	stats := vppconn.NewStats(filepath.Join(filepath.Dir(os.Getenv("GENCORE_VPP_SOCKET")), "stats.sock"))
	t.Cleanup(stats.Close)
	g := l2guard.New(l2guard.Options{
		Config: func() *appconfig.Config { return cfg },
		Neighbors: func(ctx context.Context) ([]l2guard.Neighbor, error) {
			ns, err := vpp.Neighbors(ctx)
			var out []l2guard.Neighbor
			for _, n := range ns {
				if !n.Static {
					out = append(out, l2guard.Neighbor{Interface: n.Interface, Addr: n.Addr, MAC: n.MAC})
				}
			}
			return out, err
		},
		Errors: func(ctx context.Context) (map[string]uint64, error) {
			return stats.ErrorValues(ctx, l2guard.CounterOwnAddress, l2guard.CounterMACMoves)
		},
		Ports: func(ctx context.Context) ([]l2guard.Port, error) {
			if err := vpp.EnsureDetailedStats(ctx, []string{"eth1"}); err != nil {
				return nil, err
			}
			cs, err := stats.InterfaceCounters(ctx)
			var out []l2guard.Port
			for _, c := range cs {
				if n := vpp.Name(c.Index); n != "" {
					out = append(out, l2guard.Port{Name: n, RxBroadcast: c.RxBroadcast})
				}
			}
			return out, err
		},
	})
	// Poll until an alert of kind arrives, at most 5 s after the traffic.
	expect := func(kind, what string) l2guard.Alert {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			for _, a := range g.Poll(ctx) {
				if a.Kind == kind {
					return a
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		ev, _ := stats.ErrorValues(ctx, l2guard.CounterOwnAddress, l2guard.CounterMACMoves)
		t.Fatalf("%s: no %s alert within 5 s; counters %v, recent %+v", what, kind, ev, g.Recent())
		return l2guard.Alert{}
	}
	if !ping("h1", "10.0.1.1") {
		t.Fatal("h1 cannot reach the appliance")
	}
	if a := g.Poll(ctx); len(a) != 0 {
		t.Fatalf("baseline alerts: %+v", a)
	}
	// The first poll must have seen h1's entry.
	learned := false
	for _, n := range must(vpp.Neighbors(ctx)) {
		learned = learned || (n.Addr.String() == "10.0.1.2" && n.MAC == mac)
	}
	if !learned {
		t.Fatalf("VPP has no neighbor entry for h1 (%s)", mac)
	}

	// arpspoof: a forged reply "10.0.1.2 is-at 02:00:00:00:66:66" rewrites VPP's entry for h1;
	// h1's own traffic puts it back, so the address flip-flops between two MACs.
	if out, err := exec.CommandContext(ctx, "docker", "cp", "../../../tools/vpp-dev/arp-frame.pl", ctr+":/usr/local/bin/gc-arp-frame.pl").CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v %s", err, out)
	}
	arp := func(op, mac, sender, target string) {
		if out := sh("ip netns exec h1 perl /usr/local/bin/gc-arp-frame.pl veth-ap " + op + " " + mac + " " + sender + " " + target); out != "" {
			t.Fatalf("arp frame: %s", out)
		}
	}
	const spoof = "02:00:00:00:66:66"
	arp("2", spoof, "10.0.1.2", "10.0.1.1")
	if a := expect(l2guard.KindMACChanged, "poisoned entry"); a.Addr != "10.0.1.2" || a.MAC != spoof || a.PrevMAC != mac || a.Interface != "eth1" {
		t.Fatalf("mac_changed = %+v", a)
	}
	sh("ip -n h1 neigh flush dev veth-ap")
	arp("1", mac, "10.0.1.2", "10.0.1.1") // h1 asks for its gateway: VPP learns its real MAC again
	if a := expect(l2guard.KindFlipFlop, "entry back"); a.Severity != l2guard.Critical || a.MAC != mac || a.PrevMAC != spoof {
		t.Fatalf("flip_flop = %+v", a)
	}

	// Gateway impersonation: a gratuitous ARP claiming the appliance's own address.
	arp("1", spoof, "10.0.1.1", "10.0.1.1")
	if a := expect(l2guard.KindOwnAddress, "own address"); a.Severity != l2guard.Critical {
		t.Fatalf("own_address = %+v", a)
	}
	// The Prometheus snapshot reads the same, refreshed error counters (GoVPP's cached directory
	// would keep the first reading of these symlinked entries), and ACL counters still read.
	own := must(stats.ErrorValues(ctx, l2guard.CounterOwnAddress))[l2guard.CounterOwnAddress]
	snap := must(stats.Snapshot(ctx, false))
	if i := slices.IndexFunc(snap.Errors, func(e vppconn.ErrorCounter) bool { return e.Name == l2guard.CounterOwnAddress }); i < 0 || snap.Errors[i].Value != own || own == 0 {
		t.Fatalf("snapshot error counter: %+v, own %d", snap.Errors, own)
	}
	if _, err := stats.ACLMatches(ctx); err != nil {
		t.Fatalf("acl matches: %v", err)
	}

	// A broadcast flood from h1 (ping -b to the subnet broadcast as fast as it goes for 2 s).
	sh("ip netns exec h1 sh -c 'echo 0 > /proc/sys/net/ipv4/icmp_echo_ignore_broadcasts'; timeout 2 ip netns exec h1 ping -b -f -q 10.0.1.255 >/dev/null 2>&1; true")
	if a := expect(l2guard.KindStorm, "broadcast flood"); a.Interface != "eth1" || a.Rate < 500 {
		t.Fatalf("storm = %+v", a)
	}
	// Every poll ensured the detailed counters: they were enabled once, so broadcast is counted
	// once (VPP would count twice per extra enable).
	if n := strings.Count(sh("vppctl -s /run/vpp/cli.sock show interface features host-veth-a"), "stats-collect-rx"); n != 1 {
		t.Fatalf("stats-collect-rx enabled %d times", n)
	}
	// The packet and broadcast counters are separate vectors read one after the other: compare
	// them once the flood's last packets are through (two readings alike).
	eth1 := func() (rx, bcast uint64) {
		for _, c := range must(stats.InterfaceCounters(ctx)) {
			if vpp.Name(c.Index) == "eth1" {
				return c.RxPackets, c.RxBroadcast
			}
		}
		return 0, 0
	}
	rx, bcast := eth1()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		time.Sleep(300 * time.Millisecond)
		r2, b2 := eth1()
		if r2 == rx && b2 == bcast {
			break
		}
		rx, bcast = r2, b2
	}
	// Counted once: an extra enable would count each broadcast twice. The broadcast counter
	// (stats-collect-rx) runs a few hundred packets ahead of the device's received counter (about
	// 250 in 450,000 on VPP 26.10, before and after the gfw fix; cause not known), so compare
	// with a margin.
	if bcast == 0 || bcast > rx+rx/100 {
		t.Fatalf("eth1 counters: %d broadcast of %d received", bcast, rx)
	}

	// A loop between bridge ports: eth1 and eth2 bridged, and one source MAC arriving on both in
	// turn, as frames that circle a loop do. The bridge's MAC learning counts the moves.
	bridged := &appconfig.Config{}
	bridged.Network.Interfaces = []appconfig.Interface{{Name: "eth1"}, {Name: "eth2"}}
	bridged.Network.Bridges = []appconfig.Bridge{{Name: "lanbr", Members: []string{"eth1", "eth2"},
		IPConfig: appconfig.IPConfig{Addresses: []string{"10.66.0.1/24"}}}}
	bridged.Security.L2Guard = appconfig.L2Guard{StormPPS: 100000, MACMoves: 5}
	if err := r.Apply(ctx, bridged, nil); err != nil {
		t.Fatal(err)
	}
	cfg = bridged
	g.Poll(ctx)
	time.Sleep(1100 * time.Millisecond)
	g.Poll(ctx) // the baseline of the moves counter on this configuration
	sh(`for i in $(seq 40); do ip netns exec h1 perl /usr/local/bin/gc-arp-frame.pl veth-ap 1 02:00:00:00:77:77 10.66.0.50 10.66.0.1; ip netns exec h2 perl /usr/local/bin/gc-arp-frame.pl veth-bp 1 02:00:00:00:77:77 10.66.0.50 10.66.0.1; done`)
	if a := expect(l2guard.KindMACFlapping, "bridged loop"); a.Severity != l2guard.Critical || a.Rate < 5 {
		t.Fatalf("mac_flapping = %+v", a)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
