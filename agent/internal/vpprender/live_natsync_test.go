package vpprender

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveNATSync checks the NAT half of the HA session sync (AGT-11, ADR-0146, VPP patch
// 0013): nat44-ed's sessions are exported with their outside endpoint and TCP state, and an
// imported session carries a running connection on. A held connection stands for one the
// active node had; its NAT session removed stands for the standby that never saw it.
func TestLiveNATSync(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, false)
	if _, err := vpp.NATSyncSessions(ctx); err == ErrNoNATSync {
		t.Skip("nat44-ed without VPP patch 0013")
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	p := &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AddressObjects: []policy.AddressObject{{Name: "wan-ip", Type: policy.AddressPrefix, Values: []string{"10.0.2.1/32"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("fwd", "8080"), tcpSvc("pub", "5002")},
		Rules: []policy.Rule{
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "pub", Name: "published", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
		},
		NATRules: []policy.NATRule{
			{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"},
				Translate: policy.NATTranslate{Interface: "eth2"}},
			{ID: "fwd", Name: "8080 to h1", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "wan-ip", Service: "fwd"},
				Translate: policy.NATTranslate{Address: "10.0.1.2", Port: 5002}},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	c := conformanceConfig(p)
	c.Security.FirewallEngine = appconfig.FirewallEngineV2
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	h1, h2 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	pub := netip.MustParseAddrPort("10.0.2.1:8080")

	// held runs a connection for 5 s (a request every 200 ms) from host to dst; 1 s in, during
	// gets its NAT session: one found by match that was not there before (earlier connections'
	// sessions stay, closing, for the transitory timeout).
	type key struct{ in, out, remote netip.AddrPort }
	held := func(host, dst string, match func(NATSyncSession) bool, during func(NATSyncSession)) string {
		t.Helper()
		ss, err := vpp.NATSyncSessions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		before := map[key]bool{}
		for _, x := range ss {
			before[key{x.Inside, x.Outside, x.Remote}] = true
		}
		got := make(chan string, 1)
		go func() { got <- probe(host, "hold", dst, "5") }()
		time.Sleep(time.Second)
		if ss, err = vpp.NATSyncSessions(ctx); err != nil {
			t.Fatal(err)
		}
		for _, x := range ss {
			if x.Proto == protoTCP && match(x) && !before[key{x.Inside, x.Outside, x.Remote}] {
				during(x)
				return <-got
			}
		}
		out, _ := liveSh(ctx, "vppctl -s /run/vpp/cli.sock show nat44 sessions")
		t.Errorf("%s → %s: no NAT session among %d: %s", host, dst, len(ss), out)
		return <-got
	}
	masq := func(x NATSyncSession) bool {
		return x.Inside.Addr() == h1 && x.Remote == netip.AddrPortFrom(h2, 5002) && !x.Static
	}
	fwd := func(x NATSyncSession) bool {
		return x.Outside == pub && x.Remote.Addr() == h2 && x.Static
	}
	exported := func(x NATSyncSession) {
		if !x.Established || x.VRF != 0 || x.Outside.Addr() != netip.MustParseAddr("10.0.2.1") {
			t.Errorf("exported %+v: want established, VRF 0, outside 10.0.2.1", x)
		}
	}
	remove := func(x NATSyncSession) {
		if err := vpp.CloseNATSession(ctx, x.Proto, x.Inside, x.Remote); err != nil {
			t.Errorf("removing %+v: %v", x, err)
		}
	}
	importBack := func(x NATSyncSession) {
		remove(x)
		if n, again, refused, err := vpp.NATSyncImport(ctx, []NATSyncSession{x}); err != nil || n != 1 || again != 0 || refused != 0 {
			t.Errorf("import %+v: %d imported, %d refreshed, %d refused, %v", x, n, again, refused, err)
		}
		// The peer's next full export: refreshed. Another connection on the same outside
		// endpoint: refused.
		if n, again, refused, err := vpp.NATSyncImport(ctx, []NATSyncSession{x}); err != nil || n != 0 || again != 1 || refused != 0 {
			t.Errorf("import again: %d imported, %d refreshed, %d refused, %v", n, again, refused, err)
		}
		clash := x
		clash.Inside = netip.AddrPortFrom(x.Inside.Addr(), x.Inside.Port()+1)
		if !x.Static {
			if n, _, refused, err := vpp.NATSyncImport(ctx, []NATSyncSession{clash}); err != nil || n != 0 || refused != 1 {
				t.Errorf("outside endpoint taken: %d imported, %d refused, %v", n, refused, err)
			}
		}
		ss, err := vpp.NATSyncSessions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, y := range ss {
			if y.Inside == x.Inside && y.Remote == x.Remote {
				if y.Outside != x.Outside || !y.Established || y.Static != x.Static {
					t.Errorf("imported %+v, read back %+v", x, y)
				}
				return
			}
		}
		t.Errorf("imported %+v: not read back", x)
	}
	// Both neighbours resolved first: a SYN toward an unresolved one is dropped and resent a
	// second later, when held would find no session yet.
	for _, w := range [][2]string{{"h1", "10.0.2.2:5002"}, {"h2", pub.String()}} {
		if got := probe(w[0], "tcp", w[1]); !strings.HasPrefix(got, "ok") {
			t.Fatalf("%s → %s first: %s", w[0], w[1], got)
		}
	}
	runCases(t, "NAT session sync", []conformanceCase{
		{"control: masqueraded connection, its NAT session exported", func() string {
			return held("h1", "10.0.2.2:5002", masq, exported)
		}, `alive \d+`},
		{"masqueraded, its NAT session removed: the connection breaks", func() string {
			return regexp.MustCompile(`^broken after \d+`).FindString(held("h1", "10.0.2.2:5002", masq, remove))
		}, `broken after \d+`},
		{"masqueraded, its NAT session removed, then imported: the connection keeps going", func() string {
			return held("h1", "10.0.2.2:5002", masq, importBack)
		}, `alive \d+`},
		{"port forward, its NAT session removed, then imported: the connection keeps going", func() string {
			return held("h2", pub.String(), fwd, importBack)
		}, `alive \d+`},
	})

	// What the import refuses as a whole: UDP is fine, other protocols and unknown VRFs not.
	bad := []NATSyncSession{
		{Proto: 1, Inside: netip.MustParseAddrPort("10.0.1.2:7"), Outside: netip.MustParseAddrPort("10.0.2.1:7"), Remote: netip.MustParseAddrPort("10.0.2.2:7")},
		{Proto: protoUDP, Inside: netip.MustParseAddrPort("10.0.1.2:7000"), Outside: netip.MustParseAddrPort("10.0.2.1:7000"), Remote: netip.MustParseAddrPort("10.0.2.2:7000"), VRF: 4242},
		{Proto: protoUDP, Inside: netip.MustParseAddrPort("10.0.1.2:7001"), Outside: netip.MustParseAddrPort("10.0.2.1:7001"), Remote: netip.MustParseAddrPort("10.0.2.2:7001")},
	}
	if n, _, refused, err := vpp.NATSyncImport(ctx, bad); err != nil || n != 1 || refused != 2 {
		t.Errorf("ICMP, unknown VRF, UDP: %d imported, %d refused, %v; want 1, 2", n, refused, err)
	}
	// Paging (VPP patch 0021, DP-22): pages of one hold the same sessions as the whole export;
	// the creation-time filter keeps the UDP session just imported and drops older ones.
	before := time.Now().Add(-2 * time.Second)
	if _, _, err := vpp.NATSyncPage(ctx, 0, 1, time.Time{}); err == ErrNoNATPaging {
		t.Log("paging not checked: the data plane has no VPP patch 0021")
	} else {
		ss, err := vpp.NATSyncSessions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		whole := map[key]bool{}
		for _, x := range ss {
			whole[key{x.Inside, x.Outside, x.Remote}] = true
		}
		paged := map[key]bool{}
		for start, pages := uint64(0), 0; ; pages++ {
			page, next, err := vpp.NATSyncPage(ctx, start, 1, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if len(page) > 1 || pages > len(ss)+1 {
				t.Fatalf("page of %d after %d pages", len(page), pages)
			}
			for _, x := range page {
				paged[key{x.Inside, x.Outside, x.Remote}] = true
			}
			if next == 0 {
				break
			}
			start = next
		}
		if len(paged) != len(whole) {
			t.Errorf("paged %d sessions, whole %d", len(paged), len(whole))
		}
		for k := range whole {
			if !paged[k] {
				t.Errorf("%v not paged", k)
			}
		}
		fresh, _, err := vpp.NATSyncPage(ctx, 0, 1000, before)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, x := range fresh {
			if x.Inside == bad[2].Inside && x.Remote == bad[2].Remote {
				found = true
				if d := time.Since(x.Created); d < 0 || d > 10*time.Second {
					t.Errorf("created %s, %s ago", x.Created, d)
				}
			}
		}
		if !found || len(fresh) >= len(ss) {
			t.Errorf("created since %s: %d of %d, the new UDP session found %v", before.Format(time.TimeOnly), len(fresh), len(ss), found)
		}
		if late, _, err := vpp.NATSyncPage(ctx, 0, 1000, time.Now().Add(time.Hour)); err != nil || len(late) != 0 {
			t.Errorf("created in an hour: %d, %v", len(late), err)
		}
	}
	_ = vpp.CloseNATSession(ctx, protoUDP, bad[2].Inside, bad[2].Remote)
}
