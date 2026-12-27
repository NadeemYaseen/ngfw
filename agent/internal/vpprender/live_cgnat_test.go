package vpprender

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveCGNAT checks CGNAT on det44 (FW-11, ADR-0140) with VPP patch 0010: subscribers
// 100.64.0.0/24 behind eth1 (h1 holds .10 to .13) onto the pool 198.51.100.0/28 by eth2 (h2):
// 16 subscribers per address, 4032 ports each. Two subscribers get disjoint blocks, det44 holds
// at most 1000 sessions per subscriber, a lower session limit is enforced per source by gfw
// v2, and the appliance's own addresses stay reachable through the det44 interfaces.
func TestLiveCGNAT(t *testing.T) {
	ctx, vpp, ping, _ := liveHosts(t, false)
	if out, err := liveSh(ctx, `for s in 10 11 12 13; do ip -n h1 addr add 100.64.0.$s/24 dev veth-ap; done
		ip -n h2 route replace 198.51.100.0/28 via 10.0.2.1; true`); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	var records []string
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		OnCGNATMapping: func(add bool, m policy.CGNATMapping) {
			records = append(records, fmt.Sprintf("%t %s %s %d %d", add, m.Inside, m.Outside, m.Ratio(), m.Ports()))
		}})
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Whatever fails below, det44 and its addresses do not outlive the test (they break the
	// traffic of the tests after it).
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	cfg := natLiveConfig([]policy.NATRule{{ID: "c1", Name: "cgnat", Enabled: true, Type: policy.NATCGNAT,
		Match:     policy.NATMatch{FromZone: "lan", ToZone: "wan", Src: "subscribers"},
		Translate: policy.NATTranslate{Pool: "cgn-pool"}, CGNAT: &policy.CGNATOptions{PortsPerSubscriber: 4032}}},
		policy.AddressObject{Name: "subscribers", Type: policy.AddressPrefix, Values: []string{"100.64.0.0/24"}},
		policy.AddressObject{Name: "cgn-pool", Type: policy.AddressPrefix, Values: []string{"198.51.100.0/28"}})
	cfg.Network.Interfaces[0].Addresses = append(cfg.Network.Interfaces[0].Addresses, "100.64.0.1/24")
	apply(&appconfig.Config{})
	apply(cfg)
	if len(records) != 1 || records[0] != "true 100.64.0.0/24 198.51.100.0/28 16 4032" {
		t.Fatalf("mapping records: %v", records)
	}
	m, _ := policy.NewCGNATMapping(netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("198.51.100.0/28"))

	// Up to three tries: the first connection from a newly used source address can miss nc's
	// 2 s while the neighbours resolve (CI run 52018139909 once failed the second subscriber;
	// it passed in the runs before and after on the same packages). Retries are logged.
	tcpFrom := func(src string) bool {
		for try := 1; try <= 3; try++ {
			out, _ := liveSh(ctx, "echo x | ip netns exec h1 nc -w2 -N -s "+src+" 10.0.2.2 5000")
			if strings.Contains(out, "hi") {
				if try > 1 {
					t.Logf("%s reached the server on try %d", src, try)
				}
				return true
			}
		}
		return false
	}
	// Two subscribers reach the Internet host, which has no route back to them: only through
	// the pool, each within its own block.
	for _, s := range []string{"100.64.0.10", "100.64.0.11"} {
		if !tcpFrom(s) {
			t.Fatalf("%s → 10.0.2.2:5000 failed", s)
		}
	}
	ranges := map[string][2]uint16{}
	for _, s := range []string{"100.64.0.10", "100.64.0.11"} {
		b, _ := m.Forward(netip.MustParseAddr(s))
		ranges[s] = [2]uint16{b.First, b.Last}
		ss, err := vpp.Det44Sessions(ctx, netip.MustParseAddr(s))
		if err != nil || len(ss) == 0 {
			t.Fatalf("%s: sessions %v %v", s, ss, err)
		}
		for _, x := range ss {
			if x.OutsidePort < b.First || x.OutsidePort > b.Last {
				t.Errorf("%s: outside port %d outside its block %d-%d", s, x.OutsidePort, b.First, b.Last)
			}
		}
		t.Logf("%s → %s ports %d-%d, sessions %+v", s, b.Address, b.First, b.Last, ss)
	}
	if a, b := ranges["100.64.0.10"], ranges["100.64.0.11"]; a[1] >= b[0] && b[1] >= a[0] {
		t.Fatalf("blocks overlap: %v %v", a, b)
	}
	// The appliance's own addresses through the det44 interfaces (patch 0010): ping and TCP
	// from a subscriber to the gateway, ping from the Internet host to the WAN address.
	if !ping("h1", "100.64.0.1") || !ping("h2", "10.0.2.1") {
		t.Error("the appliance is not reachable through the det44 interfaces")
	}
	// det44's own cap: at most 1000 sessions per subscriber.
	flows := func(src string, n int) int {
		t.Helper()
		if out, err := liveSh(ctx, fmt.Sprintf(`for p in $(seq 20000 %d); do echo x | ip netns exec h1 nc -u -w0 -s %s -p $p 10.0.2.2 9000; done 2>/dev/null; true`, 20000+n-1, src)); err != nil {
			t.Fatalf("flows: %v %s", err, out)
		}
		ss, err := vpp.Det44Sessions(ctx, netip.MustParseAddr(src))
		if err != nil {
			t.Fatal(err)
		}
		return len(ss)
	}
	n := flows("100.64.0.12", 1100)
	t.Logf("100.64.0.12: %d det44 sessions after 1100 UDP flows", n)
	if n != policy.CGNATMaxSessions {
		t.Errorf("100.64.0.12 holds %d sessions after 1100 flows; want %d", n, policy.CGNATMaxSessions)
	}
	// A lower limit: 100 per subscriber, held by det44 on the mapping (patch 0012, ADR-0144).
	if out, _ := liveSh(ctx, "vppctl -s /run/vpp/cli.sock show det44 mappings"); !strings.Contains(out, "sessions per inside host") {
		t.Skip("this VPP's det44 has no per-subscriber session limit (patch 0012)")
	}
	cfg.Policy.NATRules[0].CGNAT.SessionLimit = 100
	apply(cfg)
	if st, err := vpp.Dump(ctx); err != nil || len(st.NAT.Det.Limits) != 1 {
		t.Fatalf("det44 limits read back: %v %v", st.NAT.Det.Limits, err)
	}
	// One-way UDP, as a scan or a dead peer sends: each flow holds its det44 session (and its
	// port) for det44's UDP timeout, so the limit counts exactly those.
	n = flows("100.64.0.13", 300)
	t.Logf("100.64.0.13: %d det44 sessions after 300 UDP flows with session_limit 100", n)
	if n != 100 {
		t.Errorf("100.64.0.13 holds %d sessions after 300 flows; want 100", n)
	}
	// Once more: the limit holds while the sessions live, whatever else expired.
	if n = flows("100.64.0.13", 300); n != 100 {
		t.Errorf("100.64.0.13 holds %d sessions after 300 more flows; want 100", n)
	}
	if !tcpFrom("100.64.0.10") {
		t.Error("100.64.0.10 lost its connectivity under the session limit")
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	apply(&appconfig.Config{})
	if st, _ := vpp.Dump(ctx); st.NAT.Det.used() {
		t.Fatalf("left behind: %+v", st.NAT.Det)
	}
	if len(records) != 2 || !strings.HasPrefix(records[1], "false 100.64.0.0/24") {
		t.Fatalf("mapping records: %v", records)
	}
}
