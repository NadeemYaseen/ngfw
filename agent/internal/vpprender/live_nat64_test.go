package vpprender

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveNAT64 checks NAT64 (FW-03, VPP patch 0014) beside source NAT on the same outside
// interface: h1 (lan, 2001:db8:1::2) reaches h2 (wan, 10.0.2.2) at 64:ff9b::10.0.2.2 from the
// pool 10.0.2.64, the IPv6 input ACL judges the connection, and the outside interface keeps
// its other traffic (masquerade, its own address, plain IPv6), which nat64 without the patch
// dropped or took.
func TestLiveNAT64(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, false)
	if out, err := liveSh(ctx, `ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad
		ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad
		ip -n h2 -6 route replace 2001:db8:1::/64 via 2001:db8:2::1`); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	// An IPv6 listener on h2 (liveHosts' listeners are IPv4 only); liveHosts' cleanup stops it.
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", os.Getenv("GENCORE_VPP_CONTAINER"), "ip", "netns", "exec", "h2", "sh", "-c",
		"echo $$ > /run/gc-listen-h2-5002.pid; while :; do echo hi | nc -6 -l -N -p 5002 >/dev/null 2>&1; done").CombinedOutput(); err != nil {
		t.Fatalf("listener: %v %s", err, out)
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %t, want %t", name, got, want)
		}
	}
	pool := policy.AddressObject{Name: "n64-pool", Type: policy.AddressPrefix, Values: []string{"10.0.2.64/32"}}
	cfg := natLiveConfig([]policy.NATRule{
		{ID: "n1", Name: "masquerade", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}},
		{ID: "n2", Name: "nat64", Enabled: true, Type: policy.NAT64, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Pool: "n64-pool"}},
	}, pool)
	cfg.Network.Interfaces[0].Addresses = append(cfg.Network.Interfaces[0].Addresses, "2001:db8:1::1/64")
	cfg.Network.Interfaces[1].Addresses = append(cfg.Network.Interfaces[1].Addresses, "2001:db8:2::1/64")
	// The policy denies tcp/5001 out of the LAN, for IPv4 and IPv6 alike.
	cfg.Policy.ServiceObjects = append(cfg.Policy.ServiceObjects, policy.ServiceObject{Name: "blocked", Protocol: policy.ProtoTCP, Ports: "5001"})
	cfg.Policy.Rules = append([]policy.Rule{{ID: "0", Name: "no 5001", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"blocked"}, Action: policy.ActionDeny}}, cfg.Policy.Rules...)
	apply(&appconfig.Config{})
	apply(cfg)

	check("h1 → [64:ff9b::10.0.2.2]:5000 (NAT64)", tcp("h1", "64:ff9b::a00:202", "5000"), true)
	check("h1 → [64:ff9b::10.0.2.2]:5001 (the policy denies 5001)", tcp("h1", "64:ff9b::a00:202", "5001"), false)
	if out, _ := liveSh(ctx, "vppctl show nat64 session table all"); !strings.Contains(out, "10.0.2.64") {
		t.Errorf("no NAT64 session from the pool address:\n%s", out)
	}
	// The outside interface keeps its other traffic.
	check("h1 → 10.0.2.2:5000 (masquerade on the same interface)", tcp("h1", "10.0.2.2", "5000"), true)
	check("h2 ping 10.0.2.1 (the interface's own address)", ping("h2", "10.0.2.1"), true)
	check("h1 → [2001:db8:2::2]:5002 (plain IPv6, not the prefix)", tcp("h1", "2001:db8:2::2", "5002"), true)
	check("h1 ping 2001:db8:1::1 (the appliance)", ping("h1", "2001:db8:1::1"), true)

	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := st.NAT.N64; !n.Inside["eth1"] || !n.Outside["eth2"] || !n.Pool[netip.MustParseAddr("10.0.2.64")] {
		t.Errorf("read back: %+v", n)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	// A network-specific prefix replaces the well-known one.
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "nsp", Type: policy.AddressPrefix, Values: []string{"2001:db8:64::/96"}})
	cfg.Policy.NATRules[1].Match.Dst = "nsp"
	apply(cfg)
	check("h1 → [2001:db8:64::10.0.2.2]:5000", tcp("h1", "2001:db8:64::a00:202", "5000"), true)
	check("h1 → [64:ff9b::10.0.2.2]:5000 (the old prefix)", tcp("h1", "64:ff9b::a00:202", "5000"), false)

	apply(&appconfig.Config{})
	if st, _ := vpp.Dump(ctx); st.NAT.N64.used() || st.NAT.used() {
		t.Fatalf("left behind: %+v %+v", st.NAT.N64, st.NAT)
	}
}
