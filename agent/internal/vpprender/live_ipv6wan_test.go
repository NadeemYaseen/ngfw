package vpprender

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// ispKea is the ISP's DHCPv6 server in h1: addresses from 2001:db8:a::/64 and /56 prefixes
// delegated from 2001:db8:f000::/40.
const ispKea = `{"Dhcp6": {
  "interfaces-config": {"interfaces": ["veth-ap"], "service-sockets-max-retries": 60, "service-sockets-retry-wait-time": 1000},
  "lease-database": {"type": "memfile", "persist": true, "name": "/var/lib/kea/isp-leases6.csv"},
  "server-id": {"type": "LL", "persist": false},
  "subnet6": [{"id": 1, "subnet": "2001:db8:a::/64", "interface": "veth-ap",
    "pools": [{"pool": "2001:db8:a::100-2001:db8:a::1ff"}],
    "pd-pools": [{"prefix": "2001:db8:f000::", "prefix-len": 40, "delegated-len": 56}]}],
  "loggers": [{"name": "kea-dhcp6", "severity": "INFO", "output-options": [{"output": "stdout"}]}]
}}`

// TestLiveIPv6WAN checks IPv6 from the ISP and prefix delegation (DP-06, ADR-0079) on the dev
// VPP. h1 is the ISP: router advertisements with the M flag and a SLAAC prefix, and Kea with
// addresses and /56 prefixes. eth1 is the WAN, eth2 the LAN numbered from the delegation, h2 a
// LAN client. VPP's clients get the WAN address, the default route and the /56; eth2 takes
// subnet 1 of it; the agent's advertisement gives h2 an address in it; h2 reaches the ISP's
// network under a zone policy that denies by default, and the ISP cannot reach h2 unasked.
// Turning it off removes the learned addresses.
func TestLiveIPv6WAN(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, false)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
		return string(out)
	}
	if strings.TrimSpace(sh("command -v kea-dhcp6 | wc -l")) != "1" {
		t.Skip("kea-dhcp6 missing in the dev container (tools/vpp-dev/Dockerfile)")
	}
	ns := liveNetns(t)
	root := strings.TrimSuffix(ns, "/run/netns/dataplane")
	h1 := strings.TrimSuffix(ns, "dataplane") + "h1"
	stop := `pkill -x kea-dhcp6; ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h1 -6 route flush proto static 2>/dev/null
		ip -n h2 -6 addr flush dev veth-bp scope global; ip -n h2 -6 route flush proto ra 2>/dev/null
		while ip -n h2 -6 route del default 2>/dev/null; do :; done; true`
	sh(stop + `; rm -f /var/lib/kea/isp-leases6.csv*; mkdir -p /var/lib/kea /run/kea; chmod 750 /run/kea
		ip -n h1 addr add 2001:db8:a::1/64 dev veth-ap nodad
		ip -n h1 addr add fe80::1/64 dev veth-ap nodad 2>/dev/null; ip -n h2 addr add fe80::2/64 dev veth-bp nodad 2>/dev/null; true
		ip netns exec h2 sysctl -qw net.ipv6.conf.veth-bp.accept_ra=2 net.ipv6.conf.veth-bp.autoconf=1`)
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", stop).Run() })
	if err := os.WriteFile(root+"/tmp/gc-isp6.json", []byte(ispKea), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h1 kea-dhcp6 -c /tmp/gc-isp6.json > /tmp/gc-isp6.log 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("kea: %v %s", err, o)
	}
	// The ISP's router advertisements.
	isp := radv.New(radv.Options{Poll: 100 * time.Millisecond, Interfaces: func() []radv.Interface {
		return []radv.Interface{{Dev: "veth-ap", Interval: 4 * time.Second, Managed: true,
			Prefixes: []radv.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:a::/64"), Autonomous: true}}}}
	}, Open: func(dev string) (radv.Conn, error) { return radv.Open(h1, dev) }})
	ictx, istop := context.WithCancel(ctx)
	idone := make(chan struct{})
	go func() { isp.Run(ictx); close(idone) }()
	t.Cleanup(func() { istop(); <-idone })

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"},
			IPv6Client: &appconfig.IPv6Client{DHCPv6Address: true, PrefixDelegation: true}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"},
			IPv6Delegated: &appconfig.IPv6Delegated{From: "eth1", SubnetID: 1}}},
	}
	c.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth2"}}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "wan", Interfaces: []string{"eth1"}}, {Name: "lan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{{ID: "out", Name: "out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow,
			Services: []string{"ping"}}},
		ServiceObjects: []policy.ServiceObject{{Name: "ping", Protocol: policy.ProtoICMP6}},
		Defaults:       policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	wctx, wstop := context.WithCancel(ctx)
	wdone := make(chan struct{})
	go func() { r.RunIPv6Watch(wctx, time.Second); close(wdone) }()
	t.Cleanup(func() { wstop(); <-wdone })
	lan := radv.New(radv.Options{Poll: 100 * time.Millisecond, Interfaces: r.RouterAdverts,
		Open: func(dev string) (radv.Conn, error) { return radv.Open(ns, dev) }})
	lctx, lstop := context.WithCancel(ctx)
	ldone := make(chan struct{})
	go func() { lan.Run(lctx); close(ldone) }()
	t.Cleanup(func() { lstop(); <-ldone })

	wait := func(what, script string, ok func(string) bool) string {
		t.Helper()
		var out string
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
			out = sh(script)
			if ok(out) {
				return out
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %s\nvpp: %s\nisp: %s", what, out, sh("vppctl show int addr; vppctl show dhcp6 clients; vppctl show ip6 pd clients; vppctl show ip6 addresses"),
					sh("grep -E 'LEASE|ERROR|WARN' /tmp/gc-isp6.log | tail -10 | cut -c1-220"))
			}
		}
	}
	// The WAN: a DHCPv6 address, a SLAAC address and the ISP's router as the default route.
	wan := wait("WAN addresses", "vppctl show int addr host-veth-a", func(s string) bool {
		return strings.Contains(s, "2001:db8:a::1") && strings.Contains(s, "2001:db8:a:0:")
	})
	t.Logf("WAN: %s", wan)
	wait("default route", "vppctl show ip6 fib ::/0", func(s string) bool { return strings.Contains(s, "via fe80::") && strings.Contains(s, "host-veth-a") })
	// The ISP saw a DUID-LL (type 3, Ethernet), VPP's own from its first NIC.
	if duid := sh("grep -o 'duid=\\[[^]]*\\]' /tmp/gc-isp6.log | sort -u"); !strings.HasPrefix(duid, "duid=[00:03:00:01:") {
		t.Fatalf("DUID: %s", duid)
	}
	// The LAN: subnet 1 of the delegated /56.
	wait("delegated address", "vppctl show int addr host-veth-b", func(s string) bool { return strings.Contains(s, "2001:db8:f000:1::1/64") })
	// h2 gets an address in it from the agent's advertisement and a default route.
	h2 := wait("h2 SLAAC", "ip -n h2 -6 addr show dev veth-bp scope global", func(s string) bool {
		return strings.Contains(s, "inet6 2001:db8:f000:1:") && !strings.Contains(s, "tentative")
	})
	wait("h2 route", "ip -n h2 -6 route show default", func(s string) bool { return strings.Contains(s, "proto ra") })
	h2addr := strings.Split(strings.Fields(h2[strings.Index(h2, "inet6 "):])[1], "/")[0]
	// The ISP routes the delegated prefix to the WAN's DHCPv6 address, as a real ISP does.
	wanAddr := ""
	for _, f := range strings.Fields(wan) {
		if strings.HasPrefix(f, "2001:db8:a::1") {
			wanAddr = strings.Split(f, "/")[0]
		}
	}
	sh("ip -n h1 -6 route replace 2001:db8:f000::/40 via " + wanAddr)
	// lan → wan allowed (ping), and the reply comes back; wan → lan unasked is denied.
	sh("vppctl clear trace; vppctl trace add af-packet-input 20")
	if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "netns", "exec", "h2", "ping", "-6", "-c", "1", "-i", "0.5", "-w", "8", "2001:db8:a::1").CombinedOutput(); err != nil {
		t.Fatalf("h2 → ISP: %v %s\n%s", err, out, sh("vppctl show trace | head -600; ip -n h2 -6 route; ip -n h1 -6 route; vppctl show ip6 fib 2001:db8:a::1/128"))
	}
	if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "netns", "exec", "h1", "ping", "-6", "-c", "2", "-W", "1", h2addr).CombinedOutput(); err == nil {
		t.Fatalf("the ISP reached %s unasked: %s", h2addr, out)
	}

	// An agent restart: a new adapter does not know the router-discovery state; reconciling
	// asserts it on both (a disable where it is off is a no-op in VPP) and leaves the running
	// clients and the delegated address alone.
	before := sh("vppctl show dhcp6 clients; vppctl show ip6 pd clients")
	fresh, err := NewGoVPP(ctx, vpp.conn)
	if err != nil {
		t.Fatal(err)
	}
	r2 := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return fresh, nil }})
	r2.SetRunning(c)
	ops, err := r2.Resync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		// A restarted renderer also clears the cuts it did not record (ADR-0169).
		if op.Kind != OpSetIPv6 && op.Kind != OpUncutAddr {
			t.Errorf("after a restart: %s", op)
		}
	}
	if again, err := r2.Resync(ctx); err != nil || len(again) != 0 {
		t.Fatalf("not converged after a restart: %v %v", again, err)
	}
	// T1 counts down, so compare the client lines without the timers.
	strip := func(s string) string { return regexp.MustCompile(`, T1: .*`).ReplaceAllString(s, "") }
	if after := sh("vppctl show dhcp6 clients; vppctl show ip6 pd clients"); strip(after) != strip(before) {
		t.Fatalf("clients restarted: %s → %s", before, after)
	}
	sh("ip netns exec h2 ping -6 -c 1 -W 2 2001:db8:a::1 >/dev/null")

	// Off: VPP's clients remove what they learned.
	off := &appconfig.Config{Network: appconfig.Network{Interfaces: []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}}}
	if err := r.Apply(ctx, off, nil); err != nil {
		t.Fatal(err)
	}
	wait("learned addresses removed", "vppctl show int addr host-veth-a host-veth-b 2>/dev/null; vppctl show int addr", func(s string) bool {
		return !strings.Contains(s, "2001:db8:")
	})
	if out := sh("vppctl show dhcp6 clients; vppctl show ip6 pd clients; vppctl show ip6 addresses"); strings.TrimSpace(out) != "" {
		t.Fatalf("clients left: %s", out)
	}
}
