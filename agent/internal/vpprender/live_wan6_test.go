package vpprender

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveWANIPv6 checks IPv6 multi-WAN (ADR-0171) on the dev VPP, which must load npt66 with
// patch 0017. The LAN h1 (2001:db8:a::10) is numbered from isp1's prefix 2001:db8:a::/48;
// isp2 routes only 2001:db8:b::/48 back, so a connection that leaves by isp2 untranslated gets
// no answer. Both ISPs answer as 2001:db8:ff::1, and the UDP server echoes the source it saw:
// 2001:db8:a::10 by isp1, 2001:db8:b:fffe::10 by isp2 (RFC 6296 keeps the checksum by changing
// the subnet word of a /48). isp1 has a global gateway, isp2 a link-local one (fe80::2).
func TestLiveWANIPv6(t *testing.T) {
	ctx, vpp, probe, sh := liveWANHosts(t)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	// Link-local addresses too: an earlier test's flush may have removed them, and without one
	// a host sends no unicast neighbour probes (its entry for VPP fails once stale).
	sh(`ip -n h1 addr replace fe80::10/64 dev veth-ap nodad; ip -n h2 addr replace fe80::12/64 dev veth-bp nodad
		ip -n h1 addr replace 2001:db8:a::10/64 dev veth-ap nodad; ip -n h1 addr replace 2001:db8:a::11/64 dev veth-ap nodad preferred_lft 0
		ip -n h1 -6 route replace default via 2001:db8:a::1
		ip -n h2 addr replace 2001:db8:1::2/64 dev veth-bp nodad; ip -n h2 addr replace 2001:db8:ff::1/128 dev lo
		ip -n h2 -6 route replace 2001:db8:a::/48 via 2001:db8:1::1
		ip -n h4 addr replace 2001:db8:2::2/64 dev veth-cp nodad; ip -n h4 addr replace fe80::2/64 dev veth-cp nodad
		ip -n h4 addr replace 2001:db8:ff::1/128 dev lo
		ip -n h4 -6 route replace 2001:db8:b::/48 via 2001:db8:2::1 src 2001:db8:ff::1
		ip -n h4 -6 route replace 2001:db8:b:fffe::11/128 via 2001:db8:2::1 src 2001:db8:2::2`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h1 -6 route flush default
			ip -n h2 -6 addr flush dev veth-bp scope global; ip -n h2 -6 addr del 2001:db8:ff::1/128 dev lo; ip -n h2 -6 route del 2001:db8:a::/48
			ip -n h4 -6 addr flush dev veth-cp scope global; ip -n h4 -6 addr del fe80::2/64 dev veth-cp; ip -n h4 -6 route del 2001:db8:b::/48`).Run()
	})
	for _, srv := range [][]string{{"h2", "udp-serve", "6100", "2001:db8:ff::1"}, {"h4", "udp-serve", "6100", "2001:db8:ff::1"}, {"h1", "udp-serve", "6101"}} {
		args := append([]string{"exec", "-d", ctr, "ip", "netns", "exec", srv[0], "probe"}, srv[1:]...)
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("probe server: %v %s", err, out)
		}
	}
	base := 30000 + 440*int(time.Now().Unix()/10%24)
	port := func(p int) string { return fmt.Sprint(base + p) }

	var healthy sync.Map
	healthy.Store("isp1", true)
	healthy.Store("isp2", true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil },
		WANHealth: func(link string) bool { up, _ := healthy.Load(link); return up == true }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:a::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.2.1/24", "2001:db8:2::1/64"}}},
	}
	c.Network.MultiWAN.IPv6Prefix = "2001:db8:a::/48"
	c.Network.MultiWAN.Links = []appconfig.WANLink{
		{Name: "isp1", Interface: "eth2", Gateway: "100.64.1.2", Weight: 3, IPv6Prefix: "2001:db8:a::/48", IPv6Gateway: "2001:db8:1::2"},
		{Name: "isp2", Interface: "eth3", Gateway: "100.64.2.2", IPv6Prefix: "2001:db8:b::/48", IPv6Gateway: "fe80::2"},
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2", "eth3"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("pub", "5002"), {Name: "pub-udp", Protocol: policy.ProtoUDP, Ports: "6101,7777"},
			{Name: "by-isp2", Protocol: policy.ProtoUDP, SourcePorts: fmt.Sprintf("%d-%d", base+400, base+419)}},
		Rules: []policy.Rule{
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "pub", Name: "published", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub", "pub-udp"}, Action: policy.ActionAllow},
		},
		WANRules: []policy.WANRule{{ID: "r1", Name: "by isp2", Enabled: true, Services: []string{"by-isp2"}, Link: "isp2"}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	debug := func() string {
		out, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "ip -n h2 -6 neigh; ip -n h2 -6 route; ip -n h2 -6 addr show dev lo; ip netns exec h2 ss -uanp; vppctl show ip6 neighbors; vppctl show gdpi wan; vppctl show npt66 bindings").CombinedOutput()
		return string(out)
	}

	// What the renderer programmed.
	tables := wanTables(c.Network.MultiWAN.Links)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoNPT {
		t.Skip("the dev VPP has no npt66 with patch 0017's dump")
	}
	if l1, l2 := st.WAN.Links[tables["isp1"]], st.WAN.Links[tables["isp2"]]; !l1.Up6 || !l2.Up6 {
		t.Fatalf("gdpi links: isp1 %+v isp2 %+v\n%s", l1, l2, debug())
	}
	if b := st.NPT["eth3"]; len(st.NPT) != 1 || b.Internal.String() != "2001:db8:a::/48" || b.External.String() != "2001:db8:b::/48" {
		t.Fatalf("npt66 bindings: %v", st.NPT)
	}
	// Converged: the readback (the bindings, Up6, the link-local route) matches what was set.
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not converged after apply: %v\n%s", err, plan(ops))
	}

	from := regexp.MustCompile(`^ok from \[(2001:db8:[ab]:\S*)\]:\d+$`)
	link := func(got string) string {
		m := from.FindStringSubmatch(got)
		switch {
		case m == nil:
			return got
		case m[1] == "2001:db8:a::10":
			return "isp1"
		case m[1] == "2001:db8:b:fffe::10":
			return "isp2"
		}
		return "unexpected " + m[1]
	}
	// The first packets wait for neighbour discovery: retry before judging.
	got := ""
	for i := range 6 {
		if got = link(probe("h1", "udp", "[2001:db8:ff::1]:6100", port(i), "500")); got == "isp1" || got == "isp2" {
			break
		}
	}
	if got != "isp1" && got != "isp2" {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "vppctl clear trace; vppctl trace add af-packet-input 12").Run()
		got = probe("h1", "udp", "[2001:db8:ff::1]:6100", port(7), "500")
		tr, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "vppctl show trace | grep -vE 'l2-|^ *[0-9a-f]{4}:'").CombinedOutput()
		t.Fatalf("first probe: %q\n%s\n%s", got, tr, debug())
	}
	flows := func(first, n int) map[int]string {
		out := map[int]string{}
		for p := first; p < first+n; p++ {
			out[p] = link(probe("h1", "udp", "[2001:db8:ff::1]:6100", port(p), "300"))
		}
		return out
	}
	count := func(m map[int]string) (l1, l2, bad int) {
		for _, v := range m {
			switch v {
			case "isp1":
				l1++
			case "isp2":
				l2++
			default:
				bad++
			}
		}
		return
	}

	// 1. Weights 3:1; by isp2 translated, by isp1 not.
	a := flows(10, 200)
	l1, l2, bad := count(a)
	t.Logf("both links up: isp1 %d, isp2 %d, failed %d", l1, l2, bad)
	if bad > 0 || l1 < 125 || l1 > 175 {
		t.Fatalf("weights 3:1 over 200 connections: isp1 %d, isp2 %d, failed %d %v\n%s", l1, l2, bad, a, debug())
	}
	for p := 10; p < 50; p++ {
		if was := link(probe("h1", "udp", "[2001:db8:ff::1]:6100", port(p), "300")); a[p] != was {
			_ = exec.Command("docker", "exec", ctr, "sh", "-c", "vppctl clear trace; vppctl trace add af-packet-input 12").Run()
			got := probe("h1", "udp", "[2001:db8:ff::1]:6100", port(p), "500")
			tr, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "vppctl show trace | grep -vE 'l2-|^ *[0-9a-f]{4}:|tpacket|block|address 0x|status|sec 0x|vnet-hdr|flags 0x|gso_size'").CombinedOutput()
			nd, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "ip -n h2 -6 neigh flush dev veth-bp; ip netns exec h2 ping -6 -c1 -W1 2001:db8:1::1 >/dev/null; ip -n h2 -6 neigh change 2001:db8:1::1 dev veth-bp nud stale; vppctl clear trace; vppctl trace add af-packet-input 20; ip netns exec h2 ping -6 -c1 -W1 2001:db8:1::1 >/dev/null; sleep 8; ip -n h2 -6 neigh; vppctl show trace | grep -vE 'l2-|^ *[0-9a-f]{4}:|tpacket|block|address 0x|status|sec 0x|vnet-hdr|flags 0x|gso_size|buffer 0x|current data'").CombinedOutput()
			t.Fatalf("port %d moved from %s to %s (again: %q)\n%s\n%s\nND:\n%s", p, a[p], was, got, tr, debug(), nd)
		}
	}

	// 2. The policy route: source ports 400-419 by isp2.
	if l1, l2, bad := count(flows(400, 20)); l2 != 20 {
		t.Errorf("policy route to isp2: isp1 %d, isp2 %d, failed %d", l1, l2, bad)
	}

	// 3. Into the LAN by isp2's prefix: the replies leave by isp2 (pinned to the link they came
	// by, translated back), though the main table's default route prefers isp1 3:1.
	for i := range 8 {
		if got := probe("h4", "tcp", "[2001:db8:b:fffe::10]:5002", "1500", port(300+i)); !strings.HasPrefix(got, "ok") {
			t.Fatalf("inbound by isp2, connection %d: %q\n%s", i, got, debug())
		}
	}
	// An inside host's ICMPv6 error about a packet that came in by isp2 quotes it with its
	// translated destination (patch 0017): the sender's socket sees the port unreachable. The
	// sender is on isp2's link (2001:db8:2::2), so the error leaves by isp2 unpinned; an error
	// to a sender beyond the default route is a new flow gdpi spreads like any other
	// (ADR-0171, limits).
	if got := probe("h4", "udp", "[2001:db8:b:fffe::11]:7777", "0", "900"); got != "unreachable" {
		t.Errorf("ICMPv6 error from the LAN by isp2: %q (want unreachable: the port unreachable reached the socket)\n%s", got, debug())
	}

	// 4. isp2 fails: its connections move to isp1, and new ones all use isp1.
	healthy.Store("isp2", false)
	if _, err := r.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	moved := 0
	for p, was := range a {
		if was != "isp2" || p >= 50 {
			continue
		}
		if got := link(probe("h1", "udp", "[2001:db8:ff::1]:6100", port(p), "300")); got != "isp1" {
			t.Errorf("port %d on isp2 after it failed: %s", p, got)
		}
		moved++
	}
	if l1, l2, bad := count(flows(220, 40)); l1 != 40 {
		t.Errorf("isp2 down: isp1 %d, isp2 %d, failed %d", l1, l2, bad)
	}
	t.Logf("isp2 down: %d of its connections moved to isp1", moved)
}
