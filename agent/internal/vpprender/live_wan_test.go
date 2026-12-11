package vpprender

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	aclapi "github.com/gencore/ngfw/agent/internal/vppapi/acl"
	acl "github.com/gencore/ngfw/agent/internal/vppapi/acl_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	nat "github.com/gencore/ngfw/agent/internal/vppapi/nat44_ed"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveWANPinning checks gdpi's multi-WAN pinning (ADR-0073 §1) on the dev VPP: a LAN (h1)
// and two Internet links (h2 behind eth2, h4 behind eth3), both answering as 198.51.100.1.
// A probe answer "ok from 100.64.N.1" proves the connection left by link N with link N's NAT
// address; a connection that leaves by one link with the other's address gets no answer.
func TestLiveWANPinning(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, false)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
	}
	// h2 and h4 are the two ISPs; both hold the "Internet server" 198.51.100.1. h4 also hosts
	// 203.0.113.9, a remote client of a port forward on link 2.
	sh(`ip -n h2 addr replace 100.64.1.2/24 dev veth-bp; ip -n h2 addr replace 198.51.100.1/32 dev lo
		ip -n h4 addr flush dev veth-cp; ip -n h4 addr replace 100.64.2.2/24 dev veth-cp
		ip -n h4 addr replace 198.51.100.1/32 dev lo; ip -n h4 addr replace 203.0.113.9/32 dev lo`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip -n h2 addr del 100.64.1.2/24 dev veth-bp; ip -n h2 addr del 198.51.100.1/32 dev lo
			ip -n h4 addr flush dev veth-cp; ip -n h4 addr flush dev lo; ip -n h4 addr add 127.0.0.1/8 dev lo`).Run()
	})
	// The UDP servers bind the Internet address: answering from the wildcard address would
	// leave from the ISP-side address, which matches no NAT session.
	for _, srv := range [][]string{{"h2", "udp-serve", "6100", "198.51.100.1"}, {"h4", "udp-serve", "6100", "198.51.100.1"}, {"h4", "tcp-serve", "5002"}} {
		args := append([]string{"exec", "-d", ctr, "ip", "netns", "exec", srv[0], "probe"}, srv[1:]...)
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("probe server: %v %s", err, out)
		}
	}

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.1.1/24"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.2.1/24"}}},
	}
	c.Network.StaticRoutes = []appconfig.StaticRoute{
		{Prefix: "0.0.0.0/0", NextHop: "100.64.1.2", Interface: "eth2"},
		{Prefix: "0.0.0.0/0", NextHop: "100.64.2.2", Interface: "eth3"},
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2", "eth3"}}},
		AddressObjects: []policy.AddressObject{{Name: "link2-ip", Type: policy.AddressPrefix, Values: []string{"100.64.2.1/32"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("fwd", "8080"), tcpSvc("pub", "5002")},
		Rules: []policy.Rule{
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "pub", Name: "published", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
		},
		NATRules: []policy.NATRule{
			{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"},
				Translate: policy.NATTranslate{Interface: "eth2"}},
			{ID: "fwd", Name: "8080 on link 2 to h1", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "link2-ip", Service: "fwd"},
				Translate: policy.NATTranslate{Address: "10.0.1.2", Port: 5002}},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}

	// What the agent adds for multi-WAN (step 2 of ADR-0073 §6): a table per link with a
	// default route via its gateway, each link's address in the NAT pool bound to VRF 0, and
	// the links in gdpi.
	ipc, natc, gc := ip.NewServiceClient(vpp.conn), nat.NewServiceClient(vpp.conn), gdpi.NewServiceClient(vpp.conn)
	sw := func(name string) interface_types.InterfaceIndex {
		i, err := vpp.idx(name)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	type link struct {
		table uint32
		ifc   string
		gw    string
		addr  string
	}
	links := []link{{1001, "eth2", "100.64.1.2", "100.64.1.1"}, {1002, "eth3", "100.64.2.2", "100.64.2.1"}}
	// The masquerade rule added eth2's address as an interface address (bound to no VRF):
	// multi-WAN replaces it with plain pool addresses bound to VRF 0 (ADR-0073 §4).
	if _, err := natc.Nat44AddDelInterfaceAddr(ctx, &nat.Nat44AddDelInterfaceAddr{IsAdd: false, SwIfIndex: sw("eth2")}); err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		dropTable(ctx, ipc, l.table) // a killed run's
		if _, err := ipc.IPTableAddDel(ctx, &ip.IPTableAddDel{IsAdd: true, Table: ip.IPTable{TableID: l.table}}); err != nil {
			t.Fatal(err)
		}
		// Resolved recursively in the main table: an attached next hop on an interface of
		// another table stays unresolved.
		path := fib_types.FibPath{SwIfIndex: noInterface, TableID: 0, Weight: 1, Proto: fib_types.FIB_API_PATH_NH_PROTO_IP4}
		path.Nh.Address = toAddress(netip.MustParseAddr(l.gw)).Un
		if _, err := ipc.IPRouteAddDelV2(ctx, &ip.IPRouteAddDelV2{IsAdd: true, Route: ip.IPRouteV2{TableID: l.table,
			Prefix: toPrefix(netip.MustParsePrefix("0.0.0.0/0")), NPaths: 1, Paths: []fib_types.FibPath{path}}}); err != nil {
			t.Fatal(err)
		}
		a := netip.MustParseAddr(l.addr).As4()
		if _, err := natc.Nat44AddDelAddressRange(ctx, &nat.Nat44AddDelAddressRange{FirstIPAddress: a, LastIPAddress: a, VrfID: 0, IsAdd: true}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = gc.GdpiWanLinksSet(ctx, &gdpi.GdpiWanLinksSet{})
		for _, l := range links {
			a := netip.MustParseAddr(l.addr).As4()
			_, _ = natc.Nat44AddDelAddressRange(ctx, &nat.Nat44AddDelAddressRange{FirstIPAddress: a, LastIPAddress: a})
			dropTable(ctx, ipc, l.table)
		}
	})
	setLinks := func(up1, up2 bool) {
		t.Helper()
		ls := []gdpi.GdpiWanLink{
			{TableID: 1001, SwIfIndex: sw("eth2"), Weight: 3, Tier: 1, Up: up1},
			{TableID: 1002, SwIfIndex: sw("eth3"), Weight: 1, Tier: 1, Up: up2},
		}
		if _, err := gc.GdpiWanLinksSet(ctx, &gdpi.GdpiWanLinksSet{NLinks: 2, Links: ls}); err != nil {
			t.Fatal(err)
		}
	}
	setLinks(true, true)
	// gdpi keeps a flow until it idles 120 s: a run soon after another uses other source ports,
	// or it would find the previous run's pinned flows.
	// Each run uses its own block of 440 ports, from a 240 s cycle (twice the idle timeout).
	base := 20000 + 440*int(time.Now().Unix()/10%24)
	port := func(p int) string { return fmt.Sprint(base + p) }
	// The first packets after setup wait for the gateways' ARP: retry before judging.
	got := ""
	for i := range 6 {
		if got = probe("h1", "udp", "198.51.100.1:6100", port(i), "500"); strings.HasPrefix(got, "ok from 100.64.") {
			break
		}
	}
	if !strings.HasPrefix(got, "ok from 100.64.") {
		_ = exec.Command("docker", "exec", ctr, "vppctl", "trace", "add", "af-packet-input", "8").Run()
		got = probe("h1", "udp", "198.51.100.1:6100", port(6), "500")
		tr, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "vppctl show trace | grep -vE 'l2-|^ *[0-9a-f]{4}:'; vppctl show ip fib table 1001; vppctl show ip fib table 1002; vppctl show nat44 sessions | head -20; ip -n h2 addr; ip -n h4 addr; ip -n h4 route").CombinedOutput()
		t.Fatalf("first probe: %q\n%s", got, tr)
	}

	from := regexp.MustCompile(`^ok from (100\.64\.[12]\.1):\d+$`)
	// flows sends one UDP probe from each source port and returns the link of each answer
	// ("100.64.1.1", "100.64.2.1", or the failure).
	flows := func(first, n int) map[int]string {
		out := map[int]string{}
		for p := first; p < first+n; p++ {
			got := probe("h1", "udp", "198.51.100.1:6100", port(p), "300")
			if m := from.FindStringSubmatch(got); m != nil {
				out[p] = m[1]
			} else {
				out[p] = got
			}
		}
		return out
	}
	count := func(m map[int]string) (l1, l2, bad int) {
		for _, v := range m {
			switch v {
			case "100.64.1.1":
				l1++
			case "100.64.2.1":
				l2++
			default:
				bad++
			}
		}
		return
	}

	// 1. Weights 3:1, every connection with its link's address.
	a := flows(10, 200)
	l1, l2, bad := count(a)
	t.Logf("both links up: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	if bad > 0 || l1 < 125 || l1 > 175 {
		t.Errorf("weights 3:1 over 200 connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	// The same connections again: each keeps its link.
	for p, was := range flows(10, 40) {
		if a[p] != was {
			t.Errorf("port %d moved from %s to %s", p, a[p], was)
		}
	}

	// 2. Link 2 fails: its connections move to link 1 once the agent has removed their NAT
	// sessions; new connections all use link 1.
	setLinks(true, false)
	ss, err := vpp.NATSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.Outside.Addr() == netip.MustParseAddr("100.64.2.1") && !s.Static {
			if err := vpp.CloseNATSession(ctx, s.Proto, s.Inside, s.Remote); err != nil {
				t.Fatal(err)
			}
		}
	}
	during := flows(210, 60)
	if l1, l2, bad := count(during); l1 != 60 {
		t.Errorf("link 2 down, new connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	moved := flows(10, 200)
	if l1, l2, bad := count(moved); l1 != 200 {
		t.Errorf("link 2 down, existing connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}

	// 3. Link 2 recovers: nothing pinned moves (the connections opened during the outage stay
	// on link 1 with link 1's address); new connections use both links again.
	setLinks(true, true)
	if l1, l2, bad := count(flows(210, 60)); l1 != 60 {
		t.Errorf("after recovery, connections opened during the outage: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	if l1, l2, bad := count(flows(270, 100)); bad > 0 || l2 == 0 {
		t.Errorf("after recovery, new connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}

	// 4. A port forward on link 2, from a remote client: the replies leave by link 2 (h2 has no
	// route to the client, so a reply by link 1 is lost).
	sh(`ip -n h4 route replace 100.64.2.1/32 dev veth-cp src 203.0.113.9`)
	for i := range 12 {
		got := probe("h4", "tcp", "100.64.2.1:8080", "1500", port(370+i))
		if !strings.HasPrefix(got, "ok from 203.0.113.9:") {
			t.Errorf("port forward on link 2, connection %d: %q", i, got)
		}
	}

	// 5. Policy routes: source ports 400-419 go by link 2, else by another link; 420-439 by
	// link 2 only.
	udp := func(first int) acl.ACLRule {
		return acl.ACLRule{IsPermit: acl.ACL_ACTION_API_PERMIT, Proto: ip_types.IP_API_PROTO_UDP,
			SrcPrefix: toPrefix(netip.MustParsePrefix("0.0.0.0/0")), DstPrefix: toPrefix(netip.MustParsePrefix("0.0.0.0/0")),
			SrcportOrIcmptypeFirst: uint16(base + first), SrcportOrIcmptypeLast: uint16(base + first + 19),
			DstportOrIcmpcodeFirst: 0, DstportOrIcmpcodeLast: 65535}
	}
	aclc := aclapi.NewServiceClient(vpp.conn)
	rep, err := aclc.ACLAddReplace(ctx, &aclapi.ACLAddReplace{ACLIndex: ^uint32(0), Tag: "test-wan-routes", Count: 2, R: []acl.ACLRule{udp(400), udp(420)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = gc.GdpiWanRouteSet(context.Background(), &gdpi.GdpiWanRouteSet{ACLIndex: ^uint32(0)})
		_, _ = aclc.ACLDel(context.Background(), &aclapi.ACLDel{ACLIndex: rep.ACLIndex})
	})
	routes := []gdpi.GdpiWanRoute{{TableID: 1002}, {TableID: 1002, NoFallback: true}}
	if _, err := gc.GdpiWanRouteSet(ctx, &gdpi.GdpiWanRouteSet{ACLIndex: rep.ACLIndex, NEntries: 2, Routes: routes}); err != nil {
		t.Fatal(err)
	}
	if got, err := gc.GdpiWanRouteGet(ctx, &gdpi.GdpiWanRouteGet{}); err != nil || got.ACLIndex != rep.ACLIndex || !slices.Equal(got.Routes, routes) {
		t.Errorf("route readback: %+v %v", got, err)
	}
	if l1, l2, bad := count(flows(400, 10)); l2 != 10 {
		t.Errorf("policy route to link 2: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	if l1, l2, bad := count(flows(420, 10)); l2 != 10 {
		t.Errorf("policy route to link 2 only: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	setLinks(true, false)
	if l1, l2, bad := count(flows(410, 10)); l1 != 10 {
		t.Errorf("policy route, link 2 down: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	if l1, l2, bad := count(flows(430, 10)); bad != 10 {
		t.Errorf("policy route without fallback, link 2 down: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	out, _ := exec.Command("docker", "exec", ctr, "vppctl", "show", "gdpi", "wan").CombinedOutput()
	if m := regexp.MustCompile(`no fallback\) (\d+)`).FindSubmatch(out); m == nil || string(m[1]) == "0" {
		t.Errorf("no packet counted as dropped for a link that is down:\n%s", out)
	}
	t.Logf("%s", out)
}

// dropTable deletes a table and its routes. VPP's table delete only drops the API's lock:
// routes left in the table outlive it and shadow the routes of the next table that reuses
// its FIB index.
func dropTable(ctx context.Context, ipc ip.RPCService, id uint32) {
	_, _ = ipc.IPTableFlush(ctx, &ip.IPTableFlush{Table: ip.IPTable{TableID: id}})
	_, _ = ipc.IPTableAddDel(ctx, &ip.IPTableAddDel{Table: ip.IPTable{TableID: id}})
}
