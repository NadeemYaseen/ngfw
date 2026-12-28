package vpprender

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// wanConfig: eth2 (static, gateway 192.0.2.254) and eth3 (DHCP) are the links of zone wan,
// weights 3:1; masquerade toward wan; a policy route sends the admins by eth3.
func wanConfig() *appconfig.Config {
	cfg := natConfig()
	n := &cfg.Network
	n.Interfaces = append(n.Interfaces, appconfig.Interface{Name: "eth3", IPConfig: appconfig.IPConfig{DHCPClient: true}})
	n.StaticRoutes = n.StaticRoutes[1:] // the links route the Internet
	n.MultiWAN.Links = []appconfig.WANLink{
		{Name: "fiber", Interface: "eth2", Gateway: "192.0.2.254", Weight: 3},
		{Name: "cable", Interface: "eth3"},
	}
	cfg.Policy.Zones[2].Interfaces = []string{"eth2", "eth3"}
	cfg.Policy.NATRules = cfg.Policy.NATRules[:1] // masquerade; port forwards need static addresses
	cfg.Policy.WANRules = []policy.WANRule{
		{ID: "w1", Name: "admins by cable", Enabled: true, Src: []string{"admins"}, Link: "cable", Fallback: policy.WANFallbackNone},
		{ID: "w2", Name: "off", Enabled: false, Link: "fiber"},
	}
	return cfg
}

var wanPorts = map[string]Port{"eth1": {}, "eth2": {}, "eth3": {}}

// wanApply compiles, lowers against the fake's state and applies until converged, as reconcile
// does.
func wanApply(t *testing.T, fake *FakeDataplane, cfg *appconfig.Config) (*State, []Op) {
	t.Helper()
	var all []Op
	for range 3 {
		want, probs := Compile(cfg, wanPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerWAN(want, cur)
		ops := Diff(cur, want)
		if len(ops) == 0 {
			return want, all
		}
		for _, op := range ops {
			if err := fake.Exec(t.Context(), op); err != nil {
				t.Fatalf("%s: %v\n%s", op, err, plan(ops))
			}
		}
		all = append(all, ops...)
	}
	cur, _ := fake.Dump(t.Context())
	want, _ := Compile(cfg, wanPorts)
	lowerWAN(want, cur)
	t.Fatalf("not converged:\n%s", plan(Diff(cur, want)))
	return nil, nil
}

func TestWANTables(t *testing.T) {
	links := []appconfig.WANLink{{Name: "fiber"}, {Name: "cable"}, {Name: "lte"}}
	a := wanTables(links)
	b := wanTables([]appconfig.WANLink{links[2], links[0]}) // reordered, one gone
	if a["fiber"] != b["fiber"] || a["lte"] != b["lte"] {
		t.Fatalf("a link's table moved: %v %v", a, b)
	}
	seen := map[uint32]bool{}
	for _, id := range a {
		if id < WANTableBase || id > WANTableBase+0xffff || seen[id] {
			t.Fatalf("tables %v", a)
		}
		seen[id] = true
	}
}

func TestWANReconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2", "eth3")
	cfg := wanConfig()
	tables := wanTables(cfg.Network.MultiWAN.Links)
	fiber, cable := tables["fiber"], tables["cable"]
	def := netip.MustParsePrefix("0.0.0.0/0")

	// The Internet is in the links' zone: the LAN's allow rule to wan reaches it (the links
	// replace the static default route the zone was learned from).
	compiled, _ := Compile(cfg, wanPorts)
	if !slices.ContainsFunc(compiled.ACLs[inTag("eth1")], func(r ACLRule) bool {
		return r.Action == ACLReflect && r.Dst.Contains(netip.MustParseAddr("198.51.100.1"))
	}) {
		t.Fatalf("lan to wan does not reach the Internet:\n%v", compiled.ACLs[inTag("eth1")])
	}

	// Before the DHCP lease: the cable link is down and has no routes; the fiber link carries.
	want, _ := wanApply(t, fake, cfg)
	if l := want.WAN.Links[cable]; l.Up || l.Interface != "eth3" {
		t.Fatalf("cable without a lease: %+v", l)
	}
	st, _ := fake.Dump(t.Context())
	if l := st.WAN.Links[fiber]; !l.Up || l.Weight != 3 || l.Tier != 1 || l.Interface != "eth2" {
		t.Fatalf("fiber: %+v", l)
	}
	for k := range st.Routes {
		if k.Table == cable {
			t.Fatalf("route in the table of a link without gateway: %+v", k)
		}
	}

	// The kernel side and the monitor's view: only the fiber link has an address and a gateway.
	if hr, rules := wanHostRoutes(want); len(hr) != 1 || hr[0].Table != fiber || hr[0].Dev != "eth2" || hr[0].Gateway.String() != "192.0.2.254" ||
		len(rules) != 1 || rules[0] != (hostroute.Rule{Src: netip.MustParseAddr("192.0.2.1"), Table: fiber}) {
		t.Fatalf("host routes before the lease: %v %v", hr, rules)
	}
	if ws := wanInfos(want, true); len(ws) != 2 || ws[0].Name != "cable" || ws[0].Source.IsValid() || ws[1].Weight != 3 || ws[1].Source.String() != "192.0.2.1" {
		t.Fatalf("links before the lease: %+v", ws)
	}

	// The lease comes: the cable link gets its routes, its address joins the NAT pool, and is up.
	lease(fake)
	want, _ = wanApply(t, fake, cfg)
	if hr, rules := wanHostRoutes(want); len(hr) != 2 || len(rules) != 2 || !slices.Contains(rules, hostroute.Rule{Src: netip.MustParseAddr("100.64.2.7"), Table: cable}) {
		t.Fatalf("host routes after the lease: %v %v", hr, rules)
	}
	st, _ = fake.Dump(t.Context())
	routes := map[RouteKey]Route{}
	for k, r := range st.Routes {
		if k.Prefix == def {
			routes[k] = r
		}
	}
	expect := map[RouteKey]Route{}
	for _, r := range []Route{
		{RouteKey: RouteKey{Table: fiber, Prefix: def, NextHop: netip.MustParseAddr("192.0.2.254"), ViaMain: true}, Preference: 1, Weight: 1},
		{RouteKey: RouteKey{Table: cable, Prefix: def, NextHop: netip.MustParseAddr("100.64.2.1"), ViaMain: true}, Preference: 1, Weight: 1},
		{RouteKey: RouteKey{Prefix: def, NextHop: netip.MustParseAddr("192.0.2.254")}, Preference: 1, Weight: 3},
		{RouteKey: RouteKey{Prefix: def, NextHop: netip.MustParseAddr("100.64.2.1")}, Preference: 1, Weight: 1},
	} {
		expect[r.RouteKey] = r
	}
	if fmt.Sprint(routes) != fmt.Sprint(expect) {
		t.Fatalf("default routes:\n got %v\nwant %v", routes, expect)
	}
	_, hasFiber := st.Tables[fiber]
	_, hasCable := st.Tables[cable]
	if !st.WAN.Links[cable].Up || !hasFiber || !hasCable {
		t.Fatalf("links: %+v tables %v", st.WAN.Links, st.Tables)
	}
	pool := sortedAddrs(st.NAT.Pool)
	if fmt.Sprint(pool) != "[100.64.2.7 192.0.2.1]" || len(st.NAT.IfAddrs) != 0 {
		t.Fatalf("masquerade by each link's address: pool %v if-addrs %v", pool, st.NAT.IfAddrs)
	}
	if m := want.WAN.Meta[cable]; m.Name != "cable" || m.Gateway != netip.MustParseAddr("100.64.2.1") || !slices.Equal(m.Rules, []string{"w1"}) {
		t.Fatalf("cable meta: %+v", m)
	}
	// The policy route: one ACL entry per admins prefix, to the cable link, no fallback.
	if st.WAN.RouteACL != wanRouteTag || len(st.WAN.Routes) != len(st.ACLs[wanRouteTag]) || len(st.WAN.Routes) == 0 {
		t.Fatalf("routes %+v acl %v", st.WAN, st.ACLs[wanRouteTag])
	}
	for _, r := range st.WAN.Routes {
		if r != (WANRoute{Table: cable, NoFallback: true}) {
			t.Fatalf("route %+v", r)
		}
	}
	// The namespace's kernel holds one route per metric: the heavier link's for tier 1 (the
	// DHCP lease's own route stays behind at metric 100).
	if d := defaults(HostRoutes(st), 1); len(d) != 1 || d[0].Gateway != netip.MustParseAddr("192.0.2.254") {
		t.Fatalf("one default route per tier: %v", HostRoutes(st))
	}

	// A backup tier: preference 2, its own namespace route.
	cfg.Network.MultiWAN.Links[1].Tier = 2
	wanApply(t, fake, cfg)
	st, _ = fake.Dump(t.Context())
	if r := st.Routes[RouteKey{Prefix: def, NextHop: netip.MustParseAddr("100.64.2.1")}]; r.Preference != 2 || st.WAN.Links[cable].Tier != 2 {
		t.Fatalf("tier 2: %+v %+v", r, st.WAN.Links[cable])
	}
	if d := defaults(HostRoutes(st), 2); len(d) != 1 || d[0].Gateway != netip.MustParseAddr("100.64.2.1") {
		t.Fatalf("namespace routes: %v", HostRoutes(st))
	}

	// Multi-WAN off: links, tables, routes and the route ACL go, in an order VPP accepts.
	cfg = natConfig()
	cfg.Network.Interfaces = append(cfg.Network.Interfaces, appconfig.Interface{Name: "eth3", IPConfig: appconfig.IPConfig{DHCPClient: true}})
	wanApply(t, fake, cfg)
	st, _ = fake.Dump(t.Context())
	_, hasFiber = st.Tables[fiber]
	_, hasCable = st.Tables[cable]
	if len(st.WAN.Links) != 0 || st.WAN.RouteACL != "" || hasFiber || hasCable || st.ACLs[wanRouteTag] != nil {
		t.Fatalf("after removal: %+v tables %v", st.WAN, st.Tables)
	}
	if fmt.Sprint(sortedKeys(st.NAT.IfAddrs)) != "[eth2]" {
		t.Fatalf("masquerade by the interface again: %v", st.NAT.IfAddrs)
	}
}

// Without gdpi multi-WAN the links share traffic by routes: no link tables, no gdpi state, the
// main table's paths still weighted.
func TestWANFallback(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2", "eth3")
	fake.Mutate(func(st *State) { st.NoWAN = true })
	cfg := wanConfig()
	cfg.Policy.WANRules = nil
	wanApply(t, fake, cfg)
	lease(fake)
	wanApply(t, fake, cfg)
	st, _ := fake.Dump(t.Context())
	tables := wanTables(cfg.Network.MultiWAN.Links)
	if _, ok := st.Tables[tables["fiber"]]; ok || len(st.WAN.Links) != 0 {
		t.Fatalf("fallback: tables %v wan %+v", st.Tables, st.WAN)
	}
	def := netip.MustParsePrefix("0.0.0.0/0")
	if r := st.Routes[RouteKey{Prefix: def, NextHop: netip.MustParseAddr("192.0.2.254")}]; r.Weight != 3 {
		t.Fatalf("weighted path: %+v", r)
	}
	if fmt.Sprint(sortedAddrs(st.NAT.Pool)) != "[100.64.2.7 192.0.2.1]" {
		t.Fatalf("pool %v", st.NAT.Pool)
	}
}

// lease gives eth3 a DHCP lease, as VPP's DHCP client does.
func lease(fake *FakeDataplane) {
	fake.Mutate(func(st *State) {
		i := st.Interfaces["eth3"]
		i.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.2.7/24")}
		st.Interfaces["eth3"] = i
		st.DHCPRouters["eth3"] = netip.MustParseAddr("100.64.2.1")
	})
}

// defaults are the IPv4 default routes of a metric.
func defaults(rs []hostroute.Route, metric int) []hostroute.Route {
	var out []hostroute.Route
	for _, r := range rs {
		if r.Prefix.Bits() == 0 && r.Prefix.Addr().Is4() && r.Metric == metric {
			out = append(out, r)
		}
	}
	return out
}

func sortedAddrs(m map[netip.Addr]bool) []netip.Addr {
	var out []netip.Addr
	for a := range m {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// TestWANIPv6 checks IPv6 multi-WAN (ADR-0171): the LANs are numbered from fiber's prefix;
// cable's connections are translated into its own. Fiber has a configured global gateway,
// cable learns its router from router advertisements.
func TestWANIPv6(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2", "eth3")
	cfg := wanConfig()
	n := &cfg.Network
	n.MultiWAN.IPv6Prefix = "2001:db8:a::/48"
	n.MultiWAN.Links[0].IPv6Prefix, n.MultiWAN.Links[0].IPv6Gateway = "2001:db8:a::/48", "2001:db8:1::2"
	n.MultiWAN.Links[1].IPv6Prefix = "2001:db8:b::/48"
	for k := range n.Interfaces {
		switch n.Interfaces[k].Name {
		case "eth2":
			n.Interfaces[k].Addresses = append(n.Interfaces[k].Addresses, "2001:db8:1::1/64")
		case "eth3":
			n.Interfaces[k].IPv6Client = &appconfig.IPv6Client{}
		}
	}
	cfg.Policy.WANRules = append(cfg.Policy.WANRules, policy.WANRule{ID: "w3", Name: "v6 to cable", Enabled: true, Dst: []string{"v6-site"}, Link: "cable"})
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "v6-site", Type: policy.AddressPrefix, Values: []string{"2001:db8:ff::/64"}})
	tables := wanTables(n.MultiWAN.Links)
	fiber, cable := tables["fiber"], tables["cable"]
	def6 := netip.MustParsePrefix("::/0")

	// The IPv6 Internet is in the links' zone: the LAN's allow rule to wan reaches it.
	compiled, _ := Compile(cfg, wanPorts)
	if !slices.ContainsFunc(compiled.ACLs[inTag("eth1")], func(r ACLRule) bool {
		return r.Action == ACLReflect && r.Dst.Contains(netip.MustParseAddr("2001:db8:ff::1"))
	}) {
		t.Fatalf("lan to wan does not reach the IPv6 Internet:\n%v", compiled.ACLs[inTag("eth1")])
	}

	// Before cable's router advertisement: fiber carries IPv6, cable does not (no gateway),
	// and nothing is translated yet.
	wanApply(t, fake, cfg)
	lease(fake)
	wanApply(t, fake, cfg)
	st, _ := fake.Dump(t.Context())
	if !st.WAN.Links[fiber].Up6 || st.WAN.Links[cable].Up6 || len(st.NPT) != 0 {
		t.Fatalf("before the RA: fiber %+v cable %+v npt %v", st.WAN.Links[fiber], st.WAN.Links[cable], st.NPT)
	}

	// The advertisement comes: cable gets its IPv6 default route on its interface (a
	// link-local router), its path of the main table's, and the NPTv6 binding.
	ra := netip.MustParseAddr("fe80::9")
	fake.Mutate(func(st *State) { st.RARouters["eth3"] = ra })
	want, _ := wanApply(t, fake, cfg)
	st, _ = fake.Dump(t.Context())
	if !st.WAN.Links[fiber].Up6 || !st.WAN.Links[cable].Up6 {
		t.Fatalf("after the RA: fiber %+v cable %+v", st.WAN.Links[fiber], st.WAN.Links[cable])
	}
	routes := map[RouteKey]Route{}
	for k, r := range st.Routes {
		if k.Prefix == def6 {
			routes[k] = r
		}
	}
	expect := map[RouteKey]Route{}
	for _, r := range []Route{
		{RouteKey: RouteKey{Table: fiber, Prefix: def6, NextHop: netip.MustParseAddr("2001:db8:1::2"), ViaMain: true}, Preference: 1, Weight: 1},
		{RouteKey: RouteKey{Table: cable, Prefix: def6, NextHop: ra, Interface: "eth3", ViaMain: true}, Preference: 1, Weight: 1},
		{RouteKey: RouteKey{Prefix: def6, NextHop: netip.MustParseAddr("2001:db8:1::2")}, Preference: 1, Weight: 3},
		{RouteKey: RouteKey{Prefix: def6, NextHop: ra, Interface: "eth3"}, Preference: 1, Weight: 1},
	} {
		expect[r.RouteKey] = r
	}
	if !maps.Equal(routes, expect) {
		t.Fatalf("IPv6 default routes:\n got %v\nwant %v", routes, expect)
	}
	if b := st.NPT["eth3"]; len(st.NPT) != 1 || b.Internal.String() != "2001:db8:a::/48" || b.External.String() != "2001:db8:b::/48" {
		t.Fatalf("npt66: %v", st.NPT)
	}
	// The IPv6 policy route pins to cable.
	if !slices.ContainsFunc(st.ACLs[wanRouteTag], func(r ACLRule) bool { return r.Dst.String() == "2001:db8:ff::/64" }) {
		t.Fatalf("policy routes: %v", st.ACLs[wanRouteTag])
	}
	ws := wanInfos(want, true)
	if ws[0].Name != "cable" || !ws[0].IPv6 || !ws[0].Translated || ws[0].Gateway6 != ra || ws[1].Translated || !ws[1].IPv6 {
		t.Fatalf("links: %+v", ws)
	}

	// A VPP without npt66: cable does not carry IPv6; fiber, which needs no translation, does.
	nonpt := NewFakeDataplane("eth1", "eth2", "eth3")
	nonpt.Mutate(func(st *State) { st.NoNPT = true })
	wanApply(t, nonpt, cfg)
	lease(nonpt)
	nonpt.Mutate(func(st *State) { st.RARouters["eth3"] = ra })
	want, _ = wanApply(t, nonpt, cfg)
	st, _ = nonpt.Dump(t.Context())
	if !st.WAN.Links[fiber].Up6 || st.WAN.Links[cable].Up6 || len(st.NPT) != 0 {
		t.Fatalf("without npt66: fiber %+v cable %+v npt %v", st.WAN.Links[fiber], st.WAN.Links[cable], st.NPT)
	}
	if ws := wanInfos(want, true); !ws[0].NoNPT || ws[0].IPv6 {
		t.Fatalf("without npt66: %+v", ws[0])
	}

	// IPv6 multi-WAN off again: the binding, the IPv6 routes and the IPv6 policy route go.
	n.MultiWAN.IPv6Prefix = ""
	wanApply(t, fake, cfg)
	st, _ = fake.Dump(t.Context())
	for k := range st.Routes {
		if k.Prefix == def6 {
			t.Fatalf("IPv6 route left: %+v", k)
		}
	}
	if len(st.NPT) != 0 || st.WAN.Links[fiber].Up6 || slices.ContainsFunc(st.ACLs[wanRouteTag], func(r ACLRule) bool { return r.Dst.Addr().Is6() }) {
		t.Fatalf("after turning IPv6 off: npt %v links %+v acl %v", st.NPT, st.WAN.Links, st.ACLs[wanRouteTag])
	}
}
