package vpprender

// Multi-WAN (DP-18, ADR-0073): the links' tables and routes, NAT by link, and gdpi's link table
// and policy routes. IPv6 (ADR-0171): each link with an IPv6 prefix and gateway gets an IPv6
// default route in its table, and the LANs' prefix is translated into its prefix (NPTv6).

import (
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// WANTableBase is the first table id of the links' tables ("GW" then a hash of the link's name).
// VRFs may not use the range (appconfig refuses it).
const WANTableBase = appconfig.WANTableBase

// wanRouteTag is the ACL of the policy routes.
const wanRouteTag = TagPrefix + "wan"

// WAN is gdpi's multi-WAN state (ADR-0073 §1).
type WAN struct {
	// Links are gdpi's links by their table id.
	Links map[uint32]WANLink
	// RouteACL is the tag of the policy routes' ACL ("" none); Routes the link of each of its
	// entries.
	RouteACL string
	Routes   []WANRoute
	// Meta is each link's name and configured gateway. Compile output, not read back.
	Meta map[uint32]WANMeta
	// Masquerade: a masquerade rule translates by the links' own addresses (compile output).
	Masquerade bool
}

// WANLink is one link as gdpi holds it.
type WANLink struct {
	Interface string
	Weight    uint16
	Tier      uint8
	// Up: healthy (ADR-0073 §2). Until the link has an address and a gateway, it is down.
	Up bool
	// Up6: it carries IPv6 (ADR-0171): its table has an IPv6 default route, and the LANs'
	// prefix is its own or translated into it.
	Up6 bool
}

// NPTBinding is an NPTv6 binding (ADR-0171): on its interface, sources in Internal leave as
// External and destinations in External come in as Internal. The lengths are equal.
type NPTBinding struct {
	Internal, External netip.Prefix
}

// WANRoute is the link of one entry of the policy routes' ACL.
type WANRoute struct {
	Table      uint32 // NoTable: the entry pins nothing
	NoFallback bool
}

// WANMeta is what compile knows of a link beyond gdpi's view.
type WANMeta struct {
	Name      string
	Interface string
	// Gateway is the configured gateway; lowerWAN fills in a DHCP lease's router or a PPPoE
	// peer.
	Gateway netip.Addr
	// Source is the link's IPv4 address (lowerWAN: configured or leased; invalid: none yet).
	Source netip.Addr
	// Gateway6 is the configured IPv6 gateway; lowerWAN fills in the router of the link's
	// router advertisements. Prefix6 is the prefix the ISP routes to the link, Internal6 the
	// LANs' (network.multi_wan.ipv6_prefix): both invalid without IPv6 multi-WAN.
	Gateway6, Source6  netip.Addr
	Prefix6, Internal6 netip.Prefix
	// NoNPT: the link would carry IPv6 translated, but VPP has no npt66 (lowerWAN6).
	NoNPT   bool
	Monitor appconfig.WANMonitor
	Weight  int
	Tier    int
	// Rules are the policy routes (wan_rules IDs) that send connections to the link.
	Rules []string
}

// NoTable marks a policy route entry with no link.
const NoTable = ^uint32(0)

func newWAN() WAN {
	return WAN{Links: map[uint32]WANLink{}, Meta: map[uint32]WANMeta{}}
}

func (w WAN) clone() WAN {
	c := WAN{Links: maps.Clone(w.Links), RouteACL: w.RouteACL, Routes: slices.Clone(w.Routes), Meta: make(map[uint32]WANMeta, len(w.Meta)), Masquerade: w.Masquerade}
	for k, m := range w.Meta {
		m.Rules = slices.Clone(m.Rules)
		m.Monitor.Targets = slices.Clone(m.Monitor.Targets)
		c.Meta[k] = m
	}
	if c.Links == nil {
		c.Links = map[uint32]WANLink{}
	}
	return c
}

// wanTables gives each link a table: WANTableBase plus a hash of its name, probing on a
// collision in configuration order. A link keeps its table, so its pinned connections, while
// other links come and go or move in the list.
func wanTables(links []appconfig.WANLink) map[string]uint32 {
	out := map[string]uint32{}
	used := map[uint32]bool{}
	for _, l := range links {
		h := fnv.New32a()
		_, _ = h.Write([]byte(l.Name))
		off := h.Sum32() & 0xffff
		for used[WANTableBase+off] {
			off = (off + 1) & 0xffff
		}
		used[WANTableBase+off] = true
		out[l.Name] = WANTableBase + off
	}
	return out
}

// compileWAN compiles network.multi_wan's links: a table per link, gdpi's link table and the
// link's metadata. Routes, NAT and health need VPP's view (DHCP leases): lowerWAN completes them.
func compileWAN(cfg *appconfig.Config, st *State, health func(link string) bool) {
	tables := wanTables(cfg.Network.MultiWAN.Links)
	for _, l := range cfg.Network.MultiWAN.Links {
		if l.Disabled {
			continue
		}
		t := tables[l.Name]
		st.Tables[t] = "wan-" + l.Name
		st.WAN.Links[t] = WANLink{Interface: l.Interface, Weight: uint16(l.LinkWeight()), Tier: uint8(l.LinkTier()), Up: health == nil || health(l.Name)}
		m := WANMeta{Name: l.Name, Interface: l.Interface, Monitor: l.Monitor, Weight: l.LinkWeight(), Tier: l.LinkTier()}
		if gw, err := netip.ParseAddr(l.Gateway); err == nil {
			m.Gateway = gw
		}
		if lan6, err := netip.ParsePrefix(cfg.Network.MultiWAN.IPv6Prefix); err == nil {
			if p, err := netip.ParsePrefix(l.IPv6Prefix); err == nil && p.Bits() == lan6.Bits() {
				m.Prefix6, m.Internal6 = p.Masked(), lan6.Masked()
				if gw, err := netip.ParseAddr(l.IPv6Gateway); err == nil {
					m.Gateway6 = gw
				}
			}
		}
		st.WAN.Meta[t] = m
	}
}

// compileWANNAT: masquerade (stage 1: one rule, by one interface of its egress zone) means each
// link's own address on the links of that zone; lowerWAN adds the addresses, which may come
// from DHCP. After compileNAT.
func compileWANNAT(st *State) {
	if len(st.NAT.IfAddrs) == 0 {
		return
	}
	for _, l := range st.WAN.Links {
		if st.NAT.Outputs[l.Interface] {
			delete(st.NAT.IfAddrs, l.Interface)
			st.WAN.Masquerade = true
		}
	}
}

// compileWANRules compiles the policy routes (policy.wan_rules) into one ACL: each entry pins
// the connections it matches to its rule's link.
func (c *fwCompiler) compileWANRules(cfg *appconfig.Config) {
	tables := wanTables(cfg.Network.MultiWAN.Links)
	disabled := map[string]bool{}
	for _, l := range cfg.Network.MultiWAN.Links {
		disabled[l.Name] = l.Disabled
	}
	// TLS inspection's entries first (ADR-0181 §3): the proxy's own connections and the
	// excluded clients are never sent to it, whatever the operator's routes say.
	rules, routes := tlsRouteRules(c.st)
	for k := range c.pol.WANRules {
		r := &c.pol.WANRules[k]
		t, ok := tables[r.Link]
		if !r.Enabled || !ok {
			continue
		}
		path := fmt.Sprintf("/policy/wan_rules/%d", k)
		if disabled[r.Link] {
			c.probs = append(c.probs, warning(path+"/link", "dataplane.wan_link_disabled",
				"policy route %q: link %q is disabled; its connections use the other links", r.Name, r.Link))
		}
		src, dst := c.addresses(r.Src), c.addresses(r.Dst)
		if len(r.Users) > 0 {
			src = intersect(src, c.userPrefixes(r.Users))
			if len(src) == 0 {
				continue // nobody of the rule's users is logged in
			}
		}
		// IPv6 is pinned with the LANs' prefix configured (ADR-0171), else it follows the main
		// table (ADR-0073 §5).
		if cfg.Network.MultiWAN.IPv6Prefix == "" {
			src = slices.DeleteFunc(src, func(p netip.Prefix) bool { return !p.Addr().Is4() })
			dst = slices.DeleteFunc(dst, func(p netip.Prefix) bool { return !p.Addr().Is4() })
		}
		n := len(rules)
		rules = emit(rules, ACLPermit, src, dst, c.services(r.Services))
		for range len(rules) - n {
			routes = append(routes, WANRoute{Table: t, NoFallback: r.Fallback == policy.WANFallbackNone})
		}
		if len(rules) > n {
			m := c.st.WAN.Meta[t]
			m.Rules = append(m.Rules, r.ID)
			c.st.WAN.Meta[t] = m
		}
	}
	if len(rules) == 0 {
		return
	}
	c.st.ACLs[wanRouteTag] = rules
	c.st.WAN.RouteACL, c.st.WAN.Routes = wanRouteTag, routes
}

// lowerWAN completes the links with VPP's view and reports whether gdpi cannot pin them (VPP
// without gdpi or without multi-WAN, or DPI off): the links then fall back to FIB routes,
// weights as path weights and tiers as preferences (ADR-0073 §1). For each link:
//   - its gateway: configured, else the DHCP lease's router, else the PPPoE peer;
//   - its table's default route, via the gateway resolved in the main table (a PPPoE link:
//     through the session);
//   - its path of the main table's default route, so Internet traffic is recognised and still
//     flows without gdpi;
//   - masquerade by its own address: a masquerade rule toward the links' zone translates by
//     each link's address, as plain pool addresses bound to the main table, which nat44-ed
//     prefers on their own interface (an interface address in the pool is bound to no table,
//     and the egress interface does not choose it).
//
// A link without an address or a gateway is down. IPv6 (ADR-0171) is lowered by lowerWAN6.
func lowerWAN(want, cur *State) (fallback bool) {
	if len(want.WAN.Links) == 0 {
		want.WAN = newWAN()
		return false
	}
	def := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	for t, l := range want.WAN.Links {
		if t == TLSTable {
			continue // the TLS proxy's link: its route is compiled with it (tlsproxy.go)
		}
		m := want.WAN.Meta[t]
		i, ok := want.Interfaces[l.Interface]
		addrs := i.Addresses
		if i.DHCP {
			addrs = cur.Interfaces[l.Interface].Addresses
		}
		var v4 []netip.Addr
		for _, a := range addrs {
			if a.Addr().Is4() {
				v4 = append(v4, a.Addr())
			}
		}
		gw := m.Gateway
		ppp := ok && i.Kind == KindPPPoE
		switch {
		case ppp:
			gw = i.Peer
		case !gw.IsValid():
			gw = cur.DHCPRouters[l.Interface]
		}
		m.Gateway, m.Source = gw, netip.Addr{}
		if len(v4) > 0 {
			m.Source = v4[0]
		}
		want.WAN.Meta[t] = m
		if !ok || !gw.IsValid() || len(v4) == 0 {
			l.Up = false
			want.WAN.Links[t] = l
			continue
		}
		link := RouteKey{Table: t, Prefix: def, NextHop: gw, ViaMain: true}
		main := RouteKey{Prefix: def, NextHop: gw}
		if ppp {
			link = RouteKey{Table: t, Prefix: def, Interface: l.Interface}
			main.Interface = l.Interface
		}
		want.Routes[link] = Route{RouteKey: link, Preference: 1, Weight: 1}
		if l.Up {
			// The PPPoE session's own default route (pppoe.go) is the same path: this one sets
			// its tier and weight.
			want.Routes[main] = Route{RouteKey: main, Preference: l.Tier, Weight: uint8(min(l.Weight, 255))}
		}
		if want.WAN.Masquerade && want.NAT.Outputs[l.Interface] {
			for _, a := range v4 {
				want.NAT.Pool[a] = true
			}
		}
	}
	for t := range want.WAN.Links {
		if t != TLSTable {
			lowerWAN6(want, cur, t)
		}
	}
	if cur.NoDPI || cur.NoWAN || len(want.DPI) == 0 {
		for t := range want.WAN.Links {
			delete(want.Tables, t)
			for k := range want.Routes {
				if k.Table == t {
					delete(want.Routes, k)
				}
			}
		}
		want.WAN.Links, want.WAN.RouteACL, want.WAN.Routes = map[uint32]WANLink{}, "", nil
		delete(want.ACLs, wanRouteTag)
		return true
	}
	return false
}

// lowerWAN6 completes link t's IPv6 (ADR-0171). A link carries IPv6 (Up6) when it has an IPv6
// prefix and gateway (configured, else its router advertisements' router) and the LANs' prefix
// is its own or can be translated into it (VPP has npt66). It then gets:
//   - its table's IPv6 default route via the gateway (a link-local one on the link's
//     interface), resolved in the main table;
//   - its path of the main table's IPv6 default route, with its tier and weight, so IPv6 to the
//     Internet is recognised (gdpi pins flows to the main table's default route) and still
//     flows without gdpi; the agent's source outranks router discovery's route;
//   - unless the LANs are numbered from its prefix, the NPTv6 binding of its interface.
func lowerWAN6(want, cur *State, t uint32) {
	l, m := want.WAN.Links[t], want.WAN.Meta[t]
	if !m.Prefix6.IsValid() {
		return
	}
	i, ok := want.Interfaces[l.Interface]
	gw := m.Gateway6
	if !gw.IsValid() {
		gw = cur.RARouters[l.Interface]
	}
	m.Gateway6, m.Source6 = gw, netip.Addr{}
	addrs := i.Addresses
	if i.DHCP || i.V6Auto || i.V6Address {
		addrs = append(slices.Clone(addrs), cur.V6Dynamic[l.Interface]...)
	}
	for _, a := range addrs {
		if a.Addr().Is6() && !a.Addr().IsLinkLocalUnicast() {
			m.Source6 = a.Addr()
			break
		}
	}
	translate := m.Prefix6 != m.Internal6
	m.NoNPT = translate && cur.NoNPT
	want.WAN.Meta[t] = m
	if !ok || !gw.IsValid() || m.NoNPT {
		return
	}
	def := netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	link := RouteKey{Table: t, Prefix: def, NextHop: gw, ViaMain: true}
	main := RouteKey{Prefix: def, NextHop: gw}
	if gw.IsLinkLocalUnicast() {
		// On the link's interface; VPP reports such a path in the main table (ViaMain).
		link.Interface, main.Interface = l.Interface, l.Interface
	}
	want.Routes[link] = Route{RouteKey: link, Preference: 1, Weight: 1}
	if l.Up {
		want.Routes[main] = Route{RouteKey: main, Preference: l.Tier, Weight: uint8(min(l.Weight, 255))}
	}
	if translate {
		want.NPT[l.Interface] = NPTBinding{Internal: m.Internal6, External: m.Prefix6}
	}
	l.Up6 = true
	want.WAN.Links[t] = l
}

// wanLinksEqual compares gdpi's link tables.
func wanLinksEqual(a, b map[uint32]WANLink) bool { return maps.Equal(a, b) }

// wanRoutesEqual compares the policy routes.
func wanRoutesEqual(a, b WAN) bool {
	return a.RouteACL == b.RouteACL && slices.Equal(a.Routes, b.Routes)
}

// WANInfo is one configured link as the renderer last applied it: what the health monitor
// probes and the API shows (ADR-0073 §2).
type WANInfo struct {
	Name      string
	Interface string
	Table     uint32
	// Source and Gateway are invalid while the link has no address or gateway (a DHCP link
	// before its lease); it is then down whatever its health.
	Source, Gateway netip.Addr
	// Source6 and Gateway6 are the link's IPv6 address and gateway, Prefix6 the prefix the LANs
	// leave by it as (ADR-0171); invalid without IPv6 multi-WAN.
	Source6, Gateway6 netip.Addr
	Prefix6           netip.Prefix
	// IPv6: the link carries IPv6; Translated: by NPTv6 (the LANs' prefix is another);
	// NoNPT: it would, but VPP has no npt66.
	IPv6, Translated, NoNPT bool
	Weight, Tier            int
	Monitor                 appconfig.WANMonitor
	// Rules are the policy routes to the link.
	Rules []string
	// Pinned: gdpi pins connections to the link; false: the FIB fallback (ADR-0073 §1).
	Pinned bool
}

// wanInfos lists st's links (after lowerWAN) by name.
func wanInfos(st *State, pinned bool) []WANInfo {
	out := make([]WANInfo, 0, len(st.WAN.Meta))
	for t, m := range st.WAN.Meta {
		out = append(out, WANInfo{Name: m.Name, Interface: m.Interface, Table: t, Source: m.Source, Gateway: m.Gateway,
			Source6: m.Source6, Gateway6: m.Gateway6, Prefix6: m.Prefix6, Translated: m.Prefix6 != m.Internal6,
			IPv6:   m.Prefix6.IsValid() && m.Gateway6.IsValid() && (m.Prefix6 == m.Internal6 || st.NPT[m.Interface] != NPTBinding{}),
			NoNPT:  m.NoNPT,
			Weight: m.Weight, Tier: m.Tier, Monitor: m.Monitor, Rules: slices.Clone(m.Rules), Pinned: pinned})
	}
	slices.SortFunc(out, func(a, b WANInfo) int { return strings.Compare(a.Name, b.Name) })
	return out
}
