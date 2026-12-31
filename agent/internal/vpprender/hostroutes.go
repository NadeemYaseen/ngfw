package vpprender

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/agent/internal/hostroute"
)

// dhcpHostMetric places a DHCP lease's default route behind the static routes (preference 1+).
const dhcpHostMetric = 100

// HostRoutes are the kernel routes that mirror st's routes in the data-plane namespace, for the
// appliance's own traffic (DP-14, ADR-0026 addendum 2026-12-04): the agent's routes of table 0
// and the default route of each DHCP lease. A route out of an interface without a linux-cp pair
// has no host side and is left out.
func HostRoutes(st *State) []hostroute.Route {
	host := func(name string) bool {
		i, ok := st.Interfaces[name]
		return ok && i.LCP
	}
	var out []hostroute.Route
	// The kernel holds one route per prefix and metric: of the paths of a prefix that share a
	// preference (multi-WAN links of one tier, ADR-0073), the heaviest, then the lowest key.
	routes := slices.Collect(maps.Values(st.Routes))
	slices.SortFunc(routes, func(a, b Route) int {
		return cmp.Or(cmp.Compare(b.weight(), a.weight()), a.NextHop.Compare(b.NextHop), cmp.Compare(a.Interface, b.Interface))
	})
	type slot struct {
		prefix netip.Prefix
		metric int
	}
	taken := map[slot]bool{}
	for _, r := range routes {
		k := r.RouteKey
		if k.Table != 0 || (k.Interface != "" && !host(k.Interface)) {
			continue
		}
		m := max(1, int(r.Preference))
		if taken[slot{k.Prefix, m}] {
			continue
		}
		taken[slot{k.Prefix, m}] = true
		out = append(out, hostroute.Route{Prefix: k.Prefix, Gateway: k.NextHop, Dev: k.Interface, Blackhole: k.Blackhole, Metric: m})
	}
	for name, gw := range st.DHCPRouters {
		if i := st.Interfaces[name]; !host(name) || i.Table != 0 {
			continue
		}
		bits := 0
		def := netip.PrefixFrom(netip.IPv4Unspecified(), bits)
		if gw.Is6() {
			def = netip.PrefixFrom(netip.IPv6Unspecified(), bits)
		}
		out = append(out, hostroute.Route{Prefix: def, Gateway: gw, Dev: name, Metric: dhcpHostMetric})
	}
	return hostroute.Sort(out)
}

// wanHostRoutes are each multi-WAN link's kernel table and source rule (ADR-0073 §2): a default
// route by the link, in a table with the id of the link's VPP table, and a rule sending what
// the namespace sends from the link's address there. Health probes leave by their link this
// way, and so do the appliance's replies to connections that arrived on the link. linux-nl
// copies the route into the VPP table of that id, below the agent's own route (lcp-rt has the
// lower priority). Down links keep them, so the probes see the link recover.
func wanHostRoutes(st *State) ([]hostroute.Route, []hostroute.Rule) {
	var routes []hostroute.Route
	var rules []hostroute.Rule
	for _, w := range wanInfos(st, false) {
		i, ok := st.Interfaces[w.Interface]
		if !ok || !i.LCP || !w.Source.IsValid() || !w.Gateway.IsValid() {
			continue
		}
		r := hostroute.Route{Table: w.Table, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0), Gateway: w.Gateway, Dev: w.Interface, Metric: 1}
		if i.Kind == KindPPPoE {
			r.Gateway = netip.Addr{} // through the session
		}
		routes = append(routes, r)
		rules = append(rules, hostroute.Rule{Src: w.Source, Table: w.Table})
	}
	// OpenVPN's clients into VPP (ADR-0113 §3): tables and rules like the links'.
	tr, trules := tunHostRoutes(st)
	routes, rules = append(routes, tr...), append(rules, trules...)
	// The TLS inspection proxy's replies to its clients (ADR-0181 §3): from its address on the
	// TAP (where the redirect delivers), routed back through the TAP into VPP. gc-tls is no
	// linux-cp pair, so linux-cp does not mirror the route into VPP.
	if st.TLS.Tap {
		routes = append(routes, hostroute.Route{Table: TLSReplyTable, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0),
			Gateway: TLSVPPAddr.Addr(), Dev: TLSHostIf, Metric: 1})
		rules = append(rules, hostroute.Rule{Src: TLSHostAddr.Addr(), Table: TLSReplyTable})
		// IPv6 the same way (ADR-0181 addendum 2026-12-31).
		routes = append(routes, hostroute.Route{Table: TLSReplyTable, Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0),
			Gateway: TLSVPPAddr6.Addr(), Dev: TLSHostIf, Metric: 1})
		rules = append(rules, hostroute.Rule{Src: TLSHostAddr6.Addr(), Table: TLSReplyTable})
	}
	return routes, rules
}

// keptHostRoutes are the host routes of cur that want keeps: mirrored before VPP changes, so a
// route leaves the kernel before it leaves VPP (linux-cp copies kernel routes back into VPP).
func keptHostRoutes(cur, want *State) []hostroute.Route {
	w := want.Clone()
	w.DHCPRouters = cur.DHCPRouters // leases are VPP's, not configuration
	keep := HostRoutes(w)
	return slices.DeleteFunc(HostRoutes(cur), func(r hostroute.Route) bool {
		return !slices.Contains(keep, r)
	})
}
