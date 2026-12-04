package vpprender

import (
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
	for k, r := range st.Routes {
		if k.Table != 0 || (k.Interface != "" && !host(k.Interface)) {
			continue
		}
		out = append(out, hostroute.Route{Prefix: k.Prefix, Gateway: k.NextHop, Dev: k.Interface, Blackhole: k.Blackhole,
			Metric: max(1, int(r.Preference))})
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
