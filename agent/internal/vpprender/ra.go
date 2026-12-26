package vpprender

import (
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// compileRA lists the router advertisements (ADR-0074) of the interfaces that are up and have
// their linux-cp device: the advertisements leave from it. The prefixes default to the
// interface's IPv6 prefixes; the DNS server to the interface's first IPv6 address when the
// resolver listens on the interface. Validation has checked the rest.
func compileRA(cfg *appconfig.Config, st *State) {
	resolver := map[string]bool{}
	if r := cfg.Network.DNS.Resolver; r != nil {
		for _, n := range r.ListenInterfaces {
			resolver[n] = true
		}
	}
	dhcp6On := map[string]bool{}
	if s := cfg.Network.DHCP.Server6; s != nil {
		for _, sn := range s.Subnets {
			dhcp6On[sn.Interface] = true
		}
	}
	// A DHCPv6 relay interface reaches a server too (ADR-0133 addendum 2026-12-26). The relay
	// compiles after this, so the configuration decides.
	if dhcp6Relayed(cfg) {
		for _, n := range cfg.Network.DHCP.Relay.Interfaces {
			dhcp6On[n] = true
		}
	}
	for _, ra := range cfg.Network.RouterAdverts {
		i, ok := st.Interfaces[ra.Interface]
		if !ok || !i.LCP || !i.Up || st.Down[ra.Interface] {
			continue
		}
		var own []netip.Prefix
		for _, a := range i.Addresses {
			if a.Addr().Is6() && !a.Addr().IsLinkLocalUnicast() {
				own = append(own, a)
			}
		}
		// The DNS default is a static address the resolver listens on; a delegated address is
		// not one (ADR-0079 §5).
		static := len(own) > 0
		// A delegated interface advertises its delegated prefix once VPP holds it; renumbering
		// changes it here and the old prefix is withdrawn (radv).
		own = append(own, st.V6Dynamic[ra.Interface]...)
		if len(own) == 0 {
			continue
		}
		it := radv.Interface{Dev: ra.Interface, Domains: slices.Clone(ra.SearchDomains), Preference: string(ra.Priority), Interval: ra.Interval.Std()}
		if i.MTU != 0 && i.MTU != 1500 {
			it.MTU = i.MTU
		}
		slaac := ra.Mode != appconfig.RARouterOnly && ra.Mode != appconfig.RADHCPv6
		// Managed modes send clients to the DHCPv6 server for addresses; a DHCPv6 subnet on the
		// interface also answers stateless requests (DNS, domains): O flag (ADR-0078).
		it.Managed = ra.Mode == appconfig.RADHCPv6 || ra.Mode == appconfig.RAAssisted
		it.OtherConfig = dhcp6On[ra.Interface]
		add := func(p netip.Prefix) {
			p = p.Masked()
			if !slices.ContainsFunc(it.Prefixes, func(x radv.Prefix) bool { return x.Prefix == p }) {
				it.Prefixes = append(it.Prefixes, radv.Prefix{Prefix: p, Autonomous: slaac && p.Bits() == 64})
			}
		}
		if len(ra.Prefixes) == 0 {
			for _, a := range own {
				add(a)
			}
		}
		for _, s := range ra.Prefixes {
			if p, err := netip.ParsePrefix(s); err == nil {
				add(p)
			}
		}
		for _, s := range ra.DNS {
			if a, err := netip.ParseAddr(s); err == nil {
				it.DNS = append(it.DNS, a)
			}
		}
		if len(ra.DNS) == 0 && resolver[ra.Interface] && static {
			it.DNS = []netip.Addr{own[0].Addr()}
		}
		if it.Interval == 0 {
			it.Interval = appconfig.RAIntervalDefault
		}
		st.RA = append(st.RA, it)
	}
}
