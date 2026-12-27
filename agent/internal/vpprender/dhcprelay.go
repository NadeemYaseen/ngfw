package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// DHCPRelay is one server of VPP's DHCP relay (the dhcp plugin's proxy) in a table (ADR-0133;
// DHCPv6 ADR-0133 addendum 2026-12-26). VPP keeps one relay per table and family: it relays
// the requests received on any interface of the table, with Source as the relay address.
//   - DHCPv4: Source is giaddr; the receiving interface's address goes in the relay agent
//     information's link-selection sub-option (RFC 3527).
//   - DHCPv6: requests to ff02::1:2 go to the server in a Relay-forward (RFC 8415) from
//     Source, with the receiving interface's first global address as link-address and an
//     interface-id option, by which VPP sends the Relay-reply's message back.
//
// The family is the server's. The agent owns all of VPP's DHCP relays.
//
// VPP patch 0016 limits a family's relay to the interfaces named for it (DHCPRelayItf): a
// request on another interface goes to the host stack, where Kea can serve it (ADR-0166).
type DHCPRelay struct {
	Table          uint32
	Server, Source netip.Addr
}

func (r DHCPRelay) String() string {
	return fmt.Sprintf("table %d server %s source %s", r.Table, r.Server, r.Source)
}

// DHCPRelayItf is an interface VPP relays one family's requests on (patch 0016, ADR-0166).
type DHCPRelayItf struct {
	Interface string
	V6        bool
}

func (r DHCPRelayItf) String() string {
	if r.V6 {
		return r.Interface + " dhcpv6"
	}
	return r.Interface + " dhcpv4"
}

// compileDHCPRelay fills st.DHCPRelay from network.dhcp.relay (ENG-02, ADR-0133): one relay
// per table and family of the relay interfaces, its source the first relay interface's address
// of that family in that table (IPv6: a global one), and st.DHCPRelayItfs, the interfaces that
// relay each family (ADR-0166). After the interfaces.
func compileDHCPRelay(cfg *appconfig.Config, st *State) appconfig.Problems {
	r := cfg.Network.DHCP.Relay
	if r == nil {
		return nil
	}
	var probs appconfig.Problems
	const path = "/network/dhcp/relay"
	var servers4, servers6 []netip.Addr
	for _, s := range r.Servers {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue // the appliance validator reports it
		}
		if a.Unmap().Is4() {
			servers4 = append(servers4, a.Unmap())
		} else {
			servers6 = append(servers6, a)
		}
	}
	// The appliance's own DHCP servers serve the other interfaces (ADR-0166): an interface
	// either relays a family or is served for it.
	served4, served6 := map[string]bool{}, map[string]bool{}
	if s := cfg.Network.DHCP.Server; s != nil {
		for _, sn := range s.Subnets {
			served4[sn.Interface] = true
		}
	}
	if s := cfg.Network.DHCP.Server6; s != nil {
		for _, sn := range s.Subnets {
			served6[sn.Interface] = true
		}
	}
	if len(servers4) == 0 && len(servers6) == 0 {
		return probs
	}
	source4, source6 := map[uint32]netip.Addr{}, map[uint32]netip.Addr{}
	for k, n := range r.Interfaces {
		i, ok := st.Interfaces[n]
		p := fmt.Sprintf("%s/interfaces/%d", path, k)
		switch {
		case !ok && st.Down[n]:
			continue // a PPPoE interface without a session
		case !ok || i.l2():
			probs = append(probs, problem(p, "dataplane.unsupported", "DHCP relay on %s: not a routed data-plane interface", n))
			continue
		case i.DHCP && len(servers4) > 0:
			probs = append(probs, problem(p, "dataplane.unsupported", "DHCP relay on %s: the interface is a DHCP client itself", n))
			continue
		}
		var v4, v6 netip.Addr
		for _, a := range i.Addresses {
			switch x := a.Addr(); {
			case x.Is4() && !v4.IsValid():
				v4 = x
			case x.Is6() && x.IsGlobalUnicast() && !v6.IsValid():
				v6 = x
			}
		}
		// DHCPv6 needs a global address: VPP sends it as the Relay-forward's link-address, by which
		// the server picks the subnet. An interface missing one family relays the other.
		ok4, ok6 := len(servers4) > 0 && v4.IsValid(), len(servers6) > 0 && v6.IsValid()
		// A missing IPv4 address is an error when the interface relays nothing else; a missing
		// IPv6 one is a warning (configurations listing an IPv6 server committed before DHCPv6
		// was relayed).
		if len(servers4) > 0 && !ok4 {
			if !ok6 {
				probs = append(probs, problem(p, "dataplane.unsupported", "DHCP relay on %s: the interface has no IPv4 address", n))
				continue
			}
			probs = append(probs, warning(p, "dataplane.not_enforced", "DHCP relay on %s: DHCPv4 is not relayed, the interface has no IPv4 address", n))
		}
		if len(servers6) > 0 && !ok6 {
			probs = append(probs, warning(p, "dataplane.not_enforced", "DHCP relay on %s: DHCPv6 is not relayed, the interface has no global IPv6 address", n))
			if !ok4 {
				continue
			}
		}
		// A configuration committed before ADR-0166 could list a served interface (the relay was
		// then off): a warning, so it still applies.
		if ok4 && served4[n] {
			probs = append(probs, warning(p, "dataplane.dhcp_relay_with_server",
				"DHCP relay on %s: DHCPv4 is not relayed, the appliance's DHCPv4 server serves the interface", n))
			ok4 = false
		}
		if ok6 && served6[n] {
			probs = append(probs, warning(p, "dataplane.dhcp_relay_with_server",
				"DHCP relay on %s: DHCPv6 is not relayed, the appliance's DHCPv6 server serves the interface", n))
			ok6 = false
		}
		if !ok4 && !ok6 {
			continue
		}
		if !ok6 {
			v6 = netip.Addr{}
		}
		if !ok4 {
			v4 = netip.Addr{}
		}
		if _, ok := source4[i.Table]; !ok && v4.IsValid() {
			source4[i.Table] = v4
		}
		if _, ok := source6[i.Table]; !ok && v6.IsValid() {
			source6[i.Table] = v6
		}
		if st.DHCPRelayItfs == nil {
			st.DHCPRelayItfs = map[DHCPRelayItf]bool{}
		}
		if ok4 {
			st.DHCPRelayItfs[DHCPRelayItf{Interface: n}] = true
		}
		if ok6 {
			st.DHCPRelayItfs[DHCPRelayItf{Interface: n, V6: true}] = true
		}
	}
	add := func(servers []netip.Addr, source map[uint32]netip.Addr) {
		for _, a := range servers {
			for t, src := range source {
				if st.DHCPRelay == nil {
					st.DHCPRelay = map[DHCPRelay]bool{}
				}
				st.DHCPRelay[DHCPRelay{Table: t, Server: a, Source: src}] = true
			}
		}
	}
	if len(servers4) > 0 {
		add(servers4, source4)
	}
	if len(servers6) > 0 {
		add(servers6, source6)
	}
	return probs
}

// dhcp6Relayed reports whether the configuration relays DHCPv6: an IPv6 relay server.
func dhcp6Relayed(cfg *appconfig.Config) bool {
	r := cfg.Network.DHCP.Relay
	if r == nil {
		return false
	}
	for _, s := range r.Servers {
		if a, err := netip.ParseAddr(s); err == nil && !a.Unmap().Is4() {
			return true
		}
	}
	return false
}

// dhcpRelayDiff deletes the relay servers no longer wanted (dels) or adds the missing ones.
// A new source replaces every server of the table: VPP sets a table's source with its first
// server. The relay interfaces are named before the servers are added and unnamed after they
// are deleted, so no other interface relays meanwhile; an interface that is replaced (gone,
// recreate) is unnamed first and named again (VPP forgets a deleted interface's name).
func dhcpRelayDiff(cur, want *State, dels bool, gone func(string) bool, recreate map[string]bool, add func(Op)) {
	itfs := func(m map[DHCPRelayItf]bool) []DHCPRelayItf {
		out := make([]DHCPRelayItf, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		slices.SortFunc(out, func(a, b DHCPRelayItf) int {
			if c := strings.Compare(a.Interface, b.Interface); c != 0 {
				return c
			}
			if a.V6 == b.V6 {
				return 0
			}
			if a.V6 {
				return 1
			}
			return -1
		})
		return out
	}
	keys := func(m map[DHCPRelay]bool) []DHCPRelay {
		out := make([]DHCPRelay, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		slices.SortFunc(out, func(a, b DHCPRelay) int {
			if a.Table != b.Table {
				return int(a.Table) - int(b.Table)
			}
			if c := a.Source.Compare(b.Source); c != 0 {
				return c
			}
			return a.Server.Compare(b.Server)
		})
		return out
	}
	if dels {
		for _, r := range keys(cur.DHCPRelay) {
			if !want.DHCPRelay[r] {
				add(Op{Kind: OpDelDHCPRelay, DHCPRelay: r})
			}
		}
		for _, r := range itfs(cur.DHCPRelayItfs) {
			if !want.DHCPRelayItfs[r] || gone(r.Interface) {
				add(Op{Kind: OpDelDHCPRelayItf, DHCPRelayItf: r})
			}
		}
		return
	}
	for _, r := range itfs(want.DHCPRelayItfs) {
		if !cur.DHCPRelayItfs[r] || recreate[r.Interface] {
			add(Op{Kind: OpAddDHCPRelayItf, DHCPRelayItf: r})
		}
	}
	for _, r := range keys(want.DHCPRelay) {
		if !cur.DHCPRelay[r] {
			add(Op{Kind: OpAddDHCPRelay, DHCPRelay: r})
		}
	}
}
