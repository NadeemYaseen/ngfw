package vpprender

import (
	"fmt"
	"net/netip"
	"slices"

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
type DHCPRelay struct {
	Table          uint32
	Server, Source netip.Addr
}

func (r DHCPRelay) String() string {
	return fmt.Sprintf("table %d server %s source %s", r.Table, r.Server, r.Source)
}

// compileDHCPRelay fills st.DHCPRelay from network.dhcp.relay (ENG-02, ADR-0133): one relay
// per table and family of the relay interfaces, its source the first relay interface's address
// of that family in that table (IPv6: a global one). After the interfaces.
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
	// While VPP relays a family, it takes every request of that family addressed to the
	// appliance (UDP 67, or 547), in every table: the local server (Kea) would get none
	// (ADR-0133 §3).
	if cfg.Network.DHCP.Server != nil && len(servers4) > 0 {
		probs = append(probs, warning(path, "dataplane.dhcp_relay_with_server",
			"the DHCPv4 relay is not applied while the DHCPv4 server runs: VPP's relay takes every DHCP request to the appliance, so one of them must be off"))
		servers4 = nil
	}
	if cfg.Network.DHCP.Server6 != nil && len(servers6) > 0 {
		probs = append(probs, warning(path, "dataplane.dhcp_relay_with_server",
			"the DHCPv6 relay is not applied while the DHCPv6 server runs: VPP's relay takes every DHCPv6 request to the appliance, so one of them must be off"))
		servers6 = nil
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
		if st.DHCPRelayIfaces == nil {
			st.DHCPRelayIfaces = map[string]bool{}
		}
		st.DHCPRelayIfaces[n] = true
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

// dhcp6Relayed reports whether the configuration relays DHCPv6: an IPv6 relay server and no
// DHCPv6 server on the appliance.
func dhcp6Relayed(cfg *appconfig.Config) bool {
	r := cfg.Network.DHCP.Relay
	if r == nil || cfg.Network.DHCP.Server6 != nil {
		return false
	}
	for _, s := range r.Servers {
		if a, err := netip.ParseAddr(s); err == nil && !a.Unmap().Is4() {
			return true
		}
	}
	return false
}

// relayTables are the tables VPP relays DHCP in, by family (true: IPv6).
func (s *State) relayTables(v6 bool) map[uint32]bool {
	out := map[uint32]bool{}
	for r := range s.DHCPRelay {
		if r.Server.Is6() == v6 {
			out[r.Table] = true
		}
	}
	return out
}

// dhcp6AllAgents is All_DHCP_Relay_Agents_and_Servers (RFC 8415), where DHCPv6 clients send.
var dhcp6AllAgents = netip.MustParsePrefix("ff02::1:2/128")

// relayGuard keeps VPP's relay to the relay interfaces (ADR-0133 §2): VPP relays per table, so
// on the other interfaces of a relaying table the input ACL drops DHCP requests to the
// appliance (client port 68 to server port 67, broadcast or to its addresses; DHCPv6: 546 to
// 547, to ff02::1:2 or its addresses) ahead of the preamble, which admits DHCP. DHCP clients
// and servers on those interfaces are unaffected: replies to a client go to the client port,
// and a server's own requests do not exist.
func (c *fwCompiler) relayGuard(i Interface) []aclPiece {
	if c.st.DHCPRelayIfaces[i.Name] {
		return nil
	}
	var rules []ACLRule
	var own4, own6 []netip.Prefix
	for _, p := range c.own[i.Table] {
		if p.Addr().Is4() {
			own4 = append(own4, p)
		} else {
			own6 = append(own6, p)
		}
	}
	if c.st.relayTables(false)[i.Table] {
		dsts := append([]netip.Prefix{netip.MustParsePrefix("255.255.255.255/32")}, own4...)
		rules = emit(rules, ACLDeny, []netip.Prefix{all4}, normalise(dsts), []service{{protoUDP, PortRange{68, 68}, PortRange{67, 67}}})
	}
	if c.st.relayTables(true)[i.Table] {
		dsts := append([]netip.Prefix{dhcp6AllAgents}, own6...)
		rules = emit(rules, ACLDeny, []netip.Prefix{all6}, normalise(dsts), []service{{protoUDP, PortRange{546, 546}, PortRange{547, 547}}})
	}
	if len(rules) == 0 {
		return nil
	}
	return []aclPiece{{origin: OriginPreamble, rules: rules}}
}

// dhcpRelayDiff deletes the relay servers no longer wanted (dels) or adds the missing ones.
// A new source replaces every server of the table: VPP sets a table's source with its first
// server.
func dhcpRelayDiff(cur, want *State, dels bool, add func(Op)) {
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
		return
	}
	for _, r := range keys(want.DHCPRelay) {
		if !cur.DHCPRelay[r] {
			add(Op{Kind: OpAddDHCPRelay, DHCPRelay: r})
		}
	}
}
