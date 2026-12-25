package vpprender

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// DHCPRelay is one server of VPP's DHCPv4 relay (the dhcp plugin's proxy) in a table
// (ADR-0133). VPP keeps one relay per table: it relays DHCP requests received on any interface
// of the table, with Source as the relay address (giaddr) and the receiving interface's address
// in the relay agent information's link-selection sub-option (RFC 3527), and answers clients
// from the server's replies to Source. The agent owns all of VPP's DHCPv4 relays.
type DHCPRelay struct {
	Table          uint32
	Server, Source netip.Addr
}

func (r DHCPRelay) String() string {
	return fmt.Sprintf("table %d server %s source %s", r.Table, r.Server, r.Source)
}

// compileDHCPRelay fills st.DHCPRelay from network.dhcp.relay (ENG-02, ADR-0133): one relay
// per table of the relay interfaces, its source the first relay interface's IPv4 address in
// that table. After the interfaces.
func compileDHCPRelay(cfg *appconfig.Config, st *State) appconfig.Problems {
	r := cfg.Network.DHCP.Relay
	if r == nil {
		return nil
	}
	var probs appconfig.Problems
	const path = "/network/dhcp/relay"
	// While VPP relays, it takes every DHCP request addressed to the appliance (UDP 67), in
	// every table: the DHCPv4 server (Kea) would get none (ADR-0133 §3).
	if cfg.Network.DHCP.Server != nil {
		return append(probs, warning(path, "dataplane.dhcp_relay_with_server",
			"the DHCP relay is not applied while the DHCPv4 server runs: VPP's relay takes every DHCP request to the appliance, so one of them must be off"))
	}
	source := map[uint32]netip.Addr{}
	for k, n := range r.Interfaces {
		i, ok := st.Interfaces[n]
		p := fmt.Sprintf("%s/interfaces/%d", path, k)
		switch {
		case !ok && st.Down[n]:
			continue // a PPPoE interface without a session
		case !ok || i.l2():
			probs = append(probs, problem(p, "dataplane.unsupported", "DHCP relay on %s: not a routed data-plane interface", n))
			continue
		case i.DHCP:
			probs = append(probs, problem(p, "dataplane.unsupported", "DHCP relay on %s: the interface is a DHCP client itself", n))
			continue
		}
		var v4 netip.Addr
		for _, a := range i.Addresses {
			if a.Addr().Is4() {
				v4 = a.Addr()
				break
			}
		}
		if !v4.IsValid() {
			probs = append(probs, problem(p, "dataplane.unsupported", "DHCP relay on %s: the interface has no IPv4 address", n))
			continue
		}
		if _, ok := source[i.Table]; !ok {
			source[i.Table] = v4
		}
		if st.DHCPRelayIfaces == nil {
			st.DHCPRelayIfaces = map[string]bool{}
		}
		st.DHCPRelayIfaces[n] = true
	}
	for k, s := range r.Servers {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue // the appliance validator reports it
		}
		if !a.Is4() {
			probs = append(probs, warning(fmt.Sprintf("%s/servers/%d", path, k), "dataplane.not_enforced", "DHCP relay: %s is an IPv6 server; DHCPv6 relay is not supported yet", a))
			continue
		}
		for t, src := range source {
			if st.DHCPRelay == nil {
				st.DHCPRelay = map[DHCPRelay]bool{}
			}
			st.DHCPRelay[DHCPRelay{Table: t, Server: a, Source: src}] = true
		}
	}
	return probs
}

// relayTables are the tables VPP relays DHCP in.
func (s *State) relayTables() map[uint32]bool {
	out := map[uint32]bool{}
	for r := range s.DHCPRelay {
		out[r.Table] = true
	}
	return out
}

// relayGuard keeps VPP's relay to the relay interfaces (ADR-0133 §2): VPP relays per table, so
// on the other interfaces of a relaying table the input ACL drops DHCP requests to the
// appliance (client port 68 to server port 67, broadcast or to its addresses) ahead of the
// preamble, which admits DHCP. DHCP clients and servers on those interfaces are unaffected:
// replies to a client go to port 68, and a server's own requests do not exist.
func (c *fwCompiler) relayGuard(i Interface) []aclPiece {
	if !c.st.relayTables()[i.Table] || c.st.DHCPRelayIfaces[i.Name] {
		return nil
	}
	dsts := append([]netip.Prefix{netip.MustParsePrefix("255.255.255.255/32")}, c.own[i.Table]...)
	return []aclPiece{{origin: OriginPreamble, rules: emit(nil, ACLDeny, []netip.Prefix{all4}, normalise(dsts), []service{{protoUDP, PortRange{68, 68}, PortRange{67, 67}}})}}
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
