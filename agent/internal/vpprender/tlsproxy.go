package vpprender

// TLS inspection steering (DPI-10, ADR-0181 §3): the proxy's TAP, whose host end gc-tls sits in
// the dataplane netns where the proxy runs; the proxy's table, whose default route leads to it;
// and gdpi's tier-0 link with the policy routes that pin the inspected clients' TCP 443 to that
// table.

import (
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
)

const (
	TLSTag    = TagPrefix + "tls"
	TLSHostIf = "gc-tls"
	// TLSTable is the proxy's table: its default route is via the proxy's end of the TAP.
	TLSTable = uint32(appconfig.ReservedTableBase + 1)
	// TLSDropTable never exists: a policy route to it without fallback makes gdpi drop the
	// connection (as for a route whose link is gone). The inspected clients' QUIC goes there.
	TLSDropTable = uint32(appconfig.ReservedTableBase + 2)
	tlsTapID     = 4085
	// TLSReplyTable is the kernel table of the dataplane netns that routes the proxy's replies
	// to its clients back through the TAP (ADR-0181 §3).
	TLSReplyTable = 0x544c53 // "TLS"
	// TLSProxyPort is the proxy's port in the dataplane netns; the redirect sends the inspected
	// clients' HTTPS there.
	TLSProxyPort = 8443
	// TLSZoneName names the proxy TAP's gfw v2 zone; "/" is never in a policy zone's name.
	TLSZoneName = "gencore/tls-inspection"
)

var (
	// TLSVPPAddr is VPP's end of the proxy's TAP (main table), TLSHostAddr the proxy's.
	TLSVPPAddr  = netip.MustParsePrefix("169.254.45.1/30")
	TLSHostAddr = netip.MustParsePrefix("169.254.45.2/30")
	// TLSVPPAddr6 and TLSHostAddr6 are the TAP's IPv6 ends (ADR-0181 addendum 2026-12-31): a
	// fixed unique-local /126 ("gc" "tls" in hex), so the proxy has an address to listen on and
	// to route its replies from that is not link-local.
	TLSVPPAddr6  = netip.MustParsePrefix("fd67:6374:6c73::1/126")
	TLSHostAddr6 = netip.MustParsePrefix("fd67:6374:6c73::2/126")
)

// TLSSteer is what the data plane needs of TLS inspection: compile output, and read back as
// the TAP's presence only.
type TLSSteer struct {
	// Tap: the proxy's TAP exists (wanted while inspection is enabled).
	Tap bool
	// Up: the proxy is running (the agent's check). A link that is down passes the inspected
	// connections on (fail-open) or drops them (FailClosed), as gdpi does for any policy route.
	Up bool
	// Sources and Exclude are the inspected clients and the ones never inspected; FailClosed
	// drops their HTTPS while the proxy is down. Compile output, not read back.
	Sources, Exclude []netip.Prefix
	FailClosed       bool
	// QUIC: the clients' UDP 443 passes (security.tls_inspection.allow_quic). By default gdpi
	// drops it, so browsers fall back to TCP, which is inspected.
	QUIC bool
}

// compileTLSSteer completes the state for security.tls_inspection: the TAP, the table and its
// default route, and gdpi's tier-0 link. up reports the proxy's health (nil: up).
func compileTLSSteer(cfg *appconfig.Config, st *State, up func() bool) {
	t := cfg.Security.TLSInspection
	if !t.Enabled || cfg.Security.DPI.Disabled {
		return
	}
	s := TLSSteer{Tap: true, Up: up == nil || up(), FailClosed: t.FailClosed, QUIC: t.AllowQUIC}
	for _, c := range t.Sources {
		if p, ok := parsePrefixOrAddr(c); ok {
			s.Sources = append(s.Sources, p)
		}
	}
	for _, c := range t.ExcludeClients {
		if p, ok := parsePrefixOrAddr(c); ok {
			s.Exclude = append(s.Exclude, p)
		}
	}
	if len(s.Sources) == 0 {
		return
	}
	st.TLS = s
	st.Tables[TLSTable] = "tls-inspection"
	def := RouteKey{Table: TLSTable, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0), NextHop: TLSHostAddr.Addr(), ViaMain: true}
	st.Routes[def] = Route{RouteKey: def, Preference: 1, Weight: 1}
	// IPv6 (ADR-0181 addendum 2026-12-31): the table's IPv6 default route to the proxy's IPv6
	// end, and the link carries IPv6 (Up6), so gdpi pins the IPv6 sources' HTTPS as well.
	def6 := RouteKey{Table: TLSTable, Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0), NextHop: TLSHostAddr6.Addr(), ViaMain: true}
	st.Routes[def6] = Route{RouteKey: def6, Preference: 1, Weight: 1}
	// No WAN.Meta: the proxy is not an Internet link (no health probes, not listed as one).
	st.WAN.Links[TLSTable] = WANLink{Tier: 0, Up: s.Up, Up6: s.Up}
}

func parsePrefixOrAddr(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// tlsRouteRules are the first entries of the policy routes' ACL: the proxy's own address and
// the excluded clients pin nothing; the inspected clients' TCP 443 goes to the proxy's table
// (and their UDP 443, QUIC, is dropped unless allowed, ADR-0181 §3).
func tlsRouteRules(st *State) ([]ACLRule, []WANRoute) {
	s := st.TLS
	if !s.Tap || len(s.Sources) == 0 {
		return nil, nil
	}
	https := []service{{protoTCP, AnyPort, PortRange{443, 443}}}
	quic := []service{{protoUDP, AnyPort, PortRange{443, 443}}}
	if !s.QUIC {
		https = append(https, quic...)
	}
	// Both families: emit pairs each source with the destination of its own family.
	anyDst := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	var rules []ACLRule
	var routes []WANRoute
	none := append([]netip.Prefix{TLSHostAddr.Masked(), TLSHostAddr6.Masked()}, s.Exclude...)
	rules = emit(rules, ACLPermit, none, anyDst, https)
	for range rules {
		routes = append(routes, WANRoute{Table: NoTable})
	}
	n := len(rules)
	rules = emit(rules, ACLPermit, slices.Clone(s.Sources), anyDst, https[:1])
	for range len(rules) - n {
		routes = append(routes, WANRoute{Table: TLSTable, NoFallback: s.FailClosed})
	}
	if !s.QUIC {
		n = len(rules)
		rules = emit(rules, ACLPermit, slices.Clone(s.Sources), anyDst, quic)
		for range len(rules) - n {
			routes = append(routes, WANRoute{Table: TLSDropTable, NoFallback: true})
		}
	}
	return rules, routes
}

// tlsUpstreamNATed reports whether the proxy's own IPv4 connections can enter VPP from its TAP
// (ADR-0181 addendum 2026-12-31): every interface the main table's IPv4 default route leaves by
// is translated by source NAT (all traffic leaving such an interface is, NAT.Outputs), so the
// proxy's address is replaced on the way out and the replies come back to the TAP as transit
// traffic. Otherwise its connections take the namespace's default route: the host's path,
// which control-plane policing limits (ADR-0041).
func tlsUpstreamNATed(want, cur *State) bool {
	if !want.TLS.Tap {
		return false
	}
	var egress []string
	for k := range want.Routes {
		if k.Table != 0 || k.Prefix.Bits() != 0 || !k.Prefix.Addr().Is4() {
			continue
		}
		n := k.Interface
		if n == "" {
			n = connectedInterface(want, k.NextHop)
		}
		if n == "" {
			n = connectedInterface(cur, k.NextHop) // a DHCP link's address is its lease's
		}
		if n == "" {
			return false // a blackhole, or a next hop on no interface: not known to be translated
		}
		egress = append(egress, n)
	}
	for n, i := range want.Interfaces {
		if i.DHCP && cur.DHCPRouters[n].IsValid() {
			egress = append(egress, n) // the lease's default route, VPP's DHCP client's own
		}
	}
	if len(egress) == 0 {
		return false
	}
	for _, n := range egress {
		if !want.NAT.Outputs[n] {
			return false
		}
	}
	return true
}

// connectedInterface is the interface with an address whose prefix holds a ("" none).
func connectedInterface(st *State, a netip.Addr) string {
	for _, n := range st.ordered() {
		for _, p := range st.Interfaces[n].Addresses {
			if p.Masked().Contains(a) {
				return n
			}
		}
	}
	return ""
}
