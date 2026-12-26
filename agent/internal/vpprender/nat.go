package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// maxDNATPorts bounds the static mappings one port-forward rule may expand to (ADR-0028 §3).
const maxDNATPorts = 64

// maxPoolAddresses bounds an SNAT pool (each address is one nat44-ed pool entry).
const maxPoolAddresses = 1024

// zoneHasDown reports whether a zone has an interface that is down (State.Down).
func (c *fwCompiler) zoneHasDown(zone string) bool {
	for _, z := range c.downOf {
		if z == zone {
			return true
		}
	}
	return false
}

func natTag(rule, n int) string { return fmt.Sprintf("%snat:%d:%d", TagPrefix, rule, n) }

// compileNAT fills st.NAT from the policy's NAT rules (ADR-0028). The addresses NAT translates
// to (pools, 1:1 and port-forward public addresses) count as the appliance's own, so the
// firewall preamble admits them as it does interface addresses (ADR-0028 addendum 2026-12-25).
func compileNAT(c *fwCompiler) {
	st, pol := c.st, c.pol
	nat := newNAT()
	ifacesOf := func(zone string) []string {
		var out []string
		for _, n := range st.ordered() {
			if c.zoneOf[n] == zone && zone != "" {
				out = append(out, n)
			}
		}
		return out
	}
	var snats []snatPlan
	var cgnats, nat64s []int
	claimed := map[string]int{} // egress interface → the source NAT rule translating it
	for k, r := range pol.NATRules {
		if !r.Enabled {
			continue
		}
		path := fmt.Sprintf("/policy/nat_rules/%d", k)
		fail := func(field, format string, a ...any) {
			p := path
			if field != "" {
				p += "/" + field
			}
			c.probs = append(c.probs, problem(p, "dataplane.unsupported", "NAT rule %q: "+format, append([]any{r.Name}, a...)...))
		}
		switch r.Type {
		case policy.NATSource:
			if r.Match.ToZone == "" || r.Match.ToZone == policy.AnyZone {
				fail("match/to_zone", "source NAT needs the egress zone (match.to_zone)")
				continue
			}
			egress := ifacesOf(r.Match.ToZone)
			if len(egress) == 0 {
				if !c.zoneHasDown(r.Match.ToZone) {
					fail("match/to_zone", "zone %q has no data-plane interface", r.Match.ToZone)
				}
				continue // a PPPoE interface without a session: nothing to translate yet
			}
			ok := true
			for _, n := range egress {
				if st.Interfaces[n].Table != 0 {
					fail("match/to_zone", "interface %s is not in the default VRF", n)
					ok = false
				} else if o, dup := claimed[n]; dup {
					fail("match/to_zone", "interface %s is already translated by NAT rule %q: one source NAT rule per egress interface", n, pol.NATRules[o].Name)
					ok = false
				}
			}
			if !ok {
				continue
			}
			plan := snatPlan{k: k, r: r, path: path, egress: egress, fail: fail}
			t := r.Translate
			switch {
			case t.Interface != "":
				if !slices.Contains(egress, t.Interface) {
					if c.downOf[t.Interface] != r.Match.ToZone {
						fail("translate/interface", "masquerade interface %s is not in zone %q", t.Interface, r.Match.ToZone)
					}
					continue // down (a PPPoE interface without a session): its address comes with the session
				}
				plan.masq = t.Interface
			default:
				var prefixes []netip.Prefix
				if t.Address != "" {
					a, err := netip.ParseAddr(t.Address)
					if err != nil || !a.Is4() {
						fail("translate/address", "the pool address must be IPv4")
						continue
					}
					prefixes = []netip.Prefix{netip.PrefixFrom(a, 32)}
				} else {
					prefixes = c.addresses([]string{t.Pool})
				}
				n := 0
				for _, p := range prefixes {
					if !p.Addr().Is4() {
						fail("translate/pool", "the pool must be IPv4")
						break
					}
					for a := p.Masked().Addr(); p.Contains(a) && n <= maxPoolAddresses; a = a.Next() {
						plan.pool = append(plan.pool, a)
						n++
					}
				}
				if n > maxPoolAddresses {
					fail("translate/pool", "the pool has more than %d addresses", maxPoolAddresses)
					continue
				}
			}
			for _, n := range egress {
				claimed[n] = k
			}
			snats = append(snats, plan)
			if (r.Match.FromZone != "" && r.Match.FromZone != policy.AnyZone) || r.Match.Src != "" {
				c.probs = append(c.probs, warning(path+"/match", "dataplane.snat_scope",
					"NAT rule %q: source NAT applies to all traffic leaving zone %q, not only the matched sources; the firewall policy still decides access", r.Name, r.Match.ToZone))
			}
			if t.PortRange != nil {
				c.probs = append(c.probs, warning(path+"/translate/port_range", "dataplane.not_enforced", "NAT rule %q: port_range has no effect yet", r.Name))
			}
		case policy.NATStatic:
			c.compileStatic(&nat, k, r, ifacesOf, fail)
		case policy.NATDest:
			c.compileDNAT(&nat, k, r, ifacesOf, fail)
		case policy.NATCGNAT:
			cgnats = append(cgnats, k)
		case policy.NAT64:
			nat64s = append(nat64s, k)
		default:
			fail("type", "%s rules are not supported by the stage-1 data plane yet", r.Type)
		}
	}
	c.emitSNAT(&nat, snats)
	c.compileCGNAT(&nat, cgnats, ifacesOf)
	c.compileNAT64(&nat, nat64s, ifacesOf)
	c.checkNATAddresses(&nat)
	// Tunnel listeners on a NAT outside address need an identity mapping, or nat44-ed drops
	// their packets as untranslated (DP-07; lab, 2026-11-27).
	if len(nat.Outputs) > 0 {
		for _, n := range st.ordered() {
			i := st.Interfaces[n]
			if i.Kind != KindWireGuard || !i.WGSource.Is4() {
				continue
			}
			nat.Statics[fmt.Sprintf("%snat:id:%s", TagPrefix, n)] = StaticMapping{External: i.WGSource, Proto: protoUDP, ExternalPort: i.WGPort, Identity: true}
		}
		// IKE (UDP 500) and NAT-T (UDP 4500) on each address charon listens on (ADR-0077).
		for _, a := range st.IPsec.Sources() {
			if !a.Is4() {
				continue
			}
			for _, port := range []uint16{500, 4500} {
				nat.Statics[fmt.Sprintf("%snat:id:ike:%s:%d", TagPrefix, a, port)] = StaticMapping{External: a, Proto: protoUDP, ExternalPort: port, Identity: true}
			}
		}
		// OpenVPN on every outside address it listens on (ADR-0113).
		if c.openvpnPort != 0 {
			for n := range nat.Outputs {
				for _, a := range st.Interfaces[n].Addresses {
					if a.Addr().Is4() {
						nat.Statics[fmt.Sprintf("%snat:id:ovpn:%s", TagPrefix, a.Addr())] = StaticMapping{External: a.Addr(), Proto: c.openvpnProto, ExternalPort: c.openvpnPort, Identity: true}
					}
				}
			}
		}
		// BGP (TCP 179) on the outside addresses: a peer's connection to the appliance otherwise
		// meets an ICMP error from nat44-ed (lab, 2026-11-27).
		if c.bgp || c.bfd {
			for n := range nat.Outputs {
				for _, a := range st.Interfaces[n].Addresses {
					if !a.Addr().Is4() {
						continue
					}
					if c.bgp {
						nat.Statics[fmt.Sprintf("%snat:id:bgp:%s", TagPrefix, a.Addr())] = StaticMapping{External: a.Addr(), Proto: protoTCP, ExternalPort: 179, Identity: true}
					}
					if c.bfd { // single-hop BFD control packets (RFC 5881), for BGP or OSPF
						nat.Statics[fmt.Sprintf("%snat:id:bfd:%s", TagPrefix, a.Addr())] = StaticMapping{External: a.Addr(), Proto: protoUDP, ExternalPort: 3784, Identity: true}
					}
				}
			}
		}
	}
	// Hairpinning (ADR-0028 addendum 2026-12-05): with a port forward, every routed interface
	// of the default VRF that is not a NAT outside interface gets the inside feature, so a host
	// there reaches the forward by its public address, and the server's replies (on its own
	// interface) are translated back. VPP patch 0004 limits the inside path to such connections;
	// the firewall decides them in the client's input ACL (hairpinPieces).
	forwards := false
	for _, m := range nat.Statics {
		forwards = forwards || !m.Identity && !m.AddrOnly
	}
	if forwards {
		for _, n := range st.ordered() {
			i := st.Interfaces[n]
			if nat.Outputs[n] || nat.Det.Inside[n] || nat.Det.Outside[n] || i.l2() || i.Table != 0 || c.zoneOf[n] == "" {
				continue
			}
			nat.Inside[n] = true
		}
	}
	if nat.used() {
		nat.Enabled, nat.Forwarding = true, true
		t := pol.Defaults.SessionTimeouts.Resolved()
		nat.Timeouts = NATTimeouts{UDP: t.UDP, TCPEstablished: t.TCPEstablished, TCPTransitory: t.TCPClosing, ICMP: t.ICMP}
		nat.SessionLimit = natSessions
		if l := pol.Defaults.NATSessionLimit; l != 0 {
			nat.SessionLimit = min(l, natSessions)
		}
	}
	if nat.Det.used() {
		t := pol.Defaults.SessionTimeouts.Resolved()
		nat.Det.Enabled = true
		nat.Det.Timeouts = NATTimeouts{UDP: t.UDP, TCPEstablished: t.TCPEstablished, TCPTransitory: t.TCPClosing, ICMP: t.ICMP}
	}
	st.NAT = nat
}

// hairpinPieces decides hairpin connections in the input ACL of an inside interface, ahead of
// the preamble (which admits anything addressed to the appliance, so also a forward's public
// address). Each port forward is decided as the connection it becomes: from this interface's
// zone to the zone of the internal address, to the internal address and port (ADR-0028 §1).
// The decision is emitted on the public address and port, which is what the ACL sees: it runs
// before nat44-ed translates. Rules with applications cannot be decided before classification
// and gdpi sees the two directions of a hairpin connection as different flows, so for hairpin
// connections a deny with applications blocks and an allow with applications grants nothing.
func (c *fwCompiler) hairpinPieces(i Interface, zone string) []aclPiece {
	if !c.st.NAT.Inside[i.Name] {
		return nil
	}
	return c.forwardPieces(zone, i.Table, func(netip.Addr) bool { return true }, ACLReflect, true)
}

// forwardPieces decides the port forwards whose public address owned accepts, reached from
// zone, as the connections they become (see hairpinPieces). gfw v2 uses them for every zone
// pair whose destination owns the public address (ADR-0130 §2): gfw judges before nat44-ed
// too. allow is the action of an allow (reflect for stage 1, a plain permit for v2); warn
// reports the rules with applications (once, from the interface ACLs).
func (c *fwCompiler) forwardPieces(zone string, table uint32, owned func(netip.Addr) bool, allow ACLAction, warn bool) []aclPiece {
	actionOf := func(a policy.Action) ACLAction {
		if a == policy.ActionAllow {
			return allow
		}
		return ACLDeny
	}
	var out []aclPiece
	for _, tag := range sortedKeys(c.st.NAT.Statics) {
		m := c.st.NAT.Statics[tag]
		if m.Identity || m.AddrOnly || !m.Local.Is4() || !owned(m.External) {
			continue
		}
		to := c.zoneOfAddr(table, m.Local)
		public := []netip.Prefix{netip.PrefixFrom(m.External, 32)}
		for k := range c.pol.Rules {
			r := &c.pol.Rules[k]
			if !r.Enabled || !inZones(r.From, zone) || !inZones(r.To, to) {
				continue
			}
			if !slices.ContainsFunc(c.addresses(r.Dst), func(p netip.Prefix) bool { return p.Contains(m.Local) }) {
				continue
			}
			var svcs []service
			for _, sv := range c.services(r.Services) {
				if (sv.proto == 0 || sv.proto == m.Proto) && sv.dstPort.First <= m.LocalPort && m.LocalPort <= sv.dstPort.Last {
					svcs = append(svcs, service{proto: m.Proto, srcPort: sv.srcPort, dstPort: PortRange{m.ExternalPort, m.ExternalPort}})
				}
			}
			if len(svcs) == 0 {
				continue
			}
			src := c.addresses(r.Src)
			if len(r.Users) > 0 {
				if src = intersect(src, c.userPrefixes(r.Users)); len(src) == 0 {
					continue
				}
			}
			act := actionOf(r.Action)
			if len(r.Apps) > 0 && warn {
				c.probs = append(c.probs, warning(fmt.Sprintf("/policy/rules/%d", k), "dataplane.hairpin_apps",
					"rule %q names applications and matches hosts in zone %q reaching the port forward %s:%d by its public address: for those connections it %s",
					r.Name, zoneName(zone), m.External, m.ExternalPort, map[bool]string{true: "denies every application", false: "grants nothing"}[act == ACLDeny]))
			}
			if len(r.Apps) > 0 && act != ACLDeny {
				continue
			}
			out = append(out, aclPiece{origin: r.ID, rules: emit(nil, act, src, public, svcs)})
		}
		svc := []service{{proto: m.Proto, srcPort: AnyPort, dstPort: PortRange{m.ExternalPort, m.ExternalPort}}}
		if zone != "" && zone == to {
			intra := allow
			if a := c.zones[zone].IntraZoneAction; a != "" {
				intra = actionOf(a)
			}
			out = append(out, aclPiece{origin: OriginIntra + zone, rules: emit(nil, intra, []netip.Prefix{all4}, public, svc)})
		} else {
			out = append(out, aclPiece{origin: OriginDefault, rules: emit(nil, actionOf(c.pol.Defaults.InterZoneAction), []netip.Prefix{all4}, public, svc)})
		}
	}
	return out
}

// zoneOfAddr is the zone whose address set (ADR-0027 §2) holds a in a table; "" when none.
func (c *fwCompiler) zoneOfAddr(table uint32, a netip.Addr) string {
	for _, z := range sortedKeys(c.sets[table]) {
		if slices.ContainsFunc(c.sets[table][z], func(p netip.Prefix) bool { return p.Contains(a) }) {
			return z
		}
	}
	return ""
}

func (c *fwCompiler) compileDNAT(nat *NAT, k int, r policy.NATRule, ifacesOf func(string) []string, fail func(string, string, ...any)) {
	st := c.st
	if r.Match.FromZone == "" || r.Match.FromZone == policy.AnyZone {
		fail("match/from_zone", "a port forward needs the zone it is reached from (match.from_zone)")
		return
	}
	outside := ifacesOf(r.Match.FromZone)
	ext := c.addresses([]string{r.Match.Dst})
	if len(ext) != 1 || !ext[0].Addr().Is4() || ext[0].Bits() != 32 {
		fail("match/dst", "the public address (match.dst) must be a single IPv4 address")
		return
	}
	external := ext[0].Addr()
	onIface := false
	for n, z := range c.downOf {
		if z == r.Match.FromZone && st.Down[n] {
			fail("match/from_zone", "interface %s is a PPPoE interface; port forwards need a static address", n)
			return
		}
	}
	for _, n := range outside {
		i := st.Interfaces[n]
		if i.DHCP {
			fail("match/from_zone", "interface %s uses DHCP; port forwards need a static address", n)
			return
		}
		if i.Kind == KindPPPoE {
			fail("match/from_zone", "interface %s is a PPPoE interface; port forwards need a static address", n)
			return
		}
		if i.Table != 0 {
			fail("match/from_zone", "interface %s is not in the default VRF", n)
			return
		}
		for _, a := range i.Addresses {
			onIface = onIface || a.Addr() == external
		}
	}
	if !onIface && !c.extraAddress(external, r.Match.FromZone, "match/dst", "a port forward's public address is an address of a zone %q interface or one no interface holds", fail) {
		return
	}
	local, err := netip.ParseAddr(r.Translate.Address)
	if err != nil || !local.Is4() {
		fail("translate/address", "the internal address must be IPv4")
		return
	}
	svcs := []service{}
	if r.Match.Service != "" {
		svcs = c.services([]string{r.Match.Service})
	}
	if len(svcs) == 0 {
		fail("match/service", "a port forward needs a TCP, UDP or SCTP service (1:1 NAT is the static type)")
		return
	}
	var ports []struct {
		proto uint8
		port  uint16
	}
	for _, s := range svcs {
		if s.proto != protoTCP && s.proto != protoUDP && s.proto != protoSCTP || s.dstPort == AnyPort {
			fail("match/service", "a port forward needs TCP, UDP or SCTP services with destination ports")
			return
		}
		for p := int(s.dstPort.First); p <= int(s.dstPort.Last); p++ {
			ports = append(ports, struct {
				proto uint8
				port  uint16
			}{s.proto, uint16(p)})
			if len(ports) > maxDNATPorts {
				fail("match/service", "more than %d forwarded ports in one rule", maxDNATPorts)
				return
			}
		}
	}
	if r.Translate.Port != 0 && len(ports) > 1 {
		fail("translate/port", "translate.port remaps a single port; the service has %d", len(ports))
		return
	}
	for n, p := range ports {
		lp := p.port
		if r.Translate.Port != 0 {
			lp = r.Translate.Port
		}
		nat.Statics[natTag(k, n)] = StaticMapping{Local: local, External: external, Proto: p.proto, LocalPort: lp, ExternalPort: p.port}
	}
	for _, n := range outside {
		nat.Outputs[n] = true
	}
}

// snatPlan is one source NAT rule before its addresses are placed (emitSNAT).
type snatPlan struct {
	k      int
	r      policy.NATRule
	path   string
	egress []string
	// masq is the masquerade interface; pool the addresses otherwise.
	masq string
	pool []netip.Addr
	fail func(field, format string, a ...any)
}

// emitSNAT places the source NAT rules' addresses (ADR-0028 §2). One rule keeps the stage-1
// form: masquerade by the interface's address, whichever it has, or a pool of any addresses.
// With several rules, each translating the egress interfaces it claimed, nat44-ed must choose
// the address by egress interface: it does so only for pool addresses that an output-feature
// interface holds (`nat_ed_alloc_addr_and_port`; ADR-0073 spike). Interface addresses and
// addresses no interface holds are chosen by a hash of the source, whichever rule they belong
// to. So with several rules a masquerade becomes the interface's static addresses as pool
// addresses (multi-WAN links get theirs from lowerWAN), a pool may hold only addresses of its
// egress interfaces, and every egress interface needs one (ADR-0028 addendum 2026-12-25).
func (c *fwCompiler) emitSNAT(nat *NAT, plans []snatPlan) {
	st := c.st
	link := map[string]bool{}
	for _, l := range st.WAN.Links {
		link[l.Interface] = true
	}
	v4 := func(n string) []netip.Addr {
		var out []netip.Addr
		for _, a := range st.Interfaces[n].Addresses {
			if a.Addr().Is4() {
				out = append(out, a.Addr())
			}
		}
		return out
	}
	for _, p := range plans {
		if len(plans) == 1 {
			if p.masq != "" {
				// In an HA pair the interface's virtual address, so the replies reach whichever
				// node is active (ADR-0122 §3). The standby holds it as a pool address too; VPP
				// answers ARP for it only through VRRP, on the master.
				if vip, ok := vrrpVIP4(st, p.masq); ok {
					nat.Pool[vip] = true
				} else {
					nat.IfAddrs[p.masq] = true
				}
			}
			for _, a := range p.pool {
				nat.Pool[a] = true
			}
			for _, n := range p.egress {
				nat.Outputs[n] = true
			}
			continue
		}
		var addrs []netip.Addr
		bound := map[string]bool{} // egress interfaces that hold one of addrs
		switch i := st.Interfaces[p.masq]; {
		case p.masq == "":
			for _, a := range p.pool {
				holder := ""
				for _, n := range p.egress {
					if slices.Contains(v4(n), a) {
						holder = n
					}
				}
				if holder == "" {
					p.fail("translate/pool", "with several source NAT rules, a pool may hold only addresses of its egress interfaces (nat44-ed chooses the address by egress interface only for those); %s is not one", a)
					addrs = nil
					break
				}
				bound[holder] = true
				addrs = append(addrs, a)
			}
			if len(addrs) == 0 {
				continue
			}
		case link[p.masq]:
			nat.IfAddrs[p.masq] = true // compileWANNAT and lowerWAN add the link's address
			bound[p.masq] = true
		case func() bool { _, ok := vrrpVIP4(st, p.masq); return ok }():
			p.fail("translate/interface", "with several source NAT rules, masquerade by an HA virtual address is not supported yet")
			continue
		case i.DHCP || i.Kind == KindPPPoE || len(v4(p.masq)) == 0:
			p.fail("translate/interface", "with several source NAT rules, masquerade needs a static IPv4 address on %s (or a multi-WAN link)", p.masq)
			continue
		default:
			addrs = v4(p.masq)
			bound[p.masq] = true
		}
		ok := true
		for _, n := range p.egress {
			if !bound[n] && (p.masq == "" || !link[n] || !link[p.masq]) {
				p.fail("match/to_zone", "with several source NAT rules, egress interface %s needs an address of its own in the rule (nat44-ed chooses the address by egress interface)", n)
				ok = false
			}
		}
		if !ok {
			continue
		}
		for _, a := range addrs {
			nat.Pool[a] = true
		}
		for _, n := range p.egress {
			nat.Outputs[n] = true
		}
	}
}

// compileStatic compiles a 1:1 rule (type static) into an address-only static mapping: the
// public address is the inside host's for every protocol and port, both ways, and the host's
// own connections leave with it (FW-03). The rule names the inside host (match.src, public side
// match.to_zone) or the public address (match.dst, public side match.from_zone); translate.address
// is the other. As with port forwards, the policy decides incoming connections on the internal
// address (ADR-0028 §1).
func (c *fwCompiler) compileStatic(nat *NAT, k int, r policy.NATRule, ifacesOf func(string) []string, fail func(string, string, ...any)) {
	st, m := c.st, r.Match
	other, err := netip.ParseAddr(r.Translate.Address)
	if err != nil || !other.Is4() {
		fail("translate/address", "1:1 NAT maps IPv4 addresses")
		return
	}
	single := func(field, name string) (netip.Addr, bool) {
		ps := c.addresses([]string{name})
		if len(ps) != 1 || !ps[0].Addr().Is4() || ps[0].Bits() != 32 {
			fail(field, "1:1 NAT maps one address: %s must be a single IPv4 address", name)
			return netip.Addr{}, false
		}
		return ps[0].Addr(), true
	}
	var local, external netip.Addr
	var zone, zoneField, extField string
	switch {
	case m.Src != "" && m.Dst != "":
		fail("match/dst", "1:1 NAT names the inside host (match.src) or the public address (match.dst), not both")
		return
	case m.Src != "":
		a, ok := single("match/src", m.Src)
		if !ok {
			return
		}
		local, external, zone, zoneField, extField = a, other, m.ToZone, "match/to_zone", "translate/address"
	default:
		a, ok := single("match/dst", m.Dst)
		if !ok {
			return
		}
		local, external, zone, zoneField, extField = other, a, m.FromZone, "match/from_zone", "match/dst"
	}
	if m.Service != "" {
		fail("match/service", "1:1 NAT maps every port; a port forward (dnat) maps services")
		return
	}
	if zone == "" || zone == policy.AnyZone {
		fail(zoneField, "1:1 NAT needs the zone of the public side (%s)", strings.ReplaceAll(zoneField, "/", "."))
		return
	}
	outside := ifacesOf(zone)
	if len(outside) == 0 {
		if !c.zoneHasDown(zone) {
			fail(zoneField, "zone %q has no data-plane interface", zone)
		}
		return
	}
	for _, n := range outside {
		if st.Interfaces[n].Table != 0 {
			fail(zoneField, "interface %s is not in the default VRF", n)
			return
		}
	}
	if !c.extraAddress(external, zone, extField, "1:1 NAT needs a public address no interface holds (an extra public address), here of zone %q", fail) {
		return
	}
	if c.isOwn(local) {
		fail("translate/address", "the inside host %s is an address of the appliance", local)
		return
	}
	nat.Statics[natTag(k, 0)] = StaticMapping{Local: local, External: external, AddrOnly: true}
	for _, n := range outside {
		nat.Outputs[n] = true
	}
}

// isOwn reports whether a is an address of an interface (default VRF).
func (c *fwCompiler) isOwn(a netip.Addr) bool {
	return slices.Contains(c.own[0], netip.PrefixFrom(a, a.BitLen()))
}

// extraAddress checks a public address that no interface holds (an extra public address):
// it must not be the appliance's and must belong to the zone it is published in (that zone's
// subnet, or a block the ISP routes to the appliance). nat44-ed answers ARP for it on the
// output-feature interfaces (a receive entry per interface, `nat44_ed_add_fib_entry_reg`).
func (c *fwCompiler) extraAddress(a netip.Addr, zone, field, hint string, fail func(string, string, ...any)) bool {
	if c.isOwn(a) {
		fail(field, "the public address %s is an interface address: "+hint, a, zone)
		return false
	}
	if z := c.zoneOfAddr(0, a); z != "" && z != zone {
		fail(field, "the public address %s is in zone %q, not in zone %q it is published in", a, z, zone)
		return false
	}
	return true
}

// checkNATAddresses refuses addresses two NAT objects would both own, and adds the addresses
// NAT translates to (pools, 1:1 and forward public addresses) to the appliance's own, so the
// preamble admits the traffic to them before nat44-ed translates it (ADR-0028 addendum
// 2026-12-25): the policy decides on the translated address, as for port forwards.
func (c *fwCompiler) checkNATAddresses(nat *NAT) {
	ruleOf := func(tag string) (int, bool) {
		var k, n int
		_, err := fmt.Sscanf(tag, TagPrefix+"nat:%d:%d", &k, &n)
		return k, err == nil
	}
	oneToOne := map[netip.Addr]int{} // public address → rule
	inside := map[netip.Addr]int{}
	for _, tag := range sortedKeys(nat.Statics) {
		m := nat.Statics[tag]
		k, ok := ruleOf(tag)
		if !ok || !m.AddrOnly {
			continue
		}
		path := fmt.Sprintf("/policy/nat_rules/%d", k)
		name := c.pol.NATRules[k].Name
		switch {
		case nat.Pool[m.External]:
			c.probs = append(c.probs, problem(path, "dataplane.unsupported", "NAT rule %q: the public address %s is also a source NAT pool address", name, m.External))
		case oneToOne[m.External] != 0:
			c.probs = append(c.probs, problem(path, "dataplane.unsupported", "NAT rule %q: the public address %s is already mapped by NAT rule %q", name, m.External, c.pol.NATRules[oneToOne[m.External]-1].Name))
		case inside[m.Local] != 0:
			c.probs = append(c.probs, problem(path, "dataplane.unsupported", "NAT rule %q: the inside host %s is already mapped by NAT rule %q", name, m.Local, c.pol.NATRules[inside[m.Local]-1].Name))
		}
		oneToOne[m.External], inside[m.Local] = k+1, k+1
	}
	for _, tag := range sortedKeys(nat.Statics) {
		m := nat.Statics[tag]
		if k, ok := ruleOf(tag); ok && !m.AddrOnly {
			if o := oneToOne[m.External]; o != 0 {
				c.probs = append(c.probs, problem(fmt.Sprintf("/policy/nat_rules/%d/match/dst", k), "dataplane.unsupported",
					"NAT rule %q: the public address %s is mapped 1:1 by NAT rule %q", c.pol.NATRules[k].Name, m.External, c.pol.NATRules[o-1].Name))
				delete(oneToOne, m.External) // reported once
			}
		}
	}
	// One mapping per public address, protocol and port: nat44-ed refuses a second one at apply
	// time, so a port two forwards publish (or a forward of a port the appliance's own VPN or
	// routing service holds) is refused here, on the later rule.
	type pubPort struct {
		addr  netip.Addr
		proto uint8
		port  uint16
	}
	owner := map[pubPort]string{}
	var forwards []string
	for _, tag := range sortedKeys(nat.Statics) {
		m := nat.Statics[tag]
		if m.AddrOnly {
			continue
		}
		if _, ok := ruleOf(tag); ok {
			forwards = append(forwards, tag)
		} else {
			owner[pubPort{m.External, m.Proto, m.ExternalPort}] = "the appliance's own service"
		}
	}
	slices.SortStableFunc(forwards, func(a, b string) int { ka, _ := ruleOf(a); kb, _ := ruleOf(b); return ka - kb })
	for _, tag := range forwards {
		m := nat.Statics[tag]
		k, _ := ruleOf(tag)
		key := pubPort{m.External, m.Proto, m.ExternalPort}
		name := fmt.Sprintf("NAT rule %q", c.pol.NATRules[k].Name)
		if o, ok := owner[key]; ok && o != name {
			c.probs = append(c.probs, problem(fmt.Sprintf("/policy/nat_rules/%d/match/service", k), "dataplane.unsupported",
				"NAT rule %q: protocol %d port %d of %s is already forwarded by %s", c.pol.NATRules[k].Name, m.Proto, m.ExternalPort, m.External, o))
			continue
		}
		owner[key] = name
	}
	var addrs []netip.Addr
	for a := range nat.Pool {
		addrs = append(addrs, a)
	}
	for _, m := range nat.Statics {
		if !m.Identity {
			addrs = append(addrs, m.External)
		}
	}
	for _, p := range addrRuns(addrs) {
		if !slices.Contains(c.own[0], p) {
			c.own[0] = append(c.own[0], p)
		}
	}
}

// addrRuns covers a set of IPv4 addresses with the fewest prefixes (consecutive runs).
func addrRuns(addrs []netip.Addr) []netip.Prefix {
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	var out []netip.Prefix
	for i := 0; i < len(addrs); {
		j := i
		for j+1 < len(addrs) && addrs[j].Next() == addrs[j+1] {
			j++
		}
		out = append(out, rangePrefixes(addrs[i], addrs[j])...)
		i = j + 1
	}
	return out
}

// compileCGNAT compiles the cgnat rules onto det44 (FW-11, ADR-0140). Each rule maps its
// subscriber prefix deterministically onto its pool (RFC 7422): the subscriber zone's interfaces
// are det44 inside interfaces, the outside zone's one interface the det44 outside interface.
// VPP patch 0010 passes what det44 does not translate: other sources, traffic to the appliance,
// and traffic not leaving by the outside interface. The pools join the appliance's own addresses,
// like nat44-ed pools (checkNATAddresses), and a session limit below det44's 1000 per subscriber
// becomes the subscriber zone's per-source limit in gfw v2 (ADR-0134).
func (c *fwCompiler) compileCGNAT(nat *NAT, rules []int, ifacesOf func(string) []string) {
	st, pol := c.st, c.pol
	outside := ""
	var pools []netip.Prefix
	for _, k := range rules {
		r := pol.NATRules[k]
		path := fmt.Sprintf("/policy/nat_rules/%d", k)
		fail := func(field, format string, a ...any) {
			c.probs = append(c.probs, problem(path+"/"+field, "dataplane.unsupported", "NAT rule %q: "+format, append([]any{r.Name}, a...)...))
		}
		in, out := c.addresses([]string{r.Match.Src}), c.addresses([]string{r.Translate.Pool})
		if len(in) != 1 || len(out) != 1 {
			fail("match/src", "CGNAT needs one subscriber prefix and one pool prefix")
			continue
		}
		m, err := policy.NewCGNATMapping(in[0], out[0])
		if err != nil {
			fail("translate/pool", "%v", err)
			continue
		}
		subs, outs := ifacesOf(r.Match.FromZone), ifacesOf(r.Match.ToZone)
		if len(outs) != 1 {
			if len(outs) == 0 && c.zoneHasDown(r.Match.ToZone) {
				continue
			}
			fail("match/to_zone", "CGNAT needs exactly one interface in the outside zone %q (det44 publishes the pool on one outside interface); it has %d", r.Match.ToZone, len(outs))
			continue
		}
		if outside != "" && outs[0] != outside {
			fail("match/to_zone", "all CGNAT rules must share one outside interface (%s), not %s", outside, outs[0])
			continue
		}
		if len(subs) == 0 {
			if !c.zoneHasDown(r.Match.FromZone) {
				fail("match/from_zone", "zone %q has no data-plane interface", r.Match.FromZone)
			}
			continue
		}
		ok := true
		for _, n := range append(slices.Clone(subs), outs...) {
			i := st.Interfaces[n]
			switch {
			case i.Table != 0:
				fail("match/from_zone", "interface %s is not in the default VRF", n)
				ok = false
			case nat.Outputs[n]:
				fail("match/to_zone", "interface %s is also a source NAT, port forward or 1:1 NAT interface; det44 and nat44-ed cannot translate on the same interface", n)
				ok = false
			case n == outs[0] && nat.Det.Inside[n], n != outs[0] && nat.Det.Outside[n]:
				fail("match/from_zone", "interface %s would be both a CGNAT subscriber and outside interface", n)
				ok = false
			}
		}
		if !ok {
			continue
		}
		// The pool is published on the outside interface, so it must be no interface's address
		// and must not belong to another zone (as extraAddress checks for one address).
		pool := m.Outside
		for _, p := range c.own[0] {
			if pool.Overlaps(p) {
				fail("translate/pool", "the pool %s holds the appliance's address %s", pool, p.Addr())
				ok = false
				break
			}
		}
		if z := c.zoneOfAddr(0, pool.Addr()); ok && z != "" && z != r.Match.ToZone {
			fail("translate/pool", "the pool %s is in zone %q, not in the outside zone %q", pool, z, r.Match.ToZone)
			ok = false
		}
		if !ok {
			continue
		}
		if z := c.zoneOfAddr(0, m.Inside.Addr()); z != "" && z != r.Match.FromZone {
			c.probs = append(c.probs, warning(path+"/match/src", "dataplane.cgnat_subscribers",
				"NAT rule %q: the subscriber prefix %s is in zone %q, not in the subscriber zone %q: those hosts are not translated", r.Name, m.Inside, z, r.Match.FromZone))
		}
		outside = outs[0]
		nat.Det.Outside[outside] = true
		for _, n := range subs {
			nat.Det.Inside[n] = true
		}
		nat.Det.Maps[m.Inside] = m.Outside
		pools = append(pools, m.Outside)
		if o := r.CGNAT; o != nil && o.SessionLimit != 0 && o.SessionLimit < policy.CGNATMaxSessions {
			nat.Det.Limits[m.Inside] = uint16(o.SessionLimit)
		}
	}
	for _, p := range pools {
		if !slices.Contains(c.own[0], p) {
			c.own[0] = append(c.own[0], p)
		}
	}
	// det44 sizes its session table per subscriber when the mapping is added (ADR-0140).
	subs := 0
	for p := range nat.Det.Maps {
		subs += 1 << (32 - p.Bits())
	}
	if subs > 4096 {
		c.probs = append(c.probs, warning("/policy/nat_rules", "dataplane.cgnat_memory",
			"CGNAT holds %d subscribers: det44 takes about %d MB of the data plane's main heap for them; the appliance's 2 GB heap leaves room for at most %d (ADR-0140 sizing)",
			subs, subs*policy.CGNATHeapPerSubscriber>>20, policy.CGNATMaxSubscribers))
	}
}

// CGNATRule is a cgnat rule of the running policy with its mapping (GET /api/v1/nat/cgnat).
type CGNATRule struct {
	Rule         string
	ID           string
	Mapping      policy.CGNATMapping
	SessionLimit int
}

// CGNATRules lists the enabled cgnat rules of a configuration whose prefixes are valid. Whether
// the data plane holds them is the caller's question (Det44Maps).
func CGNATRules(cfg *appconfig.Config) []CGNATRule {
	if cfg == nil || cfg.Policy == nil {
		return nil
	}
	objs := map[string]policy.AddressObject{}
	for _, a := range cfg.Policy.AddressObjects {
		objs[a.Name] = a
	}
	one := func(name string) (netip.Prefix, bool) {
		a, ok := objs[name]
		if !ok || a.Type != policy.AddressPrefix || len(a.Values) != 1 {
			return netip.Prefix{}, false
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(a.Values[0]))
		return p, err == nil
	}
	var out []CGNATRule
	for _, r := range cfg.Policy.NATRules {
		if !r.Enabled || r.Type != policy.NATCGNAT {
			continue
		}
		in, ok1 := one(r.Match.Src)
		pool, ok2 := one(r.Translate.Pool)
		if !ok1 || !ok2 {
			continue
		}
		m, err := policy.NewCGNATMapping(in, pool)
		if err != nil {
			continue
		}
		limit := policy.CGNATMaxSessions
		if r.CGNAT != nil && r.CGNAT.SessionLimit != 0 {
			limit = int(r.CGNAT.SessionLimit)
		}
		out = append(out, CGNATRule{Rule: r.Name, ID: r.ID, Mapping: m, SessionLimit: limit})
	}
	return out
}
