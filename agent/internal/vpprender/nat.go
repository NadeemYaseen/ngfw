package vpprender

import (
	"fmt"
	"net/netip"
	"slices"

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

// compileNAT fills st.NAT from the policy's NAT rules (ADR-0028). Port-forward external
// addresses are interface addresses in stage 1, so the firewall preamble already admits them.
func compileNAT(c *fwCompiler) {
	st, pol := c.st, c.pol
	nat := newNAT()
	snats := 0
	ifacesOf := func(zone string) []string {
		var out []string
		for _, n := range st.ordered() {
			if c.zoneOf[n] == zone && zone != "" {
				out = append(out, n)
			}
		}
		return out
	}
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
			snats++
			if snats > 1 {
				fail("", "only one source NAT rule is supported by the stage-1 data plane")
				continue
			}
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
				}
			}
			if !ok {
				continue
			}
			t := r.Translate
			switch {
			case t.Interface != "":
				if !slices.Contains(egress, t.Interface) {
					if c.downOf[t.Interface] != r.Match.ToZone {
						fail("translate/interface", "masquerade interface %s is not in zone %q", t.Interface, r.Match.ToZone)
					}
					continue // down (a PPPoE interface without a session): its address comes with the session
				}
				// In an HA pair the interface's virtual address, so the replies reach whichever
				// node is active (ADR-0122 §3). The standby holds it as a pool address too; VPP
				// answers ARP for it only through VRRP, on the master.
				if vip, ok := vrrpVIP4(st, t.Interface); ok {
					nat.Pool[vip] = true
					break
				}
				nat.IfAddrs[t.Interface] = true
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
						nat.Pool[a] = true
						n++
					}
				}
				if n > maxPoolAddresses {
					fail("translate/pool", "the pool has more than %d addresses", maxPoolAddresses)
					continue
				}
			}
			for _, n := range egress {
				nat.Outputs[n] = true
			}
			if (r.Match.FromZone != "" && r.Match.FromZone != policy.AnyZone) || r.Match.Src != "" {
				c.probs = append(c.probs, warning(path+"/match", "dataplane.snat_scope",
					"NAT rule %q: source NAT applies to all traffic leaving zone %q, not only the matched sources; the firewall policy still decides access", r.Name, r.Match.ToZone))
			}
			if t.PortRange != nil {
				c.probs = append(c.probs, warning(path+"/translate/port_range", "dataplane.not_enforced", "NAT rule %q: port_range has no effect yet", r.Name))
			}
		case policy.NATDest:
			c.compileDNAT(&nat, k, r, ifacesOf, fail)
		default:
			fail("type", "%s rules are not supported by the stage-1 data plane yet", r.Type)
		}
	}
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
		if c.bgp {
			for n := range nat.Outputs {
				for _, a := range st.Interfaces[n].Addresses {
					if a.Addr().Is4() {
						nat.Statics[fmt.Sprintf("%snat:id:bgp:%s", TagPrefix, a.Addr())] = StaticMapping{External: a.Addr(), Proto: protoTCP, ExternalPort: 179, Identity: true}
						if c.bfd { // single-hop BFD control packets (RFC 5881)
							nat.Statics[fmt.Sprintf("%snat:id:bfd:%s", TagPrefix, a.Addr())] = StaticMapping{External: a.Addr(), Proto: protoUDP, ExternalPort: 3784, Identity: true}
						}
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
		forwards = forwards || !m.Identity
	}
	if forwards {
		for _, n := range st.ordered() {
			i := st.Interfaces[n]
			if nat.Outputs[n] || i.l2() || i.Table != 0 || c.zoneOf[n] == "" {
				continue
			}
			nat.Inside[n] = true
		}
	}
	if nat.used() {
		nat.Enabled, nat.Forwarding = true, true
		t := pol.Defaults.SessionTimeouts.Resolved()
		nat.Timeouts = NATTimeouts{UDP: t.UDP, TCPEstablished: t.TCPEstablished, TCPTransitory: t.TCPClosing, ICMP: t.ICMP}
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
		if m.Identity || !m.Local.Is4() || !owned(m.External) {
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
	if !onIface {
		fail("match/dst", "the public address %s must be an address of a zone %q interface in stage 1", external, r.Match.FromZone)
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
