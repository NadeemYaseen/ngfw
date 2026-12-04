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
		// IKE (UDP 500) and NAT-T (UDP 4500) on each IPsec tunnel source.
		for _, p := range st.IKE {
			if !p.Local.Is4() {
				continue
			}
			for _, port := range []uint16{500, 4500} {
				nat.Statics[fmt.Sprintf("%snat:id:ike:%s:%d", TagPrefix, p.Local, port)] = StaticMapping{External: p.Local, Proto: protoUDP, ExternalPort: port, Identity: true}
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
	if nat.used() {
		nat.Enabled, nat.Forwarding = true, true
	}
	st.NAT = nat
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
