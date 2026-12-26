package vpprender

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// NAT64 (FW-03; ADR-0028 addendum 2026-12-26) on VPP's nat64 plugin with patch 0014: IPv6
// clients in the rule's from_zone reach IPv4 hosts at IPv4-embedded addresses in the NAT64
// prefix (RFC 6052; default 64:ff9b::/96), and their connections leave the to_zone's interfaces
// from the IPv4 pool. With the patch nat64 translates only that prefix (in2out, after the IPv6
// input ACL) and only packets to the pool (out2in, before the IPv4 input ACL), and passes
// everything else on, so the interfaces keep their other traffic.
//
// The policy decides NAT64 connections as IPv6 connections: the prefix joins the to_zone's IPv6
// address set, so a rule from the clients' zone to that zone allows them. The replies are the
// NAT64 session's own.

// nat64WKP is the well-known prefix (RFC 6052 §2.1), nat64's default when none is set.
var nat64WKP = netip.MustParsePrefix("64:ff9b::/96")

// maxNAT64Pool bounds the pool's addresses: each is published on the outside interfaces.
const maxNAT64Pool = 256

// nat64Prefix is a NAT64 rule's prefix: match.dst's single IPv6 prefix, else the well-known one.
// ok is false when match.dst is not one IPv6 prefix of a length RFC 6052 allows.
func (c *fwCompiler) nat64Prefix(r policy.NATRule) (netip.Prefix, bool) {
	if r.Match.Dst == "" {
		return nat64WKP, true
	}
	ps := c.addresses([]string{r.Match.Dst})
	if len(ps) != 1 || !ps[0].Addr().Is6() || ps[0].Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	switch ps[0].Bits() {
	case 32, 40, 48, 56, 64, 96:
		return ps[0].Masked(), true
	}
	return netip.Prefix{}, false
}

// nat64Zones adds each enabled NAT64 rule's prefix to its to_zone's IPv6 set (zoneSets).
func (c *fwCompiler) nat64Zones(add func(p netip.Prefix, zone string)) {
	for _, r := range c.pol.NATRules {
		if !r.Enabled || r.Type != policy.NAT64 || r.Match.ToZone == "" || r.Match.ToZone == "any" {
			continue
		}
		if p, ok := c.nat64Prefix(r); ok {
			add(p, r.Match.ToZone)
		}
	}
}

// compileNAT64 compiles the NAT64 rules into nat (at most one: nat64 holds one prefix per table).
func (c *fwCompiler) compileNAT64(nat *NAT, rules []int, ifacesOf func(string) []string) {
	if len(rules) == 0 {
		return
	}
	st, pol := c.st, c.pol
	for _, k := range rules[1:] {
		c.probs = append(c.probs, problem(fmt.Sprintf("/policy/nat_rules/%d", k), "dataplane.unsupported",
			"NAT rule %q: only one NAT64 rule is supported (nat64 holds one prefix); %q is the first", pol.NATRules[k].Name, pol.NATRules[rules[0]].Name))
	}
	k := rules[0]
	r := pol.NATRules[k]
	path := fmt.Sprintf("/policy/nat_rules/%d", k)
	fail := func(field, format string, a ...any) {
		c.probs = append(c.probs, problem(path+"/"+field, "dataplane.unsupported", "NAT rule %q: "+format, append([]any{r.Name}, a...)...))
	}
	if c.engine == appconfig.FirewallEngineV2 || c.engine == appconfig.FirewallEngineV2Shadow {
		fail("type", "NAT64 is not supported with firewall engine %s yet (gfw v2 takes packets off the feature arc before nat64); use engine v1", c.engine)
		return
	}
	switch {
	case r.Match.Src != "":
		fail("match/src", "NAT64 translates the whole from_zone; select clients with a firewall rule instead")
		return
	case r.Match.Service != "":
		fail("match/service", "NAT64 translates every protocol nat64 knows (TCP, UDP, ICMP); select services with a firewall rule instead")
		return
	case r.Translate.Interface != "":
		fail("translate/interface", "NAT64 needs a pool address of its own (translate.pool): on the interface address, NAT64 and source NAT would hand out the same ports")
		return
	case r.Translate.PortRange != nil:
		fail("translate/port_range", "NAT64 uses the pool's whole port range")
		return
	}
	prefix, ok := c.nat64Prefix(r)
	if !ok {
		fail("match/dst", "the NAT64 prefix must be one IPv6 prefix of length 32, 40, 48, 56, 64 or 96 (RFC 6052)")
		return
	}
	from, to := r.Match.FromZone, r.Match.ToZone
	if from == "" || from == "any" || to == "" || to == "any" || from == to {
		fail("match/from_zone", "NAT64 needs a client zone (from_zone) and another outside zone (to_zone)")
		return
	}
	ins, outs := ifacesOf(from), ifacesOf(to)
	if len(ins) == 0 || len(outs) == 0 {
		if !c.zoneHasDown(from) && !c.zoneHasDown(to) {
			fail("match/from_zone", "zones %q and %q both need a data-plane interface", from, to)
		}
		return
	}
	for _, n := range append(slices.Clone(ins), outs...) {
		i := st.Interfaces[n]
		switch {
		case i.Table != 0:
			fail("match/from_zone", "interface %s is not in the default VRF", n)
			return
		case nat.Det.Inside[n] || nat.Det.Outside[n]:
			fail("match/to_zone", "interface %s is also a CGNAT interface", n)
			return
		}
	}
	var pool []netip.Addr
	for _, p := range c.addresses([]string{r.Translate.Pool}) {
		if !p.Addr().Is4() {
			fail("translate/pool", "the NAT64 pool must hold IPv4 addresses only")
			return
		}
		for a := p.Masked().Addr(); p.Contains(a); a = a.Next() {
			if len(pool) == maxNAT64Pool {
				fail("translate/pool", "the NAT64 pool holds more than %d addresses", maxNAT64Pool)
				return
			}
			pool = append(pool, a)
		}
	}
	if len(pool) == 0 {
		fail("translate/pool", "the NAT64 pool %q holds no address", r.Translate.Pool)
		return
	}
	for _, a := range pool {
		if !c.extraAddress(a, to, "translate/pool", "NAT64 needs addresses of its own in zone %q", fail) {
			return
		}
		if nat.Pool[a] {
			fail("translate/pool", "the NAT64 pool address %s is also a source NAT pool address", a)
			return
		}
		for _, m := range nat.Statics {
			if m.External == a {
				fail("translate/pool", "the NAT64 pool address %s is also a 1:1 NAT or port forward address", a)
				return
			}
		}
	}
	n := &nat.N64
	n.Enabled = true
	if prefix != nat64WKP {
		n.Prefixes[prefix] = true
	}
	for _, a := range pool {
		n.Pool[a] = true
	}
	for _, i := range ins {
		n.Inside[i] = true
	}
	snat := false
	for _, i := range outs {
		n.Outside[i] = true
		snat = snat || nat.Outputs[i]
	}
	// Source NAT on an outside interface would translate NAT64's IPv4 packets a second time
	// (nat44-ed's output feature runs after nat64-in2out), and the replies would then reach
	// nat44-ed instead of nat64. An identity mapping of each pool address keeps nat44-ed's
	// hands off them, as for the VPN listeners (lab, 2026-12-26).
	if snat {
		for _, a := range pool {
			nat.Statics[fmt.Sprintf("%snat:id:n64:%s", TagPrefix, a)] = StaticMapping{External: a, Identity: true, AddrOnly: true}
		}
	}
}
