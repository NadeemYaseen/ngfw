package vpprender

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// ACL tags owned by the renderer (ADR-0027 §1).
func inTag(iface string) string  { return TagPrefix + "in:" + iface }
func outTag(iface string) string { return TagPrefix + "out:" + iface }

const (
	protoICMP  = 1
	protoTCP   = 6
	protoUDP   = 17
	protoICMP6 = 58
	protoSCTP  = 132
)

var (
	linkLocalMcast4 = netip.MustParsePrefix("224.0.0.0/24")
	linkLocalMcast6 = netip.MustParsePrefix("ff02::/16")
)

func warning(path, code, format string, a ...any) appconfig.Problem {
	p := problem(path, code, format, a...)
	p.Severity = appconfig.SeverityWarning
	return p
}

// service is one protocol + port match.
type service struct {
	proto            uint8
	srcPort, dstPort PortRange
}

var anyService = []service{{0, AnyPort, AnyPort}}

// fwCompiler holds what one compile needs.
type fwCompiler struct {
	// engine is the session firewall engine (security.firewall_engine, ADR-0130).
	engine string
	// bgp is set when the appliance has BGP neighbors (TCP 179 must reach FRR through NAT).
	bgp bool
	// bfd is set when a BGP neighbor or an OSPF area uses BFD (UDP 3784 must reach bfdd
	// through NAT).
	bfd bool
	// openvpn is the OpenVPN server's listener (zero: none), which must reach it through NAT.
	openvpnProto uint8
	openvpnPort  uint16
	// learned are the dynamically learned routes of the default table (ADR-0048).
	learned []LearnedRoute
	// users resolves rule users to the addresses they are logged in at (ADR-0050); identity
	// says whether an identity source is configured.
	users    func([]string) []netip.Addr
	identity bool
	pol      *policy.Policy
	st       *State
	addrs    map[string]policy.AddressObject
	svcs     map[string]policy.ServiceObject
	probs    appconfig.Problems
	// zoneOf maps owned interfaces to their zone ("" = unzoned).
	zoneOf map[string]string
	// downOf maps zoned interfaces that are down (State.Down) to their zone.
	downOf map[string]string
	zones  map[string]policy.Zone
	// sets[table][zone] is the zone's address set in that table (ADR-0027 §2).
	sets map[uint32]map[string][]netip.Prefix
	// internet[zone] is set when the zone owns the IPv4 default route in some table: its set
	// is every address no other zone has.
	internet map[string]bool
	// own[table] are the appliance's addresses (host prefixes) in that table.
	own map[uint32][]netip.Prefix
	// dpiOff: no gdpi to select flows per rule, so inspection falls back to zones (ADR-0038).
	dpiOff bool
	// ipsMode maps IPS profile names to their mode (ids, ips).
	ipsMode map[string]string
	// fqdn resolves FQDN address objects (FW-04); nil leaves them empty.
	fqdn func(string) []netip.Addr
	// mac returns a device's current addresses (FW-13); nil leaves MAC objects empty.
	mac func(string) []netip.Addr
	// geo returns a country's prefixes (FW-04); nil: no GeoIP data, country objects refused.
	geo  func(string) []netip.Prefix
	feed func(string) []netip.Prefix
	// nac are the zones under network access control (ADR-0112) and allowed their authorized
	// sources: approved and logged-in devices, and the exempt objects.
	nac     map[string]bool
	allowed []netip.Prefix
}

// compileFirewall adds the ACLs for cfg.Policy to st (ADR-0027). No policy means no ACLs:
// the appliance routes without filtering, which the appliance validator warns about.
func compileFirewall(cfg *appconfig.Config, st *State, o CompileOptions) appconfig.Problems {
	pol := cfg.Policy
	if pol == nil {
		return nil
	}
	c := &fwCompiler{pol: pol, st: st, addrs: map[string]policy.AddressObject{}, svcs: map[string]policy.ServiceObject{},
		zoneOf: map[string]string{}, downOf: map[string]string{}, zones: map[string]policy.Zone{}, sets: map[uint32]map[string][]netip.Prefix{}, own: map[uint32][]netip.Prefix{},
		ipsMode: map[string]string{}, dpiOff: cfg.Security.DPI.Disabled, fqdn: o.FQDN, mac: o.MAC, geo: o.Geo, feed: o.Feed,
		engine: cfg.Security.FirewallEngine,
		bgp:    cfg.Network.Routing.BGP != nil && len(cfg.Network.Routing.BGP.Neighbors) > 0, bfd: routingBFD(cfg), learned: o.Learned, users: o.Users, identity: identitySource(cfg)}
	if ov := cfg.VPN.OpenVPN; ov != nil && !ov.Disabled {
		c.openvpnProto, c.openvpnPort = protoUDP, uint16(ov.ListenPort())
		if ov.Proto() == "tcp" {
			c.openvpnProto = protoTCP
		}
	}
	for i, p := range cfg.Security.IPSProfiles {
		c.ipsMode[p.Name] = p.Mode
		if p.Mode == "ips" && p.DropOnSeverity > 0 {
			c.probs = append(c.probs, warning(fmt.Sprintf("/security/ips_profiles/%d/drop_on_severity", i), "dataplane.ips_severity_ignored",
				"IPS profile %q: drop_on_severity applies to the managed rulesets (security.feeds, ADR-0037); local.rules keep their own actions", p.Name))
		}
	}
	for _, a := range pol.AddressObjects {
		c.addrs[a.Name] = a
	}
	for _, s := range pol.ServiceObjects {
		c.svcs[s.Name] = s
	}
	for k, z := range pol.Zones {
		c.zones[z.Name] = z
		for j, i := range z.Interfaces {
			if x, ok := st.Interfaces[i]; ok {
				if x.l2() {
					c.probs = append(c.probs, problem(fmt.Sprintf("/policy/zones/%d/interfaces/%d", k, j), "dataplane.bridge_member",
						"zone %s: %s is a member of bridge %s; put the bridge in the zone", z.Name, i, x.Bridge))
					continue
				}
				c.zoneOf[i] = z.Name
			} else if st.Down[i] {
				c.downOf[i] = z.Name
			}
		}
	}
	for n, i := range st.Interfaces {
		if _, ok := c.zoneOf[n]; !ok && !i.l2() {
			c.zoneOf[n] = ""
		}
	}
	st.Zones = map[string]string{}
	st.ACLOrigins = map[string][]string{}
	for n, z := range c.zoneOf {
		if z != "" {
			st.Zones[n] = z
		}
	}
	// The v1 firewall's sessions follow the policy's timeouts (ADR-0177): the ACL plugin has
	// one idle timeout for every non-TCP session, the longer of UDP and ICMP.
	t := pol.Defaults.SessionTimeouts.Resolved()
	st.ACLTimeouts = [3]uint32{max(t.UDP, t.ICMP), t.TCPEstablished, t.TCPClosing}
	c.zoneSets(cfg)
	c.checkUnsupported()
	c.checkApps(cfg)
	c.accessControl(cfg, o.Authorized)
	st.Access = AccessState{On: c.nac != nil, Allowed: slices.Clone(c.allowed)}
	c.compileQueues()
	compileNAT(c)
	if c.probs.HasErrors() {
		return c.probs
	}
	filtering := map[string]bool{}
	for k, b := range cfg.Network.Bridges {
		if b.Filtering {
			filtering[b.Name] = c.checkFilteringBridge(fmt.Sprintf("/network/bridges/%d", k), b)
		}
	}
	if c.probs.HasErrors() {
		return c.probs
	}
	for _, n := range st.ordered() {
		i := st.Interfaces[n]
		if i.l2() {
			// Switched within its bridge; the bridge's BVI carries the ACLs of routed traffic.
			// A filtering bridge's members also judge the switched traffic (ADR-0176).
			if filtering[i.Bridge] {
				in, out, inOrigin, outOrigin := c.memberACLs(i)
				i.InACL, i.OutACL = inTag(n), outTag(n)
				st.ACLs[i.InACL], st.ACLs[i.OutACL] = in, out
				st.ACLOrigins[i.InACL], st.ACLOrigins[i.OutACL] = inOrigin, outOrigin
				st.Interfaces[n] = i
			}
			continue
		}
		in, out, inOrigin, outOrigin := c.interfaceACLs(i)
		i.InACL, i.OutACL = inTag(n), outTag(n)
		st.ACLs[i.InACL], st.ACLs[i.OutACL] = in, out
		st.ACLOrigins[i.InACL], st.ACLOrigins[i.OutACL] = inOrigin, outOrigin
		st.Interfaces[n] = i
	}
	c.compileApps(cfg)
	c.compileProtection()
	c.compileWANRules(cfg)
	c.compileGfwV2(cfg)
	return c.probs
}

// zoneSets builds the longest-prefix-match zone sets per table from connected subnets and
// static routes (ADR-0027 §2).
func (c *fwCompiler) zoneSets(cfg *appconfig.Config) {
	type entry struct {
		p    netip.Prefix
		zone string
	}
	byTable := map[uint32][]entry{}
	connected := map[uint32][]entry{}
	for _, n := range c.st.ordered() {
		i := c.st.Interfaces[n]
		// The addresses VPP learned from the ISP or a delegation count as configured ones
		// (ADR-0079 §4).
		for _, a := range append(slices.Clone(i.Addresses), c.st.V6Dynamic[n]...) {
			e := entry{a.Masked(), c.zoneOf[n]}
			byTable[i.Table] = append(byTable[i.Table], e)
			connected[i.Table] = append(connected[i.Table], e)
			c.own[i.Table] = append(c.own[i.Table], netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
		}
		if i.DHCP {
			c.probs = append(c.probs, warning("/network", "dataplane.dhcp_firewall",
				"%s uses a DHCP client: traffic the appliance itself originates there is not covered by the firewall preamble", n))
		}
	}
	for _, r := range c.st.orderedRoutes() {
		if r.Blackhole {
			continue
		}
		zone, ok := "", false
		if r.Interface != "" {
			zone, ok = c.zoneOf[r.Interface]
		} else if r.NextHop.IsValid() {
			best := -1
			for _, e := range connected[r.Table] {
				if e.p.Contains(r.NextHop) && e.p.Bits() > best {
					zone, ok, best = e.zone, true, e.p.Bits()
				}
			}
		}
		if ok {
			byTable[r.Table] = append(byTable[r.Table], entry{r.Prefix, zone})
		}
	}
	// IPv6 from the ISP: its router advertisements give the interface the default route, so
	// the IPv6 Internet is in its zone (ADR-0079 §4).
	for _, n := range c.st.ordered() {
		if i := c.st.Interfaces[n]; i.V6Auto && i.Table == 0 {
			if zone, ok := c.zoneOf[n]; ok {
				byTable[0] = append(byTable[0], entry{netip.MustParsePrefix("::/0"), zone})
			}
		}
	}
	// The multi-WAN links' default routes (installed once VPP is read back, ADR-0073): the
	// Internet is in the links' zone, and the IPv6 Internet with IPv6 multi-WAN (ADR-0171).
	for _, t := range slices.Sorted(maps.Keys(c.st.WAN.Links)) {
		if zone, ok := c.zoneOf[c.st.WAN.Links[t].Interface]; ok {
			byTable[0] = append(byTable[0], entry{netip.MustParsePrefix("0.0.0.0/0"), zone})
			if c.st.WAN.Meta[t].Prefix6.IsValid() {
				byTable[0] = append(byTable[0], entry{netip.MustParsePrefix("::/0"), zone})
			}
		}
	}
	// Learned routes (BGP, OSPF; default table only, where FRR runs) join the zone of their
	// egress interface. A zone that learns more than maxLearnedPerZone prefixes (a large BGP
	// table) is given the whole address space instead: as with a default route, it then owns
	// what no other zone does, and the ACLs stay small (ADR-0048). Static and connected routes
	// keep precedence for a prefix both name.
	static := map[netip.Prefix]bool{}
	for _, e := range byTable[0] {
		static[e.p] = true
	}
	perZone := map[string][]netip.Prefix{}
	for _, l := range c.learned {
		zone, ok := c.zoneOf[l.Interface]
		if !ok || static[l.Prefix] {
			continue
		}
		perZone[zone] = append(perZone[zone], l.Prefix)
	}
	for _, zone := range slices.Sorted(maps.Keys(perZone)) {
		ps := perZone[zone]
		if len(ps) > maxLearnedPerZone {
			c.probs = append(c.probs, warning("/network/routing", "dataplane.learned_summarised",
				"zone %s learned %d routes (more than %d): it is treated as owning every address no other zone has", zoneName(zone), len(ps), maxLearnedPerZone))
			ps = nil
			for _, all := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")} {
				if !static[all] {
					ps = append(ps, all)
				}
			}
		}
		for _, p := range ps {
			byTable[0] = append(byTable[0], entry{p, zone})
		}
	}
	// NAT64 prefixes are reached through their rule's outside zone (FW-03).
	c.nat64Zones(func(p netip.Prefix, zone string) { byTable[0] = append(byTable[0], entry{p, zone}) })
	for table, es := range byTable {
		owner := map[netip.Prefix]string{}
		for _, e := range es {
			if z, seen := owner[e.p]; seen && z != e.zone {
				c.probs = append(c.probs, problem("/policy/zones", "dataplane.ambiguous_zone",
					"prefix %s (table %d) belongs to zone %q and zone %q; the firewall cannot tell them apart", e.p, table, zoneName(z), zoneName(e.zone)))
				continue
			}
			owner[e.p] = e.zone
		}
		if z, ok := owner[netip.MustParsePrefix("0.0.0.0/0")]; ok {
			if c.internet == nil {
				c.internet = map[string]bool{}
			}
			c.internet[z] = true
		}
		sets := map[string][]netip.Prefix{}
		for p, z := range owner {
			var others []netip.Prefix
			for q, oz := range owner {
				if oz != z && q != p && contains(p, q) {
					others = append(others, q)
				}
			}
			sets[z] = append(sets[z], subtract(p, others)...)
		}
		for z := range sets {
			sets[z] = normalise(sets[z])
		}
		c.sets[table] = sets
	}
}

// maxLearnedPerZone bounds the learned prefixes one zone's address set takes (ADR-0048).
const maxLearnedPerZone = 1000

func zoneName(z string) string {
	if z == "" {
		return "(no zone)"
	}
	return z
}

// checkUnsupported refuses what stage 1 cannot enforce (ADR-0027 §6).
func (c *fwCompiler) checkUnsupported() {
	for k, r := range c.pol.Rules {
		if !r.Enabled {
			continue
		}
		path := fmt.Sprintf("/policy/rules/%d", k)
		refuse := func(field, what string) {
			c.probs = append(c.probs, problem(path+"/"+field, "dataplane.unsupported", "rule %q: %s cannot be enforced by the stage-1 firewall yet", r.Name, what))
		}
		if len(r.Users) > 0 && !c.identity {
			c.probs = append(c.probs, warning(path+"/users", "dataplane.no_identity",
				"rule %q names users, but no identity source is configured (identity.radius_accounting): it matches nobody", r.Name))
		}
		// Stage 1 inspects the rule's zones through gsteer: copy for ids mode, inline for ips mode
		// (ADR-0035); without gsteer ids mode falls back to the SPAN mirror (ADR-0033).
		if r.IPSProfile != "" {
			switch {
			case r.Action != policy.ActionAllow:
				c.probs = append(c.probs, warning(path+"/ips_profile", "dataplane.ids_unused", "rule %q: an IPS profile on a %s rule inspects nothing", r.Name, r.Action))
			case c.ipsMode[r.IPSProfile] == "ips":
				if c.dpiOff {
					c.probs = append(c.probs, warning(path+"/ips_profile", "dataplane.ips_zones", "rule %q: with DPI off, inspection is per zone: all traffic of the rule's zones is inspected inline, not only this rule's (ADR-0038)", r.Name))
				}
			default:
				if c.dpiOff {
					c.probs = append(c.probs, warning(path+"/ips_profile", "dataplane.ids_mirror", "rule %q: with DPI off, inspection is per zone: all traffic of the rule's zones is copied to Suricata, not only this rule's (ADR-0038)", r.Name))
				}
			}
		}
		for _, field := range []struct {
			name  string
			names []string
		}{{"src", r.Src}, {"dst", r.Dst}} {
			for _, n := range field.names {
				if t := c.addrKind(n, 0); t != "" {
					refuse(field.name, fmt.Sprintf("address object %q (%s)", n, t))
				} else {
					switch c.unresolved(n, 0) {
					case policy.AddressFQDN:
						c.probs = append(c.probs, warning(path+"/"+field.name, "dataplane.fqdn_unresolved",
							"rule %q: host name object %q resolves to no address yet; the rule matches nothing for it until it does", r.Name, n))
					case policy.AddressMAC:
						c.probs = append(c.probs, warning(path+"/"+field.name, "dataplane.mac_unseen",
							"rule %q: device object %q names a device not seen on the network now; the rule matches it once it is", r.Name, n))
					case policy.AddressFeed:
						c.probs = append(c.probs, warning(path+"/"+field.name, "dataplane.feed_empty",
							"rule %q: feed object %q has no list yet (see Policy › Threat feeds); the rule matches nothing for it until the feed is fetched", r.Name, n))
					}
				}
			}
		}
		if r.Action == policy.ActionReject {
			c.probs = append(c.probs, warning(path+"/action", "dataplane.reject_as_deny", "rule %q: reject is enforced as deny (silent drop) by the stage-1 firewall", r.Name))
		}
		var noEffect []string
		// Denies are logged by gfw (ADR-0056); allowed connections are in the connection log
		// whatever the mode, which selects nothing yet (FW-05).
		if r.Log != "" && r.Log != policy.LogNone && r.Action == policy.ActionAllow {
			noEffect = append(noEffect, "logging")
		}
		if captureNotOnAllow(r) {
			noEffect = append(noEffect, "capture profile (only allow rules capture)")
		}
		if len(noEffect) > 0 {
			c.probs = append(c.probs, warning(path, "dataplane.not_enforced", "rule %q: %s has no effect yet", r.Name, strings.Join(noEffect, ", ")))
		}
	}
}

// addrKind returns "fqdn" or "geo" when an address object (or a group member) needs FW-04.
func (c *fwCompiler) addrKind(name string, depth int) string {
	a, ok := c.addrs[name]
	if !ok || depth > 16 {
		return ""
	}
	switch a.Type {
	case policy.AddressGeo:
		if c.geo == nil {
			return "country, without GeoIP data: run gencore-agent geoip-update"
		}
	case policy.AddressGroup:
		for _, m := range a.Members {
			if t := c.addrKind(m, depth+1); t != "" {
				return t
			}
		}
	}
	return ""
}

// addresses resolves address object names; empty means any.
func (c *fwCompiler) addresses(names []string) []netip.Prefix {
	return c.resolve(names, false)
}

// resolve resolves address object names, leaving MAC objects out when skipMAC is set (queues
// rank devices apart from static addresses).
func (c *fwCompiler) resolve(names []string, skipMAC bool) []netip.Prefix {
	if len(names) == 0 {
		return []netip.Prefix{all4, all6}
	}
	var out []netip.Prefix
	var walk func(string, int)
	walk = func(n string, depth int) {
		a, ok := c.addrs[n]
		if !ok || depth > 16 {
			return
		}
		switch a.Type {
		case policy.AddressPrefix:
			for _, v := range a.Values {
				if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil {
					out = append(out, p.Masked())
				} else if ip, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
					out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
				}
			}
		case policy.AddressRange:
			for _, v := range a.Values {
				lo, hi, ok := strings.Cut(v, "-")
				l, e1 := netip.ParseAddr(strings.TrimSpace(lo))
				h, e2 := netip.ParseAddr(strings.TrimSpace(hi))
				if ok && e1 == nil && e2 == nil {
					out = append(out, rangePrefixes(l, h)...)
				}
			}
		case policy.AddressGeo:
			if c.geo == nil {
				return
			}
			for _, v := range a.Values {
				out = append(out, c.geo(strings.ToUpper(strings.TrimSpace(v)))...)
			}
		case policy.AddressFeed:
			if c.feed == nil {
				return
			}
			for _, v := range a.Values {
				out = append(out, c.feed(strings.TrimSpace(v))...)
			}
		case policy.AddressFQDN:
			if c.fqdn == nil {
				return
			}
			for _, v := range a.Values {
				for _, ip := range c.fqdn(strings.TrimSuffix(strings.TrimSpace(v), ".")) {
					out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
				}
			}
		case policy.AddressMAC:
			if c.mac == nil || skipMAC {
				return
			}
			for _, v := range a.Values {
				for _, ip := range c.mac(v) {
					out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
				}
			}
		case policy.AddressGroup:
			for _, m := range a.Members {
				walk(m, depth+1)
			}
		}
	}
	for _, n := range names {
		walk(n, 0)
	}
	return normalise(out)
}

// services resolves service object names; empty means any.
func (c *fwCompiler) services(names []string) []service {
	if len(names) == 0 {
		return anyService
	}
	var out []service
	var walk func(string, int)
	walk = func(n string, depth int) {
		s, ok := c.svcs[n]
		if !ok || depth > 16 {
			return
		}
		ports := func(spec string) []PortRange {
			if spec == "" {
				return []PortRange{AnyPort}
			}
			rs, err := policy.ParsePorts(spec)
			if err != nil {
				return nil
			}
			out := make([]PortRange, 0, len(rs))
			for _, r := range rs {
				out = append(out, PortRange{r.Start, r.End})
			}
			return out
		}
		switch s.Protocol {
		case policy.ProtoAny:
			out = append(out, anyService...)
		case policy.ProtoTCP, policy.ProtoUDP, policy.ProtoSCTP:
			proto := map[policy.Protocol]uint8{policy.ProtoTCP: protoTCP, policy.ProtoUDP: protoUDP, policy.ProtoSCTP: protoSCTP}[s.Protocol]
			for _, sp := range ports(s.SourcePorts) {
				for _, dp := range ports(s.Ports) {
					out = append(out, service{proto, sp, dp})
				}
			}
		case policy.ProtoICMP, policy.ProtoICMP6:
			proto := uint8(protoICMP)
			if s.Protocol == policy.ProtoICMP6 {
				proto = protoICMP6
			}
			typ, code := PortRange{0, 255}, PortRange{0, 255}
			if s.ICMPType != nil {
				typ = PortRange{uint16(*s.ICMPType), uint16(*s.ICMPType)}
			}
			if s.ICMPCode != nil {
				code = PortRange{uint16(*s.ICMPCode), uint16(*s.ICMPCode)}
			}
			out = append(out, service{proto, typ, code})
		case policy.ProtoGroup:
			for _, m := range s.Members {
				walk(m, depth+1)
			}
		}
	}
	for _, n := range names {
		walk(n, 0)
	}
	return out
}

func actionOf(a policy.Action) ACLAction {
	if a == policy.ActionAllow {
		return ACLReflect
	}
	return ACLDeny
}

// emit appends src × dst × services rules of the same address family.
//
// An allow (reflect) rule creates TCP state only from an initial SYN (SYN without ACK, pf's
// "flags S/SA"): a segment of no known connection (a stray ACK, SYN-ACK, RST or FIN) is out of
// state and does not open one (FW-07). A TCP service carries the flags in its rule; a rule for
// every protocol is preceded by the TCP rule with the flags and a deny for the rest of TCP, so
// those segments cannot reach it.
//
// The sources and destinations are aggregated first: every entry of the product has the same
// action and services, so the fewest prefixes covering the same addresses match the same
// packets with fewer entries (FW-02).
func emit(rules []ACLRule, act ACLAction, srcs, dsts []netip.Prefix, svcs []service) []ACLRule {
	srcs, dsts = aggregate(srcs), aggregate(dsts)
	for _, s := range srcs {
		for _, d := range dsts {
			if s.Addr().Is4() != d.Addr().Is4() {
				continue
			}
			for _, sv := range svcs {
				if sv.proto == protoICMP && !s.Addr().Is4() || sv.proto == protoICMP6 && s.Addr().Is4() {
					continue
				}
				r := ACLRule{Action: act, Src: s, Dst: d, Proto: sv.proto, SrcPort: sv.srcPort, DstPort: sv.dstPort}
				if act == ACLReflect {
					switch sv.proto {
					case protoTCP:
						r.TCPFlagsMask, r.TCPFlagsValue = tcpSYN|tcpACK, tcpSYN
					case 0:
						syn := ACLRule{Action: ACLReflect, Src: s, Dst: d, Proto: protoTCP, SrcPort: AnyPort, DstPort: AnyPort, TCPFlagsMask: tcpSYN | tcpACK, TCPFlagsValue: tcpSYN}
						rest := ACLRule{Action: ACLDeny, Src: s, Dst: d, Proto: protoTCP, SrcPort: AnyPort, DstPort: AnyPort}
						rules = append(rules, syn, rest)
					}
				}
				rules = append(rules, r)
			}
		}
	}
	return rules
}

func inZones(list []string, zone string) bool {
	return slices.Contains(list, policy.AnyZone) || zone != "" && slices.Contains(list, zone)
}

// zoneSet is a zone's address set in a table.
func (c *fwCompiler) zoneSet(table uint32, zone string) []netip.Prefix {
	return c.sets[table][zone]
}

// preamble lets infrastructure traffic through in one direction (ADR-0027 §4).
func (c *fwCompiler) preamble(table uint32, input bool) []ACLRule {
	any := []netip.Prefix{all4, all6}
	own := normalise(c.own[table])
	var r []ACLRule
	// DHCP in both directions: the appliance is a DHCP client on some interfaces (replies 67→68
	// in, requests 68→67 out) and a DHCP server on others (broadcast requests 68→67 in, offers
	// 67→68 out; lab, 2026-11-27).
	dhcp := []service{{protoUDP, PortRange{67, 67}, PortRange{68, 68}}, {protoUDP, PortRange{68, 68}, PortRange{67, 67}}}
	if input {
		r = emit(r, ACLPermit, any, own, anyService)
		r = emit(r, ACLPermit, any, []netip.Prefix{linkLocalMcast4, linkLocalMcast6}, anyService)
		r = emit(r, ACLPermit, []netip.Prefix{all4}, []netip.Prefix{all4}, dhcp)
	} else {
		r = emit(r, ACLPermit, own, any, anyService)
		r = emit(r, ACLPermit, any, []netip.Prefix{linkLocalMcast4, linkLocalMcast6}, anyService)
		r = emit(r, ACLPermit, []netip.Prefix{all4}, []netip.Prefix{all4}, dhcp)
	}
	r = emit(r, ACLPermit, []netip.Prefix{all6}, []netip.Prefix{all6}, []service{{protoICMP6, PortRange{133, 137}, PortRange{0, 255}}})
	// ICMP errors, both directions (ADR-0027 addendum 2026-12-03). The ACL plugin's sessions do
	// not cover the error about a flow (a separate packet), so without these path-MTU discovery
	// ("fragmentation needed", "packet too big"), traceroute and port-unreachable answers to
	// allowed flows are dropped (found by the FW-07 conformance suite). Errors cannot open a
	// session; the session engine (FW-08) will also check the embedded header.
	r = emit(r, ACLPermit, []netip.Prefix{all4}, []netip.Prefix{all4}, icmpErrors4)
	r = emit(r, ACLPermit, []netip.Prefix{all6}, []netip.Prefix{all6}, icmpErrors6)
	return r
}

// ICMP error messages: IPv4 destination unreachable (3, includes "fragmentation needed"), time
// exceeded (11), parameter problem (12); IPv6 destination unreachable (1), packet too big (2),
// time exceeded (3), parameter problem (4). For ICMP the ACL's ports are type and code.
var (
	icmpErrors4 = []service{
		{protoICMP, PortRange{3, 3}, PortRange{0, 255}},
		{protoICMP, PortRange{11, 12}, PortRange{0, 255}},
	}
	linkLocal6  = netip.MustParsePrefix("fe80::/10")
	icmpErrors6 = []service{{protoICMP6, PortRange{1, 4}, PortRange{0, 255}}}
)

// Origins of ACL entries that do not come from a policy rule (ADR-0030 §1).
const (
	// OriginProtection is the zone protection's source filter (FW-06, ADR-0041).
	OriginProtection = "protection"
	OriginPreamble   = "preamble"
	OriginDefault    = "default"
	// OriginAccess restricts unauthorized devices of a controlled zone (ADR-0112).
	OriginAccess = "access"
	OriginIntra  = "intra:" // + zone
)

// aclPiece is the part of an interface ACL that one policy rule (or built-in part) produces.
type aclPiece struct {
	origin string
	rules  []ACLRule
	// app is the rule when it names applications (ADR-0034): enforced by gdpi after
	// classification; in the interface ACL an allow stays as a pending permit and a deny is left
	// out.
	app *policy.Rule
}

// interfacePieces compiles the input and output ACL of one interface as pieces, in order
// (ADR-0027 §1, §5).
func (c *fwCompiler) interfacePieces(i Interface) (in, out []aclPiece) {
	zone := c.zoneOf[i.Name]
	// Spoofed and impossible sources are dropped before anything else, even toward the appliance.
	if p := c.zones[zone].Protection; zone != "" && p != nil {
		if src := protectedSources(p.BlockBogons, p.BlockPrivate); len(src) > 0 {
			in = append(in, aclPiece{origin: OriginProtection, rules: emit(nil, ACLDeny, src, []netip.Prefix{all4, all6}, anyService)})
		}
	}
	in = append(in, c.hairpinPieces(i, zone)...)
	in = append(in, aclPiece{origin: OriginPreamble, rules: c.preamble(i.Table, true)})
	out = append(out, aclPiece{origin: OriginPreamble, rules: c.preamble(i.Table, false)})
	any := []netip.Prefix{all4, all6}
	for k := range c.pol.Rules {
		r := &c.pol.Rules[k]
		if !r.Enabled {
			continue
		}
		var app *policy.Rule
		if len(r.Apps) > 0 {
			app = r
		}
		act, svcs := actionOf(r.Action), c.services(r.Services)
		src, dst := c.addresses(r.Src), c.addresses(r.Dst)
		if len(r.Users) > 0 {
			// The rule's sources narrowed to where its users are logged in now (ADR-0050).
			src = intersect(src, c.userPrefixes(r.Users))
			if len(src) == 0 {
				continue // nobody of the rule's users is logged in: the rule matches nothing
			}
		}
		// Input: the interface is the source zone; the destination zone is by address. Under
		// network access control the rule applies to authorized devices only (ADR-0112 §3).
		inSrc := src
		if c.nac[zone] {
			inSrc = intersect(src, c.allowed)
		}
		if inZones(r.From, zone) && len(inSrc) > 0 {
			src := inSrc
			var rules []ACLRule
			if slices.Contains(r.To, policy.AnyZone) {
				rules = emit(rules, act, src, dst, svcs)
			} else {
				for _, to := range r.To {
					rules = emit(rules, act, src, intersect(dst, c.zoneSet(i.Table, to)), svcs)
				}
			}
			in = append(in, aclPiece{origin: r.ID, rules: rules, app: app})
		}
		// Output: the interface is the destination zone; the source zone is by address.
		if inZones(r.To, zone) {
			var rules []ACLRule
			if slices.Contains(r.From, policy.AnyZone) {
				rules = emit(rules, act, src, dst, svcs)
			} else {
				for _, from := range r.From {
					rules = emit(rules, act, intersect(src, c.zoneSet(i.Table, from)), dst, svcs)
				}
			}
			out = append(out, aclPiece{origin: r.ID, rules: rules, app: app})
		}
	}
	if zone != "" {
		intra := actionOf(c.zones[zone].IntraZoneAction)
		if c.zones[zone].IntraZoneAction == "" {
			intra = ACLReflect
		}
		// IPv6 link-local addresses never leave their link: on the zone's interface they are the
		// appliance and the zone's hosts (router discovery points clients at the link-local
		// address, ADR-0074).
		own := append(slices.Clone(c.zoneSet(i.Table, zone)), linkLocal6)
		in = append(in, aclPiece{origin: OriginIntra + zone, rules: emit(nil, intra, any, own, anyService)})
		out = append(out, aclPiece{origin: OriginIntra + zone, rules: emit(nil, intra, own, any, anyService)})
	}
	def := actionOf(c.pol.Defaults.InterZoneAction)
	if c.nac[zone] {
		// The zone default for authorized devices; everyone else is restricted to the appliance
		// (the preamble) and the zone itself (ADR-0112 §3).
		if len(c.allowed) > 0 {
			in = append(in, aclPiece{origin: OriginDefault, rules: emit(nil, def, c.allowed, any, anyService)})
		}
		in = append(in, aclPiece{origin: OriginAccess, rules: emit(nil, ACLDeny, any, any, anyService)})
	} else {
		in = append(in, aclPiece{origin: OriginDefault, rules: emit(nil, def, any, any, anyService)})
	}
	out = append(out, aclPiece{origin: OriginDefault, rules: emit(nil, def, any, any, anyService)})
	return in, out
}

// accessControl prepares network access control (ADR-0112): the controlled zones, and the
// sources allowed out of them (authorized devices and exempt objects).
func (c *fwCompiler) accessControl(cfg *appconfig.Config, authorized func() []netip.Addr) {
	if cfg.Identity == nil || cfg.Identity.AccessControl == nil {
		return
	}
	a := cfg.Identity.AccessControl
	c.nac = map[string]bool{}
	for _, z := range a.Zones {
		c.nac[z] = true
	}
	var allowed []netip.Prefix
	if len(a.Exempt) > 0 {
		allowed = append(allowed, c.resolve(a.Exempt, false)...)
	}
	if authorized != nil {
		for _, ad := range authorized() {
			ad = ad.Unmap()
			allowed = append(allowed, netip.PrefixFrom(ad, ad.BitLen()))
		}
	}
	c.allowed = normalise(allowed)
}

// identitySource reports whether something tells the appliance who is at an address, so rules
// with users can match (ADR-0050): RADIUS accounting, the directory's VPN and PPPoE logins, or
// the captive portal.
func identitySource(cfg *appconfig.Config) bool {
	id := cfg.Identity
	if id == nil {
		return false
	}
	return id.RADIUSAccounting != nil || len(id.Users) > 0 || (id.AccessControl != nil && id.AccessControl.Portal != nil)
}

// flatten joins pieces into an interface ACL. A rule with applications is pending: an allow is
// kept (every application passes until gdpi classifies it), a deny is left out (the later rules
// decide the first packets; gdpi blocks the application). ADR-0034 §1.
func flatten(pieces []aclPiece) (rules []ACLRule, origin []string) {
	for _, p := range pieces {
		if p.app != nil && p.app.Action != policy.ActionAllow {
			continue
		}
		rules = append(rules, p.rules...)
		for range p.rules {
			origin = append(origin, p.origin)
		}
	}
	return rules, origin
}

// interfaceACLs compiles the input and output ACL of one interface (ADR-0027 §1, §5). The origin
// slices say, per entry, which policy rule (by id) or built-in part produced it.
func (c *fwCompiler) interfaceACLs(i Interface) (in, out []ACLRule, inOrigin, outOrigin []string) {
	pin, pout := c.interfacePieces(i)
	in, inOrigin = flatten(pin)
	out, outOrigin = flatten(pout)
	return in, out, inOrigin, outOrigin
}

// Source ranges a zone protection drops (FW-06, ADR-0041). Bogons are the RFC 6890 special-purpose
// ranges no packet from a network may carry as its source; IPv6 link-local stays allowed (NDP).
var (
	bogonSources = mustPrefixes("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::1/128", "::ffff:0:0/96", "100::/64", "2001:db8::/32", "ff00::/8")
	privateSources = mustPrefixes("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

func protectedSources(bogons, private bool) []netip.Prefix {
	var out []netip.Prefix
	if bogons {
		out = append(out, bogonSources...)
	}
	if private {
		out = append(out, privateSources...)
	}
	return out
}

// compileProtection enables reverse-path filtering on the interfaces of zones that ask for it.
// A DHCP-client interface is skipped: before it has a route, the DHCP server's replies would fail
// the check.
func (c *fwCompiler) compileProtection() {
	for n, zone := range c.zoneOf {
		p := c.zones[zone].Protection
		if zone == "" || p == nil || p.AntiSpoofing == "" {
			continue
		}
		if c.st.Interfaces[n].DHCP {
			c.probs = append(c.probs, warning("/policy/zones", "dataplane.urpf_dhcp",
				"zone %q: anti-spoofing is not applied to %s, which gets its address by DHCP", zone, n))
			continue
		}
		c.st.URPF[n] = p.AntiSpoofing
	}
}

// unresolved reports the type of an FQDN or MAC object (or group member) that currently has no
// address for one of its values; "" when every value has one.
func (c *fwCompiler) unresolved(name string, depth int) policy.AddressType {
	a, ok := c.addrs[name]
	if !ok || depth > 16 {
		return ""
	}
	switch a.Type {
	case policy.AddressFQDN:
		for _, v := range a.Values {
			if c.fqdn == nil || len(c.fqdn(strings.TrimSuffix(strings.TrimSpace(v), "."))) == 0 {
				return a.Type
			}
		}
	case policy.AddressMAC:
		for _, v := range a.Values {
			if c.mac == nil || len(c.mac(v)) == 0 {
				return a.Type
			}
		}
	case policy.AddressFeed:
		for _, v := range a.Values {
			if c.feed == nil || len(c.feed(strings.TrimSpace(v))) == 0 {
				return a.Type
			}
		}
	case policy.AddressGroup:
		for _, m := range a.Members {
			if t := c.unresolved(m, depth+1); t != "" {
				return t
			}
		}
	}
	return ""
}

// devicePrefixes returns the host prefixes of the MAC objects among names (and their groups).
func (c *fwCompiler) devicePrefixes(names []string) []netip.Prefix {
	var out []netip.Prefix
	var walk func(string, int)
	walk = func(n string, depth int) {
		a, ok := c.addrs[n]
		if !ok || depth > 16 || c.mac == nil {
			return
		}
		switch a.Type {
		case policy.AddressMAC:
			for _, v := range a.Values {
				for _, ip := range c.mac(v) {
					out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
				}
			}
		case policy.AddressGroup:
			for _, m := range a.Members {
				walk(m, depth+1)
			}
		}
	}
	for _, n := range names {
		walk(n, 0)
	}
	return normalise(out)
}

// deviceMACs returns the MAC addresses of the MAC objects among names (and their groups).
func (c *fwCompiler) deviceMACs(names []string) [][6]byte {
	var out [][6]byte
	var walk func(string, int)
	walk = func(n string, depth int) {
		a, ok := c.addrs[n]
		if !ok || depth > 16 {
			return
		}
		switch a.Type {
		case policy.AddressMAC:
			for _, v := range a.Values {
				if hw, err := net.ParseMAC(v); err == nil && len(hw) == 6 {
					out = append(out, [6]byte(hw))
				}
			}
		case policy.AddressGroup:
			for _, m := range a.Members {
				walk(m, depth+1)
			}
		}
	}
	for _, n := range names {
		walk(n, 0)
	}
	slices.SortFunc(out, func(a, b [6]byte) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// routingBFD reports whether any BGP neighbor or OSPF area uses BFD.
func routingBFD(cfg *appconfig.Config) bool {
	if b := cfg.Network.Routing.BGP; b != nil {
		for _, n := range b.Neighbors {
			if n.BFD {
				return true
			}
		}
	}
	if o := cfg.Network.Routing.OSPF; o != nil {
		for _, a := range o.Areas {
			if a.BFD {
				return true
			}
		}
	}
	return false
}

// userPrefixes returns host prefixes for the addresses where any of names is logged in.
func (c *fwCompiler) userPrefixes(names []string) []netip.Prefix {
	if c.users == nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range c.users(names) {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}
