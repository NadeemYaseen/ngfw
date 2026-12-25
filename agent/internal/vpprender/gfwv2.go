package vpprender

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// gfw v2: zone-pair sessions on VPP's SFDP (FW-08, ADR-0130). In v2-shadow, stage 1 (the
// interface ACLs) keeps enforcing; gfw judges every connection once, by its zone pair, and
// records what it would have denied.

// GfwV2 modes, as gfw.api has them.
const (
	GfwV2Off     uint8 = 0
	GfwV2Shadow  uint8 = 1
	GfwV2Enforce uint8 = 2
)

// GfwV2MaxZones is the number of zones gfw v2 holds (indexes 0 .. 62).
const GfwV2MaxZones = 63

// GfwV2ZoneNone unbinds an interface (gfw.api).
const GfwV2ZoneNone uint8 = 255

// GfwV2 is gfw v2's configuration.
type GfwV2 struct {
	Mode uint8
	// Timeouts are SFDP's established (UDP, ICMP), tcp-established and security (TCP closing)
	// timeouts in seconds.
	Timeouts [3]uint32
	// Zones maps zoned interfaces to their zone index.
	Zones map[string]uint8
	// Pairs are the zone pairs' policies.
	Pairs map[GfwV2PairKey]GfwV2Pair
	// ZoneNames names the zone indexes (compile only; not read back).
	ZoneNames []string
	// Flood is the zones' flood protection, by zone index (FW-06, ADR-0134).
	Flood map[uint8]GfwV2Flood
	// ALGOff are the ALGs turned off (GfwV2ALGFTP, GfwV2ALGTFTP; ADR-0138).
	ALGOff uint8
	// AfterNAT are the zoned interfaces whose arriving IPv4 gfw judges after nat44-ed
	// translates it: NAT outside interfaces (ADR-0139 §2).
	AfterNAT map[string]bool
	// StageOne is what stage 1 keeps on each zoned interface while v2 enforces (ADR-0139 §3):
	// the entries v2 has no equivalent for, ahead of a permit for the rest; an interface
	// without any is not in it (compile only; not read back).
	StageOne map[string]stageOneACL
}

// stageOneACL is an interface's reduced input ACL under engine v2.
type stageOneACL struct {
	rules  []ACLRule
	origin []string
}

// gfw v2's ALGs, as gfw.api's alg_off has them.
const (
	GfwV2ALGFTP  uint8 = 1 << 0
	GfwV2ALGTFTP uint8 = 1 << 1
)

// GfwV2VerdictALG is the verdict of a data connection an ALG expected.
const GfwV2VerdictALG uint8 = 5

// OriginALG names that verdict's origin.
const OriginALG = "alg"

// GfwV2VerdictState is gfw v2's verdict for a TCP connection whose first packet was not a SYN
// (ADR-0139); OriginState names it.
const (
	GfwV2VerdictState = 6
	OriginState       = "state"
)

// GfwV2Flood is a zone's flood protection as gfw.api has it: [0] SYN, [1] UDP, [2] ICMP;
// Maximum 0 turns a class off.
type GfwV2Flood struct {
	Alarm, Activate, Maximum [3]uint32
	MaxPerSource             uint32
}

// GfwV2PairKey is a source and destination zone.
type GfwV2PairKey struct{ Src, Dst uint8 }

// GfwV2Pair is a zone pair's ACL (tag; "" for none) and its action when nothing matches.
type GfwV2Pair struct {
	ACL          string
	DefaultAllow bool
	// Logged are the ACL's deny entries whose denies gfw logs while v2 enforces, LogDefault a
	// deny by the default (FW-09, ADR-0056's rules).
	Logged     []uint32
	LogDefault bool
}

func (p GfwV2Pair) equal(o GfwV2Pair) bool {
	return p.ACL == o.ACL && p.DefaultAllow == o.DefaultAllow && p.LogDefault == o.LogDefault && slices.Equal(p.Logged, o.Logged)
}

func newGfwV2() GfwV2 {
	return GfwV2{Zones: map[string]uint8{}, Pairs: map[GfwV2PairKey]GfwV2Pair{}, Flood: map[uint8]GfwV2Flood{}, AfterNAT: map[string]bool{}}
}

// v2Flood lowers a zone's flood protection; ok is false when it has none.
func v2Flood(p *policy.ZoneProtection) (f GfwV2Flood, ok bool) {
	if p == nil || p.Flood == nil {
		return f, false
	}
	for i, t := range []*policy.FloodThreshold{p.Flood.SYN, p.Flood.UDP, p.Flood.ICMP} {
		if t != nil && t.Maximum > 0 {
			act := t.Activate
			if act == 0 {
				act = t.Maximum
			}
			f.Alarm[i], f.Activate[i], f.Maximum[i] = t.Alarm, act, t.Maximum
			ok = true
		}
	}
	f.MaxPerSource = p.Flood.MaxSessionsPerSource
	return f, ok || f.MaxPerSource > 0
}

func (g GfwV2) clone() GfwV2 {
	return GfwV2{Mode: g.Mode, Timeouts: g.Timeouts, Zones: maps.Clone(g.Zones), Pairs: maps.Clone(g.Pairs), ZoneNames: slices.Clone(g.ZoneNames), Flood: maps.Clone(g.Flood), ALGOff: g.ALGOff,
		AfterNAT: maps.Clone(g.AfterNAT), StageOne: maps.Clone(g.StageOne)}
}

// v2Tag is a zone pair's ACL tag.
func v2Tag(src, dst string) string { return TagPrefix + "v2:" + src + ">" + dst }

func sortedPairKeys(m map[GfwV2PairKey]GfwV2Pair) []GfwV2PairKey {
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b GfwV2PairKey) int {
		if a.Src != b.Src {
			return int(a.Src) - int(b.Src)
		}
		return int(a.Dst) - int(b.Dst)
	})
	return keys
}

// v2Timeouts maps ADR-0065's timeouts onto SFDP's: UDP and ICMP share "established" (the longer
// of the two), TCP closing is "security".
func v2Timeouts(p *policy.Policy) [3]uint32 {
	t := policy.SessionTimeouts{}
	if p.Defaults.SessionTimeouts != nil {
		t = *p.Defaults.SessionTimeouts
	}
	or := func(v, d uint32) uint32 {
		if v == 0 {
			return d
		}
		return v
	}
	return [3]uint32{max(or(t.UDP, policy.DefaultUDP), or(t.ICMP, policy.DefaultICMP)),
		or(t.TCPEstablished, policy.DefaultTCPEstablished), or(t.TCPClosing, policy.DefaultTCPClosing)}
}

// compileGfwV2 compiles the zone pairs (ADR-0130 §2). It runs after the interface ACLs, with
// the same compiler: each pair's ACL holds what the source zone's input ACL holds for traffic
// to the destination zone (protection, preamble, the rules from the one zone to the other, in
// policy order), so verdicts compare one to one in shadow mode.
func (c *fwCompiler) compileGfwV2(cfg *appconfig.Config) {
	logged := loggedOrigins(cfg.Policy) // the deny log's rules (ADR-0056), for v2 enforcing
	st := c.st
	st.GfwV2 = newGfwV2()
	// Flood protection rides on v2's sessions (ADR-0134): configured on a zone, it runs v2 in
	// shadow mode even with engine v1.
	flood := false
	for _, z := range c.pol.Zones {
		if _, ok := v2Flood(z.Protection); ok {
			flood = true
		}
	}
	engine := cfg.Security.FirewallEngine
	if engine != appconfig.FirewallEngineV2Shadow && engine != appconfig.FirewallEngineV2 && !flood {
		return
	}
	// Zones with an interface, by their place in the policy.
	idx := map[string]uint8{}
	var names []string
	for _, z := range c.pol.Zones {
		used := false
		for _, n := range st.ordered() {
			if c.zoneOf[n] == z.Name {
				used = true
				break
			}
		}
		if !used {
			continue
		}
		if len(names) == GfwV2MaxZones {
			c.probs = append(c.probs, problem("/security/firewall_engine", "dataplane.v2_zones", "gfw v2 holds at most %d zones", GfwV2MaxZones))
			return
		}
		idx[z.Name] = uint8(len(names))
		names = append(names, z.Name)
	}
	// Each zone's table: SFDP keys sessions by routing context, one per zone (ADR-0130 §1).
	table := map[string]uint32{}
	for _, n := range st.ordered() {
		z := c.zoneOf[n]
		if z == "" {
			continue
		}
		t := st.Interfaces[n].Table
		if prev, ok := table[z]; ok && prev != t {
			c.probs = append(c.probs, problem("/security/firewall_engine", "dataplane.v2_zone_tables",
				"zone %s has interfaces in routing tables %d and %d; gfw v2 needs each zone in one table", z, prev, t))
			return
		}
		table[z] = t
		st.GfwV2.Zones[n] = idx[z]
		// nat44-ed translates what arrives on its outside interfaces (output-feature
		// interfaces too) before gfw there (ADR-0139 §2); an interface that is also inside
		// keeps gfw first, for hairpinning.
		if st.NAT.Outputs[n] && !st.NAT.Inside[n] {
			st.GfwV2.AfterNAT[n] = true
		}
		// det44's outside interface likewise: patch 0010 runs det44-out2in before
		// gfw-input-ip4-nat (ADR-0140). Its inside interfaces keep gfw first, on the subscriber.
		if st.NAT.Det.Outside[n] {
			st.GfwV2.AfterNAT[n] = true
		}
	}
	st.GfwV2.Mode = GfwV2Shadow
	if engine == appconfig.FirewallEngineV2 {
		st.GfwV2.Mode = GfwV2Enforce
		c.stageOneUnderV2()
		for _, n := range st.ordered() {
			if i := st.Interfaces[n]; c.zoneOf[n] == "" && !i.l2() && len(i.Addresses) > 0 {
				c.probs = append(c.probs, warning("/security/firewall_engine", "dataplane.v2_unzoned",
					"interface %s has no zone: with engine v2, connections between it and the zones are denied (ADR-0139)", n))
			}
		}
	}
	st.GfwV2.Timeouts = v2Timeouts(c.pol)
	for _, a := range c.pol.Defaults.DisabledALGs {
		switch a {
		case policy.ALGFTP:
			st.GfwV2.ALGOff |= GfwV2ALGFTP
		case policy.ALGTFTP:
			st.GfwV2.ALGOff |= GfwV2ALGTFTP
		}
	}
	st.GfwV2.ZoneNames = names
	for _, z := range names {
		if f, ok := v2Flood(c.zones[z].Protection); ok {
			st.GfwV2.Flood[idx[z]] = f
		}
	}
	for _, src := range names {
		for _, dst := range names {
			rules, origin, def := c.pairACL(src, dst, table[src])
			p := GfwV2Pair{DefaultAllow: def}
			if len(rules) > 0 {
				p.ACL = v2Tag(src, dst)
				st.ACLs[p.ACL], st.ACLOrigins[p.ACL] = rules, origin
				for k, e := range rules {
					if k < len(origin) && e.Action == ACLDeny && logged[origin[k]] {
						p.Logged = append(p.Logged, uint32(k))
					}
				}
			}
			if !def {
				p.LogDefault = logged[OriginDefault]
				if src == dst {
					p.LogDefault = logged[OriginIntra+src]
				}
			}
			st.GfwV2.Pairs[GfwV2PairKey{idx[src], idx[dst]}] = p
		}
	}
}

// pairACL is one zone pair's ACL and default action. Allows are plain permits: gfw judges a
// connection on its first packet, and SFDP's TCP check refuses connections that do not start
// with a SYN.
func (c *fwCompiler) pairACL(src, dst string, table uint32) (rules []ACLRule, origin []string, defaultAllow bool) {
	any := []netip.Prefix{all4, all6}
	var pieces []aclPiece
	if p := c.zones[src].Protection; p != nil {
		if s := protectedSources(p.BlockBogons, p.BlockPrivate); len(s) > 0 {
			pieces = append(pieces, aclPiece{origin: OriginProtection, rules: emit(nil, ACLDeny, s, any, anyService)})
		}
	}
	// Port forwards whose public address is in the destination zone, ahead of the preamble
	// (which admits anything to the appliance): gfw sees them before nat44-ed translates.
	pieces = append(pieces, c.forwardPieces(src, table, func(a netip.Addr) bool { return c.zoneOfAddr(table, a) == dst }, ACLPermit, false)...)
	pieces = append(pieces, aclPiece{origin: OriginPreamble, rules: permits(c.preamble(table, true))})
	for k := range c.pol.Rules {
		r := &c.pol.Rules[k]
		if !r.Enabled || !inZones(r.From, src) || !inZones(r.To, dst) {
			continue
		}
		var app *policy.Rule
		if len(r.Apps) > 0 {
			app = r
		}
		act := ACLDeny
		if r.Action == policy.ActionAllow {
			act = ACLPermit
		}
		s, d := c.addresses(r.Src), c.addresses(r.Dst)
		if len(r.Users) > 0 {
			s = intersect(s, c.userPrefixes(r.Users))
		}
		if c.nac[src] {
			s = intersect(s, c.allowed)
		}
		if len(s) == 0 {
			continue
		}
		pieces = append(pieces, aclPiece{origin: r.ID, rules: emit(nil, act, s, d, c.services(r.Services)), app: app})
	}
	intra := c.zones[src].IntraZoneAction == "" || c.zones[src].IntraZoneAction == policy.ActionAllow
	inter := c.pol.Defaults.InterZoneAction == policy.ActionAllow
	if src == dst {
		defaultAllow = intra
	} else {
		defaultAllow = inter
	}
	if c.nac[src] {
		// Unauthorized devices of a controlled zone reach their own zone only (ADR-0112 §3).
		if src != dst {
			def := ACLDeny
			if inter {
				def = ACLPermit
			}
			if len(c.allowed) > 0 {
				pieces = append(pieces, aclPiece{origin: OriginDefault, rules: emit(nil, def, c.allowed, any, anyService)})
			}
			pieces = append(pieces, aclPiece{origin: OriginAccess, rules: emit(nil, ACLDeny, any, any, anyService)})
		}
	}
	rules, origin = flatten(pieces)
	return rules, origin, defaultAllow
}

// permits turns reflect entries into permits (see pairACL).
func permits(rules []ACLRule) []ACLRule {
	out := slices.Clone(rules)
	for k := range out {
		if out[k].Action == ACLReflect {
			out[k].Action = ACLPermit
		}
	}
	return out
}

// GfwV2Verdict names a gfw v2 verdict in the applied configuration: the zones by name (""
// when unknown), and its origin, the rule id of the matching entry, or for the zone default
// default or intra:<zone>, with the rule's name. index resolves an ACL tag to its acl_index.
func (r *Renderer) GfwV2Verdict(srcZone, dstZone uint8, aclIndex, entry uint32, index func(tag string) (uint32, bool)) (src, dst, origin, name string) {
	a := r.origins.Load()
	if a == nil {
		return "", "", "", ""
	}
	zone := func(i uint8) string {
		if int(i) < len(a.v2Zones) {
			return a.v2Zones[i]
		}
		return ""
	}
	src, dst = zone(srcZone), zone(dstZone)
	if aclIndex == ^uint32(0) {
		if src != "" && src == dst {
			return src, dst, OriginIntra + src, ""
		}
		return src, dst, OriginDefault, ""
	}
	origin = r.DeniedRule(aclIndex, entry, index)
	return src, dst, origin, a.names[origin]
}

// GfwV2ZoneIndex is a zone's gfw v2 index in the applied configuration.
func (r *Renderer) GfwV2ZoneIndex(name string) (uint8, bool) {
	if a := r.origins.Load(); a != nil {
		for i, z := range a.v2Zones {
			if z == name {
				return uint8(i), true
			}
		}
	}
	return 0, false
}

// GfwV2ZoneName names a gfw v2 zone index in the applied configuration ("" when unknown).
func (r *Renderer) GfwV2ZoneName(i uint8) string {
	if a := r.origins.Load(); a != nil && int(i) < len(a.v2Zones) {
		return a.v2Zones[i]
	}
	return ""
}

// stageOneUnderV2 computes what stage 1 keeps on the zoned interfaces once v2 enforces
// (ADR-0139 §3): only the DHCP relay guard, which is per interface where v2 is per zone. The
// interfaces' full ACLs stay in the state until lowering knows VPP has v2.
func (c *fwCompiler) stageOneUnderV2() {
	any := []netip.Prefix{all4, all6}
	c.st.GfwV2.StageOne = map[string]stageOneACL{}
	for n := range c.st.GfwV2.Zones {
		guard := c.relayGuard(c.st.Interfaces[n])
		if len(guard) == 0 {
			continue
		}
		rules, origin := flatten(append(guard, aclPiece{origin: OriginPreamble, rules: emit(nil, ACLPermit, any, any, anyService)}))
		c.st.GfwV2.StageOne[n] = stageOneACL{rules: rules, origin: origin}
	}
}

// cutStageOne replaces the zoned interfaces' stage-1 ACLs by what stage 1 keeps under v2
// (ADR-0139 §3): the DHCP relay guard, under a tag of its own. A full ACL that gdpi matches
// flows against in a lookup context of its own (IPS profiles, QoS classes, deny logging) stays,
// unbound: those features name rules through it, and the ACL plugin refuses to delete an ACL a
// lookup context uses.
func cutStageOne(want *State) {
	inspected := map[string]bool{}
	for _, p := range want.IPSPolicy {
		inspected[p.ACL] = true
	}
	for _, tag := range want.QoS.Points {
		inspected[tag] = true
	}
	for _, p := range want.DenyLog.Points {
		inspected[p.ACL] = true
	}
	for n := range want.GfwV2.Zones {
		i, ok := want.Interfaces[n]
		if !ok {
			continue
		}
		for _, tag := range []string{i.InACL, i.OutACL} {
			if tag != "" && !inspected[tag] {
				delete(want.ACLs, tag)
				delete(want.ACLOrigins, tag)
			}
		}
		i.InACL, i.OutACL = "", ""
		if s, ok := want.GfwV2.StageOne[n]; ok {
			i.InACL = guardTag(n)
			want.ACLs[i.InACL], want.ACLOrigins[i.InACL] = s.rules, s.origin
		}
		want.Interfaces[n] = i
	}
}

// guardTag is the ACL stage 1 keeps on a zoned interface under v2 (the DHCP relay guard).
func guardTag(iface string) string { return TagPrefix + "guard:" + iface }

// lowerGfwV2 drops gfw v2 when VPP has none: v1 enforces as before, nothing is compared (with
// engine v2 too: the interfaces keep their full stage-1 ACLs). With v2 in VPP and engine v2,
// stage 1 is cut down to what v2 does not cover.
func lowerGfwV2(want *State, noV2 bool) bool {
	if !noV2 && want.GfwV2.Mode == GfwV2Enforce {
		cutStageOne(want)
		return false
	}
	if !noV2 || want.GfwV2.Mode == GfwV2Off {
		return false
	}
	for _, p := range want.GfwV2.Pairs {
		if p.ACL != "" {
			delete(want.ACLs, p.ACL)
			delete(want.ACLOrigins, p.ACL)
		}
	}
	want.GfwV2 = newGfwV2()
	return true
}

func (g GfwV2) String() string {
	return fmt.Sprintf("mode %d, %d interfaces, %d pairs", g.Mode, len(g.Zones), len(g.Pairs))
}
