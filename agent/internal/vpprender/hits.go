package vpprender

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Counter is a match counter of one ACL entry.
type Counter struct{ Packets, Bytes uint64 }

// RuleHit is the use of one policy rule (or built-in part) since VPP started (ADR-0030 §1).
type RuleHit struct {
	// ID is the policy rule id, or preamble, default, intra:<zone>.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Packets that matched the rule rather than an existing session: the packets that opened
	// connections for allow rules, the packets dropped for deny rules.
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
	// InPackets and OutPackets are the counts at the input and output enforcement points.
	// Packets is the larger: a connection passes both points (ADR-0027 §1), and a port forward
	// only matches at the output point (ADR-0028 §1).
	InPackets  uint64 `json:"in_packets"`
	OutPackets uint64 `json:"out_packets"`
	// AppBlocked is the number of flows an application rule blocked once gdpi classified them
	// (ADR-0034). It counts flows, not packets: their first packets passed as pending.
	AppBlocked uint64 `json:"app_blocked,omitempty"`
}

// appliedRules is what hit counting needs from the last applied configuration.
type appliedRules struct {
	origins map[string][]string // ACL tag → origin per entry
	order   []string            // policy rule ids in policy order
	names   map[string]string
	// For rule attribution of flows (MatchRule): the ACLs, each interface's input ACL tag, and
	// the rules with applications (decided by gdpi, not by the ACL).
	acls  map[string][]ACLRule
	inACL map[string]string
	apps  map[string]bool
	// The QoS classes and the rules that use each (ADR-0057).
	qos      map[uint16]QoSClass
	qosRules map[uint16][]string
	// The queue table and each queue class's queue name (ADR-0066 §1), as enforced.
	queues     map[netip.Prefix]uint16
	queueNames map[uint16]string
	queueLens  []int // prefix lengths in the table, longest first
	// The IPS profile names by index (ADR-0054, ADR-0090).
	profiles []string
	// gfw v2's zone names by index (ADR-0130).
	v2Zones []string
	// While gfw v2 enforces (ADR-0139): each zoned interface's zone, the pair ACLs, and each
	// pair ACL's zones (MatchRule, DeniedRule).
	v2Enforce bool
	v2ZoneOf  map[string]string
	v2Pairs   map[[2]string]string
	v2PairOf  map[string][2]string
}

func newAppliedRules(cfg *appconfig.Config, st *State) *appliedRules {
	a := &appliedRules{origins: st.ACLOrigins, names: map[string]string{}, acls: st.ACLs, inACL: map[string]string{}, apps: map[string]bool{},
		qos: st.QoS.Classes, qosRules: st.QoS.Rules, queues: st.QoS.Queues, queueNames: map[uint16]string{}, v2Zones: st.GfwV2.ZoneNames}
	for n, i := range st.QoS.QueueClass {
		a.queueNames[i] = n
	}
	lens := map[int]bool{}
	for p := range st.QoS.Queues {
		lens[p.Bits()] = true
	}
	for l := 32; l >= 0; l-- {
		if lens[l] {
			a.queueLens = append(a.queueLens, l)
		}
	}
	if cfg != nil && cfg.Policy != nil {
		for _, r := range cfg.Policy.Rules {
			if r.Enabled {
				a.order = append(a.order, r.ID)
				a.names[r.ID] = r.Name
				if len(r.Apps) > 0 {
					a.apps[r.ID] = true
				}
			}
		}
	}
	for n, i := range st.Interfaces {
		if i.InACL != "" {
			a.inACL[n] = i.InACL
		}
	}
	if st.GfwV2.Mode == GfwV2Enforce {
		a.v2Enforce = true
		a.v2ZoneOf, a.v2Pairs, a.v2PairOf = map[string]string{}, map[[2]string]string{}, map[string][2]string{}
		for n, z := range st.GfwV2.Zones {
			if int(z) < len(st.GfwV2.ZoneNames) {
				a.v2ZoneOf[n] = st.GfwV2.ZoneNames[z]
			}
		}
		for k, p := range st.GfwV2.Pairs {
			if int(k.Src) < len(st.GfwV2.ZoneNames) && int(k.Dst) < len(st.GfwV2.ZoneNames) {
				zs := [2]string{st.GfwV2.ZoneNames[k.Src], st.GfwV2.ZoneNames[k.Dst]}
				a.v2Pairs[zs] = p.ACL
				if p.ACL != "" {
					a.v2PairOf[p.ACL] = zs
				}
			}
		}
	}
	if cfg != nil {
		for _, p := range cfg.Security.IPSProfiles {
			a.profiles = append(a.profiles, p.Name)
		}
	}
	return a
}

// IPSProfileName returns the name of the IPS profile at index i as last applied; "" unknown.
func (r *Renderer) IPSProfileName(i uint8) string {
	if a := r.origins.Load(); a != nil && int(i) < len(a.profiles) {
		return a.profiles[i]
	}
	return ""
}

// MatchRule returns the policy rule whose ACL entry a new connection matches first at the input
// of interface inIf, as last applied: the rule that allowed (or denied) it. "" when a built-in
// part matched (preamble, intra-zone, default) or nothing is known. Entries of rules with
// applications are skipped: gdpi decides those per application, which the ACL cannot tell, so
// such a connection is attributed to the rule that applies without them.
func (r *Renderer) MatchRule(inIf, outIf string, proto uint8, src, dst netip.Addr, sport, dport uint16) string {
	a := r.origins.Load()
	if a == nil {
		return ""
	}
	tag := a.inACL[inIf]
	// While gfw v2 enforces, a zoned interface's connections are decided by their zone pair's
	// ACL (ADR-0139); stage 1 holds only what v2 has no equivalent for.
	if from, ok := a.v2ZoneOf[inIf]; a.v2Enforce && ok {
		to, ok := a.v2ZoneOf[outIf]
		if !ok {
			return ""
		}
		tag = a.v2Pairs[[2]string{from, to}]
	}
	entries, origins := a.acls[tag], a.origins[tag]
	src, dst = src.Unmap(), dst.Unmap()
	for k, e := range entries {
		if k >= len(origins) {
			break
		}
		if a.apps[origins[k]] || !e.matches(proto, src, dst, sport, dport) {
			continue
		}
		if _, ok := a.names[origins[k]]; ok {
			return origins[k]
		}
		return ""
	}
	return ""
}

// matches reports whether a packet's 5-tuple matches the entry. ICMP type/code are not in flow
// records, so ports are compared for TCP, UDP and SCTP only.
func (e ACLRule) matches(proto uint8, src, dst netip.Addr, sport, dport uint16) bool {
	if e.Proto != 0 && e.Proto != proto {
		return false
	}
	if !e.Src.Contains(src) || !e.Dst.Contains(dst) {
		return false
	}
	switch proto {
	case protoTCP, protoUDP, protoSCTP:
		return sport >= e.SrcPort.First && sport <= e.SrcPort.Last && dport >= e.DstPort.First && dport <= e.DstPort.Last
	}
	return true
}

// RuleHits folds ACL entry counters into per-rule hits. index maps an ACL tag to its VPP
// acl_index; counters are by acl_index then entry. appBlocked is gdpi's block count per policy
// rule id (nil without gdpi).
func (r *Renderer) RuleHits(counters map[uint32][]Counter, index func(tag string) (uint32, bool), appBlocked map[string]uint64) []RuleHit {
	a := r.origins.Load()
	if a == nil {
		return []RuleHit{}
	}
	type sides struct{ in, out Counter }
	by := map[string]*sides{}
	for tag, origins := range a.origins {
		idx, ok := index(tag)
		if !ok {
			continue
		}
		cs := counters[idx]
		for k, origin := range origins {
			if k >= len(cs) {
				break
			}
			s := by[origin]
			if s == nil {
				s = &sides{}
				by[origin] = s
			}
			side := &s.out
			if strings.HasPrefix(tag, TagPrefix+"in:") {
				side = &s.in
			}
			side.Packets += cs[k].Packets
			side.Bytes += cs[k].Bytes
		}
	}
	hit := func(id, name string) RuleHit {
		h := RuleHit{ID: id, Name: name, AppBlocked: appBlocked[id]}
		if s := by[id]; s != nil {
			h.InPackets, h.OutPackets = s.in.Packets, s.out.Packets
			best := s.in
			if s.out.Packets > s.in.Packets {
				best = s.out
			}
			h.Packets, h.Bytes = best.Packets, best.Bytes
		}
		return h
	}
	out := make([]RuleHit, 0, len(a.order)+3)
	for _, id := range a.order {
		out = append(out, hit(id, a.names[id]))
	}
	var intra []string
	for id := range by {
		if strings.HasPrefix(id, OriginIntra) {
			intra = append(intra, id)
		}
	}
	slices.SortFunc(intra, cmp.Compare[string])
	for _, id := range intra {
		out = append(out, hit(id, "Intra-zone action ("+strings.TrimPrefix(id, OriginIntra)+")"))
	}
	if _, ok := by[OriginProtection]; ok {
		out = append(out, hit(OriginProtection, "Zone protection (spoofed sources dropped)"))
	}
	out = append(out, hit(OriginPreamble, "Appliance and infrastructure traffic"), hit(OriginDefault, "Default inter-zone action"))
	return out
}
