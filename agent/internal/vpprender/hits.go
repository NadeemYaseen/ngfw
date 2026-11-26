package vpprender

import (
	"cmp"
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
}

func newAppliedRules(cfg *appconfig.Config, st *State) *appliedRules {
	a := &appliedRules{origins: st.ACLOrigins, names: map[string]string{}}
	if cfg != nil && cfg.Policy != nil {
		for _, r := range cfg.Policy.Rules {
			if r.Enabled {
				a.order = append(a.order, r.ID)
				a.names[r.ID] = r.Name
			}
		}
	}
	return a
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
	out = append(out, hit(OriginPreamble, "Appliance and infrastructure traffic"), hit(OriginDefault, "Default inter-zone action"))
	return out
}
