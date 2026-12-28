package api

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"time"

	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/pkg/policy"
)

// CGNAT keeps no per-session log: a subscriber's public address and ports follow from the
// deterministic mapping (RFC 7422). Who used a public address and port at some time is therefore
// answered from the mappings det44 held then. The mappings of today, with the audit log's mapping
// changes undone back to that time, are those mappings (ADR-0140 §6).

// CGNATAnswer names the CGNAT subscriber that owned a public address and port while a mapping
// was in force during the searched time.
type CGNATAnswer struct {
	Subscriber string `json:"subscriber"`
	Address    string `json:"address"`
	FirstPort  uint16 `json:"first_port"`
	LastPort   uint16 `json:"last_port"`
	Mapping    string `json:"mapping" jsonschema:"description=The mapping: subscriber prefix > pool prefix"`
	Rule       string `json:"rule,omitempty" jsonschema:"description=The cgnat rule, when the mapping is still configured"`
	// From and To bound the part of the searched time the mapping was in force (unix ms).
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// CGNATHistory is the CGNAT part of a NAT log search.
type CGNATHistory struct {
	Answers []CGNATAnswer `json:"answers"`
	// Complete is false when the audit log no longer reaches back to the start of the searched
	// time (rotated away): mappings changed before what it holds are not known.
	Complete bool `json:"complete"`
}

type mappingSpan struct {
	m        policy.CGNATMapping
	from, to int64 // unix ms the mapping was in force within the window
}

// mappingKey identifies a mapping by its prefixes.
func mappingKey(m policy.CGNATMapping) string { return m.Inside.String() + ">" + m.Outside.String() }

// cgnatMappingsDuring returns the mappings in force at some time in [from, to] (unix ms), with
// the part of the window each covered. current is what det44 holds now; walk calls its function
// for the audit entries, newest first (audit.Log.Walk). complete is false when the entries end
// before the window's start, so mappings changed earlier are unknown.
func cgnatMappingsDuring(current []policy.CGNATMapping, from, to int64, now time.Time, walk func(func(audit.Entry) bool) error) ([]mappingSpan, bool, error) {
	// Walk back in time from now. live holds the mappings in force at the walk's point in time,
	// each with the end of its span.
	live := map[string]mappingSpan{}
	for _, m := range current {
		live[mappingKey(m)] = mappingSpan{m: m, to: now.UnixMilli()}
	}
	var spans []mappingSpan
	closeSpan := func(s mappingSpan, start int64) {
		// The mapping was in force over [start, s.to]; keep the part inside the window.
		lo, hi := max(start, from), min(s.to, to)
		if lo <= hi {
			s.from, s.to = lo, hi
			spans = append(spans, s)
		}
	}
	complete := false
	err := walk(func(e audit.Entry) bool {
		if e.Time.UnixMilli() < from {
			complete = true
			return false
		}
		if e.Seq == 1 {
			// The first entry ever: nothing was mapped before the log began.
			complete = true
		}
		if e.Action != "nat.cgnat_mapping_added" && e.Action != "nat.cgnat_mapping_removed" {
			return !complete
		}
		m, ok := mappingOf(e.Detail)
		if !ok {
			return !complete
		}
		k, t := mappingKey(m), e.Time.UnixMilli()
		if e.Action == "nat.cgnat_mapping_added" {
			// Before t it was not in force.
			if s, ok := live[k]; ok {
				closeSpan(s, t)
				delete(live, k)
			}
		} else if _, ok := live[k]; !ok {
			// Removed at t: in force before it.
			live[k] = mappingSpan{m: m, to: t}
		}
		return !complete
	})
	if err != nil {
		return nil, false, err
	}
	// What is still live was in force from the window's start (or earlier).
	for _, s := range live {
		closeSpan(s, from)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	return spans, complete, nil
}

func mappingOf(detail json.RawMessage) (policy.CGNATMapping, bool) {
	var d struct {
		Inside  string `json:"inside"`
		Outside string `json:"outside"`
	}
	if json.Unmarshal(detail, &d) != nil {
		return policy.CGNATMapping{}, false
	}
	in, err1 := netip.ParsePrefix(d.Inside)
	out, err2 := netip.ParsePrefix(d.Outside)
	if err1 != nil || err2 != nil {
		return policy.CGNATMapping{}, false
	}
	return policy.CGNATMapping{Inside: in, Outside: out}, true
}

// cgnatHistory answers a NAT log search for a public address and port from the CGNAT mappings
// in force in [from, to]. It returns nil when the appliance has no CGNAT source.
func (s *Server) cgnatHistory(ctx context.Context, public netip.Addr, port uint16, from, to int64) (*CGNATHistory, error) {
	if s.opts.CGNAT == nil || !public.Is4() {
		return nil, nil
	}
	st, err := s.opts.CGNAT.CGNAT(ctx)
	if err != nil {
		return nil, err
	}
	rules := map[string]string{}
	var current []policy.CGNATMapping
	for _, m := range st.Mappings {
		in, err1 := netip.ParsePrefix(m.Subscribers)
		out, err2 := netip.ParsePrefix(m.Pool)
		if err1 != nil || err2 != nil {
			continue
		}
		pm := policy.CGNATMapping{Inside: in, Outside: out}
		rules[mappingKey(pm)] = m.Rule
		if m.Installed {
			current = append(current, pm)
		}
	}
	spans, complete, err := cgnatMappingsDuring(current, from, to, time.Now(), s.opts.Audit.Walk)
	if err != nil {
		return nil, err
	}
	h := &CGNATHistory{Answers: []CGNATAnswer{}, Complete: complete}
	for _, sp := range spans {
		if b, ok := sp.m.Reverse(public, port); ok {
			h.Answers = append(h.Answers, CGNATAnswer{Subscriber: b.Subscriber.String(), Address: b.Address.String(),
				FirstPort: b.First, LastPort: b.Last, Mapping: mappingKey(sp.m), Rule: rules[mappingKey(sp.m)], From: sp.from, To: sp.to})
		}
	}
	return h, nil
}
