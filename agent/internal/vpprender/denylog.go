package vpprender

import (
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// DenyLog is gfw's logging of denied connections (ADR-0056): on while some ACL entry is
// logged, with the logged entries of each interface's ACLs.
type DenyLog struct {
	Enabled bool
	Points  map[AppPolicyKey]DenyLogPoint
}

// DenyLogPoint is the ACL bound at an interface and direction and its entries whose denies
// are logged (indexes into the ACL).
type DenyLogPoint struct {
	ACL     string
	Entries []uint32
}

func (p DenyLogPoint) equal(o DenyLogPoint) bool {
	return p.ACL == o.ACL && slices.Equal(p.Entries, o.Entries)
}

func (d DenyLog) clone() DenyLog {
	c := DenyLog{Enabled: d.Enabled, Points: make(map[AppPolicyKey]DenyLogPoint, len(d.Points))}
	for k, v := range d.Points {
		c.Points[k] = DenyLogPoint{ACL: v.ACL, Entries: slices.Clone(v.Entries)}
	}
	return c
}

// loggedOrigins returns the ACL entry origins whose denies are logged: deny and reject rules
// with a log mode, and the default and intra-zone actions when defaults.log is set. The modes
// start, end and both mean the same for a denied attempt.
func loggedOrigins(p *policy.Policy) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	for _, r := range p.Rules {
		if r.Enabled && r.Action != policy.ActionAllow && r.Log != "" && r.Log != policy.LogNone {
			out[r.ID] = true
		}
	}
	if p.Defaults.Log != "" && p.Defaults.Log != policy.LogNone {
		out[OriginDefault] = true
		for _, z := range p.Zones {
			out[OriginIntra+z.Name] = true
		}
	}
	return out
}

// compileDenyLog marks, per interface ACL, the deny entries of logged origins. It runs after
// the firewall compiler (ACLs, ACLOrigins).
func compileDenyLog(cfg *appconfig.Config, st *State) {
	st.DenyLog = DenyLog{Points: map[AppPolicyKey]DenyLogPoint{}}
	logged := loggedOrigins(cfg.Policy)
	if len(logged) == 0 {
		return
	}
	for _, n := range sortedKeys(st.Interfaces) {
		i := st.Interfaces[n]
		for _, out := range []bool{false, true} {
			tag := i.InACL
			if out {
				tag = i.OutACL
			}
			if tag == "" {
				continue
			}
			origins, entries := st.ACLOrigins[tag], st.ACLs[tag]
			var marked []uint32
			for k, e := range entries {
				if k < len(origins) && e.Action == ACLDeny && logged[origins[k]] {
					marked = append(marked, uint32(k))
				}
			}
			if len(marked) > 0 {
				st.DenyLog.Points[AppPolicyKey{Interface: n, Output: out}] = DenyLogPoint{ACL: tag, Entries: marked}
			}
		}
	}
	st.DenyLog.Enabled = len(st.DenyLog.Points) > 0
}

// lowerDenyLog drops deny logging when VPP has no gfw plugin: enforcement is unchanged, only
// the records are missing (ADR-0056 §6).
func lowerDenyLog(want *State, noGFW bool) bool {
	if !noGFW || !want.DenyLog.Enabled {
		return false
	}
	want.DenyLog = DenyLog{Points: map[AppPolicyKey]DenyLogPoint{}}
	return true
}

// DeniedRule maps the ACL entry a gfw deny record names to its origin in the applied
// configuration: a policy rule id, or default, intra:<zone>, preamble. index resolves an ACL
// tag to its VPP acl_index. "" when unknown (an ACL changed since the record was sent).
func (r *Renderer) DeniedRule(aclIndex, entry uint32, index func(tag string) (uint32, bool)) string {
	a := r.origins.Load()
	if a == nil {
		return ""
	}
	// gfw v2 denies by a pair's default without an entry (FW-09): the zones name it.
	if entry == ^uint32(0) {
		for tag, zs := range a.v2PairOf {
			if i, ok := index(tag); ok && i == aclIndex {
				if zs[0] == zs[1] {
					return OriginIntra + zs[0]
				}
				return OriginDefault
			}
		}
		return OriginDefault
	}
	for tag, origins := range a.origins {
		if i, ok := index(tag); ok && i == aclIndex {
			if int(entry) < len(origins) {
				return origins[entry]
			}
			return ""
		}
	}
	return ""
}
