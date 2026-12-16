package snmp

import (
	"slices"
	"sort"
)

// Tree is a sorted snapshot of the subagent's variables; every request of a PDU is answered
// from one Tree, so a table walk sees consistent rows.
type Tree struct{ vars []VarBind }

// NewTree sorts vars by name (later duplicates are dropped).
func NewTree(vars []VarBind) *Tree {
	vs := slices.Clone(vars)
	slices.SortStableFunc(vs, func(a, b VarBind) int { return a.Name.Compare(b.Name) })
	vs = slices.CompactFunc(vs, func(a, b VarBind) bool { return a.Name.Compare(b.Name) == 0 })
	return &Tree{vars: vs}
}

// Len is the number of variables.
func (t *Tree) Len() int { return len(t.vars) }

// Get answers one name of a Get request (RFC 2741 §7.2.3.1).
func (t *Tree) Get(name OID) VarBind {
	i := sort.Search(len(t.vars), func(i int) bool { return t.vars[i].Name.Compare(name) >= 0 })
	if i < len(t.vars) && t.vars[i].Name.Compare(name) == 0 {
		return t.vars[i]
	}
	// noSuchInstance when the object (the name without its last sub-identifier, a table
	// column or a scalar) exists, noSuchObject otherwise.
	if len(name) > 1 {
		parent := name[:len(name)-1]
		j := sort.Search(len(t.vars), func(i int) bool { return t.vars[i].Name.Compare(parent) >= 0 })
		if j < len(t.vars) && t.vars[j].Name.HasPrefix(parent) {
			return VarBind{Name: name, Value: exception(TypeNoSuchInstance)}
		}
	}
	return VarBind{Name: name, Value: exception(TypeNoSuchObject)}
}

// Next answers one search range of a GetNext request (RFC 2741 §7.2.3.2): the first variable
// after the start (or at it, when the range includes it) and before the end.
func (t *Tree) Next(r searchRange) VarBind {
	i := sort.Search(len(t.vars), func(i int) bool {
		c := t.vars[i].Name.Compare(r.Start)
		return c > 0 || (c == 0 && r.Include)
	})
	if i < len(t.vars) && (len(r.End) == 0 || t.vars[i].Name.Compare(r.End) < 0) {
		return t.vars[i]
	}
	return VarBind{Name: r.Start, Value: exception(TypeEndOfMibView)}
}

// maxBulk caps the variables of one GetBulk response.
const maxBulk = 2000

// Bulk answers a GetBulk request (RFC 2741 §7.2.3.3): the non-repeaters once, then up to
// maxRep rows of the repeaters, each continuing after the previous row.
func (t *Tree) Bulk(nonRep, maxRep int, ranges []searchRange) []VarBind {
	nonRep = min(max(nonRep, 0), len(ranges))
	out := make([]VarBind, 0, nonRep)
	for _, r := range ranges[:nonRep] {
		out = append(out, t.Next(r))
	}
	rep := slices.Clone(ranges[nonRep:])
	if len(rep) == 0 {
		return out
	}
	for row := 0; row < maxRep && len(out)+len(rep) <= maxBulk; row++ {
		ended := 0
		for k := range rep {
			v := t.Next(rep[k])
			out = append(out, v)
			if v.Value.Type == TypeEndOfMibView {
				ended++
				continue
			}
			rep[k].Start, rep[k].Include = v.Name, false
		}
		if ended == len(rep) {
			break
		}
	}
	return out
}
