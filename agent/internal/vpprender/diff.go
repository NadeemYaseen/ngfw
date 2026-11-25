package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
)

// OpKind is one kind of data-plane change.
type OpKind string

// Operation kinds, listed in the order Diff emits them (ADR-0026 §1).
const (
	OpDelRoute     OpKind = "del-route"
	OpDelLCP       OpKind = "del-lcp"
	OpDelAddress   OpKind = "del-address"
	OpDelInterface OpKind = "del-interface"
	OpAddTable     OpKind = "add-table"
	OpSetACL       OpKind = "set-acl"
	OpAddInterface OpKind = "add-interface"
	OpBindACL      OpKind = "bind-acl"
	OpSetInterface OpKind = "set-interface"
	OpAddLCP       OpKind = "add-lcp"
	OpAddAddress   OpKind = "add-address"
	OpAddRoute     OpKind = "add-route"
	OpDelACL       OpKind = "del-acl"
	OpDelTable     OpKind = "del-table"
)

// Op is one change. Interface holds the full desired (or, for deletes, observed) interface.
type Op struct {
	Kind      OpKind
	Table     uint32
	Interface Interface
	Address   netip.Prefix
	Route     Route
	// ACL is the tag of OpSetACL/OpDelACL; Rules the content of OpSetACL.
	ACL   string
	Rules []ACLRule
}

func (o Op) String() string {
	switch o.Kind {
	case OpAddTable, OpDelTable:
		return fmt.Sprintf("%s %d", o.Kind, o.Table)
	case OpAddAddress, OpDelAddress:
		return fmt.Sprintf("%s %s %s", o.Kind, o.Interface.Name, o.Address)
	case OpAddRoute, OpDelRoute:
		r := o.Route
		via := r.NextHop.String()
		if r.Blackhole {
			via = "blackhole"
		} else if !r.NextHop.IsValid() {
			via = "-"
		}
		return fmt.Sprintf("%s table %d %s via %s dev %s", o.Kind, r.Table, r.Prefix, via, r.Interface)
	case OpSetACL:
		return fmt.Sprintf("%s %s (%d rules)", o.Kind, o.ACL, len(o.Rules))
	case OpDelACL:
		return fmt.Sprintf("%s %s", o.Kind, o.ACL)
	case OpBindACL:
		return fmt.Sprintf("%s %s in %q out %q", o.Kind, o.Interface.Name, o.Interface.InACL, o.Interface.OutACL)
	case OpSetInterface:
		i := o.Interface
		return fmt.Sprintf("%s %s mtu %d up %t table %d mac %q dhcp %t", o.Kind, i.Name, i.MTU, i.Up, i.Table, i.MAC, i.DHCP)
	}
	return fmt.Sprintf("%s %s", o.Kind, o.Interface.Name)
}

// attrsDiffer reports whether SetInterface is needed.
func attrsDiffer(cur, want Interface) bool {
	return cur.MTU != want.MTU || cur.Up != want.Up || cur.Table != want.Table || cur.DHCP != want.DHCP || (want.MAC != "" && cur.MAC != want.MAC)
}

// Diff returns the operations that turn cur into want. Only owned objects appear in either
// state, so anything else in VPP is never touched (ADR-0026 §3).
func Diff(cur, want *State) []Op {
	var ops []Op
	add := func(o Op) { ops = append(ops, o) }

	// An interface is re-created when what identifies it changed.
	recreate := map[string]bool{}
	for n, c := range cur.Interfaces {
		if w, ok := want.Interfaces[n]; ok && w.identity() != c.identity() {
			recreate[n] = true
		}
	}
	// Children of a re-created or removed interface go with it.
	for changed := true; changed; {
		changed = false
		for n, c := range cur.Interfaces {
			if c.Kind != KindVLAN || recreate[n] {
				continue
			}
			if _, keep := want.Interfaces[c.Parent]; !keep || recreate[c.Parent] {
				if _, ok := want.Interfaces[n]; ok {
					recreate[n], changed = true, true
				}
			}
		}
	}
	gone := func(n string) bool { _, ok := want.Interfaces[n]; return !ok || recreate[n] }

	// 1. Routes that are no longer wanted, or whose egress interface goes away.
	for _, r := range cur.orderedRoutes() {
		w, ok := want.Routes[r.RouteKey]
		if !ok || w.Preference != r.Preference || (r.Interface != "" && gone(r.Interface)) {
			add(Op{Kind: OpDelRoute, Route: r})
		}
	}
	curOrder := cur.ordered()
	// 2. linux-cp pairs of interfaces that go away or no longer want one.
	for _, n := range curOrder {
		c := cur.Interfaces[n]
		if c.LCP && (gone(n) || !want.Interfaces[n].LCP) {
			add(Op{Kind: OpDelLCP, Interface: c})
		}
	}
	// 3. Addresses no longer wanted; all of them when the interface changes table or goes away.
	for _, n := range curOrder {
		c := cur.Interfaces[n]
		w, keep := want.Interfaces[n]
		if c.DHCP && keep && w.DHCP {
			continue
		}
		for _, a := range c.Addresses {
			if gone(n) || w.Table != c.Table || w.DHCP || !slices.Contains(w.Addresses, a) {
				add(Op{Kind: OpDelAddress, Interface: c, Address: a})
			}
		}
	}
	// 4. Interfaces, children first; their ACLs are unbound first.
	for k := len(curOrder) - 1; k >= 0; k-- {
		if n := curOrder[k]; gone(n) {
			c := cur.Interfaces[n]
			if c.InACL != "" || c.OutACL != "" {
				unbound := c
				unbound.InACL, unbound.OutACL = "", ""
				add(Op{Kind: OpBindACL, Interface: unbound})
			}
			add(Op{Kind: OpDelInterface, Interface: c})
		}
	}
	// 5. New tables.
	for _, id := range sortedTables(want) {
		if _, ok := cur.Tables[id]; !ok {
			add(Op{Kind: OpAddTable, Table: id})
		}
	}
	// 5b. New or changed ACLs, replaced in place (atomic), before anything binds them.
	for _, tag := range sortedACLs(want) {
		if c, ok := cur.ACLs[tag]; !ok || !slices.Equal(c, want.ACLs[tag]) {
			add(Op{Kind: OpSetACL, ACL: tag, Rules: want.ACLs[tag]})
		}
	}
	wantOrder := want.ordered()
	// 6. New interfaces, parents first, with their ACLs bound before they come up (ADR-0027 §7);
	// 7. attributes and changed bindings.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if !exists || recreate[n] {
			add(Op{Kind: OpAddInterface, Interface: w})
			if w.InACL != "" || w.OutACL != "" {
				add(Op{Kind: OpBindACL, Interface: w})
			}
			add(Op{Kind: OpSetInterface, Interface: w})
			continue
		}
		if c.InACL != w.InACL || c.OutACL != w.OutACL {
			add(Op{Kind: OpBindACL, Interface: w})
		}
		if attrsDiffer(c, w) {
			add(Op{Kind: OpSetInterface, Interface: w})
		}
	}
	// 8. linux-cp pairs, before addresses: linux-cp copies to the host only the addresses added
	// after the pair exists, and FRR, Kea and Unbound need them there.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if w.LCP && (!exists || recreate[n] || !c.LCP) {
			add(Op{Kind: OpAddLCP, Interface: w})
		}
	}
	// 9. Addresses.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		if w.DHCP {
			continue
		}
		c, exists := cur.Interfaces[n]
		fresh := !exists || recreate[n] || c.Table != w.Table || c.DHCP
		for _, a := range w.Addresses {
			if fresh || !slices.Contains(c.Addresses, a) {
				add(Op{Kind: OpAddAddress, Interface: w, Address: a})
			}
		}
	}
	// 10. Routes.
	for _, r := range want.orderedRoutes() {
		c, ok := cur.Routes[r.RouteKey]
		if !ok || c.Preference != r.Preference || (r.Interface != "" && recreate[r.Interface]) {
			add(Op{Kind: OpAddRoute, Route: r})
		}
	}
	// 11. ACLs no longer wanted, once nothing binds them.
	for _, tag := range sortedACLs(cur) {
		if _, ok := want.ACLs[tag]; !ok {
			add(Op{Kind: OpDelACL, ACL: tag})
		}
	}
	// 12. Tables no longer wanted, once nothing uses them.
	for _, id := range sortedTables(cur) {
		if _, ok := want.Tables[id]; !ok {
			add(Op{Kind: OpDelTable, Table: id})
		}
	}
	return ops
}

func sortedACLs(s *State) []string {
	tags := make([]string, 0, len(s.ACLs))
	for t := range s.ACLs {
		tags = append(tags, t)
	}
	slices.Sort(tags)
	return tags
}

func sortedTables(s *State) []uint32 {
	ids := make([]uint32, 0, len(s.Tables))
	for id := range s.Tables {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
