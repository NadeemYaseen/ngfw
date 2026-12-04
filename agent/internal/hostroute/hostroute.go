// Package hostroute mirrors the agent's routes into the data-plane namespace's kernel routing
// table, for the appliance's own traffic (DP-14, ADR-0026 addendum 2026-12-04). VPP forwards
// transit traffic with the routes the renderer programs; services in the namespace (the DNS
// resolver, NTP, RADIUS) route with the kernel's table, which linux-cp fills with connected
// prefixes only. The agent's kernel routes carry their own routing protocol (Protocol), so it
// adds and deletes only its own.
package hostroute

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Protocol is the agent's kernel routing protocol number (/etc/iproute2/rt_protos.d/gencore.conf).
const Protocol = 247

// Route is one kernel route of the main table.
type Route struct {
	Prefix netip.Prefix
	// Gateway is the next hop (invalid: none).
	Gateway netip.Addr
	// Dev is the outgoing interface, the linux-cp host name ("" = resolved from Gateway).
	Dev       string
	Blackhole bool
	// Metric is the route's preference: the lowest wins.
	Metric int
}

func (r Route) String() string {
	s := r.Prefix.String()
	switch {
	case r.Blackhole:
		s = "blackhole " + s
	case r.Gateway.IsValid() && r.Dev != "":
		s += fmt.Sprintf(" via %s dev %s", r.Gateway, r.Dev)
	case r.Gateway.IsValid():
		s += " via " + r.Gateway.String()
	default:
		s += " dev " + r.Dev
	}
	return fmt.Sprintf("%s metric %d", s, r.Metric)
}

func compare(a, b Route) int {
	return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()),
		a.Gateway.Compare(b.Gateway), cmp.Compare(a.Dev, b.Dev), cmp.Compare(a.Metric, b.Metric),
		cmp.Compare(fmt.Sprint(a.Blackhole), fmt.Sprint(b.Blackhole)))
}

// Sort orders routes and removes duplicates.
func Sort(rs []Route) []Route {
	rs = slices.Clone(rs)
	for i, r := range rs {
		rs[i].Prefix = r.Prefix.Masked()
	}
	slices.SortFunc(rs, compare)
	return slices.CompactFunc(rs, func(a, b Route) bool { return compare(a, b) == 0 })
}

// Diff returns the routes to delete from have and to add to reach want.
func Diff(have, want []Route) (del, add []Route) {
	have, want = Sort(have), Sort(want)
	for _, r := range have {
		if _, ok := slices.BinarySearchFunc(want, r, compare); !ok {
			del = append(del, r)
		}
	}
	for _, r := range want {
		if _, ok := slices.BinarySearchFunc(have, r, compare); !ok {
			add = append(add, r)
		}
	}
	return del, add
}

// Table is the kernel's main routing table in the data-plane namespace, limited to Protocol.
type Table interface {
	List() ([]Route, error)
	Add(Route) error
	Del(Route) error
}

// Sync makes the agent's kernel routes those in want. Deletes come first; a route that cannot
// be added (its interface not there yet, a next hop not reachable yet) does not stop the
// others. The error joins every failure.
func Sync(t Table, want []Route) error {
	have, err := t.List()
	if err != nil {
		return fmt.Errorf("host routes: %w", err)
	}
	del, add := Diff(have, want)
	var errs []error
	for _, r := range del {
		if err := t.Del(r); err != nil {
			errs = append(errs, fmt.Errorf("host route %s: delete: %w", r, err))
		}
	}
	for _, r := range add {
		if err := t.Add(r); err != nil {
			errs = append(errs, fmt.Errorf("host route %s: %w", r, err))
		}
	}
	return errors.Join(errs...)
}
