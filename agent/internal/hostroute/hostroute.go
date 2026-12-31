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

// Route is one kernel route.
type Route struct {
	// Table is the kernel table (0: main). A multi-WAN link's table carries the link's default
	// route, for traffic from the link's address (ADR-0073 §2).
	Table  uint32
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
	s = fmt.Sprintf("%s metric %d", s, r.Metric)
	if r.Table != 0 {
		s += fmt.Sprintf(" table %d", r.Table)
	}
	return s
}

// RulePriority is the priority of the agent's source rules: before the main table (32766).
const RulePriority = 1000

// Rule sends what the namespace sends from Src to a table: a multi-WAN link's own address to
// its link (ADR-0073 §2), so health probes, and replies to connections the appliance accepted
// on the link, leave by the link.
//
// A rule by IIF instead takes what arrives on a device (OpenVPN's tun, ADR-0113 §3): to Table,
// or, with Blackhole, nowhere (it comes after the table's rule, so a table without a usable
// route never falls through to the main table).
type Rule struct {
	Src       netip.Addr
	IIF       string
	Table     uint32
	Blackhole bool
}

func (r Rule) String() string {
	from := "from " + r.Src.String()
	if r.IIF != "" {
		from = "iif " + r.IIF
	}
	if r.Blackhole {
		return from + " blackhole"
	}
	return fmt.Sprintf("%s lookup %d", from, r.Table)
}

// Tunnel is a TUN device the agent keeps in the namespace for a process that attaches to it
// (OpenVPN, ADR-0113 §3), forwarding to and from Peer (its tap into VPP) and nothing else.
type Tunnel struct {
	Name    string
	Address netip.Prefix
	MTU     int
	Peer    string
	// Kind is the device: "" a TUN (OpenVPN), "vxlan" or "dummy" (TLS inspection's copy for
	// Suricata, ADR-0182). VXLAN takes VNI, Local and Port; both take MAC. They have no address,
	// IPv6 or forwarding.
	Kind  string     `json:",omitempty"`
	VNI   uint32     `json:",omitempty"`
	Local netip.Addr `json:",omitzero"`
	Port  uint16     `json:",omitempty"`
	MAC   string     `json:",omitempty"`
}

// TLS inspection's decrypted copy (ADR-0182): the proxy sends VXLAN to TLSCopyLocal:TLSCopyPort,
// TLSCopyIf decapsulates it for Suricata, and Suricata's IPS echo goes to TLSSinkIf. The copy's
// frames are addressed to another MAC than TLSCopyMAC, so the kernel drops them after the
// capture point.
const (
	TLSCopyIf   = "gc-tlscopy"
	TLSSinkIf   = "gc-tlssink"
	TLSCopyVNI  = 4085
	TLSCopyPort = 4789
	TLSCopyMAC  = "02:67:63:74:6c:73"
	TLSCopyMTU  = 9000
)

// TLSCopyLocal is the VXLAN endpoint's address.
var TLSCopyLocal = netip.MustParseAddr("127.0.0.1")

// TLSCopyTunnels are the copy's two devices.
func TLSCopyTunnels() []Tunnel {
	return []Tunnel{
		{Name: TLSCopyIf, Kind: "vxlan", VNI: TLSCopyVNI, Local: TLSCopyLocal, Port: TLSCopyPort, MAC: TLSCopyMAC, MTU: TLSCopyMTU},
		{Name: TLSSinkIf, Kind: "dummy", MTU: TLSCopyMTU},
	}
}

// TunnelAlias marks the tunnels the agent created (the interface alias).
const TunnelAlias = "gencore-tunnel"

// priority is the rule's: a blackhole after the lookups.
func (r Rule) priority() int {
	if r.Blackhole {
		return RulePriority + 1
	}
	return RulePriority
}

func compareRule(a, b Rule) int {
	return cmp.Or(a.Src.Compare(b.Src), cmp.Compare(a.IIF, b.IIF), cmp.Compare(a.Table, b.Table), cmp.Compare(fmt.Sprint(a.Blackhole), fmt.Sprint(b.Blackhole)))
}

func compare(a, b Route) int {
	return cmp.Or(cmp.Compare(a.Table, b.Table), a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()),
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

// Table is the kernel's routing in the data-plane namespace, limited to Protocol: routes of
// every table, and rules.
type Table interface {
	List() ([]Route, error)
	Add(Route) error
	Del(Route) error
	Rules() ([]Rule, error)
	AddRule(Rule) error
	DelRule(Rule) error
}

// Sync makes the agent's kernel routes and rules those in want and rules. Rules go first when
// deleted and last when added, around the routes. Deletes come first; a route that cannot be
// added (its interface not there yet, a next hop not reachable yet) does not stop the others.
// The error joins every failure.
func Sync(t Table, want []Route, rules []Rule) error {
	have, err := t.List()
	if err != nil {
		return fmt.Errorf("host routes: %w", err)
	}
	haveRules, err := t.Rules()
	if err != nil {
		return fmt.Errorf("host rules: %w", err)
	}
	rules = slices.SortedFunc(slices.Values(rules), compareRule)
	rules = slices.CompactFunc(rules, func(a, b Rule) bool { return compareRule(a, b) == 0 })
	var errs []error
	for _, r := range haveRules {
		if _, ok := slices.BinarySearchFunc(rules, r, compareRule); !ok {
			if err := t.DelRule(r); err != nil {
				errs = append(errs, fmt.Errorf("host rule %s: delete: %w", r, err))
			}
		}
	}
	del, add := Diff(have, want)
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
	for _, r := range rules {
		if !slices.ContainsFunc(haveRules, func(h Rule) bool { return compareRule(h, r) == 0 }) {
			if err := t.AddRule(r); err != nil {
				errs = append(errs, fmt.Errorf("host rule %s: %w", r, err))
			}
		}
	}
	return errors.Join(errs...)
}
