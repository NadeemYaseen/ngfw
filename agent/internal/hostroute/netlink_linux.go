package hostroute

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Netns is the main table of the network namespace at Path (e.g. /run/netns/dataplane). Each
// Sync opens a netlink handle in the namespace; the agent's threads stay where they are.
type Netns struct{ Path string }

// SyncNetns mirrors want and rules into the namespace at path.
func SyncNetns(path string, want []Route, rules []Rule) error {
	ns, err := netns.GetFromPath(path)
	if err != nil {
		return fmt.Errorf("host routes: namespace %s: %w", path, err)
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return fmt.Errorf("host routes: netlink in %s: %w", path, err)
	}
	defer h.Close()
	return Sync(&handleTable{h: h}, want, rules)
}

type handleTable struct {
	h     *netlink.Handle
	names map[int]string
}

func (t *handleTable) List() ([]Route, error) {
	// Every table (RT_TABLE_UNSPEC with the table filter): the main table and the links'.
	filter := &netlink.Route{Table: unix.RT_TABLE_UNSPEC, Protocol: Protocol}
	rs, err := t.h.RouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return nil, err
	}
	t.names = map[int]string{}
	out := make([]Route, 0, len(rs))
	for _, r := range rs {
		var p netip.Prefix
		if r.Dst != nil {
			a, _ := netip.AddrFromSlice(r.Dst.IP)
			bits, _ := r.Dst.Mask.Size()
			p = netip.PrefixFrom(a.Unmap(), bits)
		} else if r.Family == unix.AF_INET6 {
			p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		} else {
			p = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		}
		k := Route{Prefix: p, Metric: r.Priority, Blackhole: r.Type == unix.RTN_BLACKHOLE}
		if r.Table != unix.RT_TABLE_MAIN {
			k.Table = uint32(r.Table)
		}
		if r.Gw != nil {
			gw, _ := netip.AddrFromSlice(r.Gw)
			k.Gateway = gw.Unmap()
		}
		// A route given only a next hop gets the interface the kernel resolved; the agent's
		// route has none. It is the agent's own only when added with onlink.
		if r.LinkIndex > 0 && !k.Blackhole && (!k.Gateway.IsValid() || r.Flags&int(netlink.FLAG_ONLINK) != 0) {
			k.Dev = t.name(r.LinkIndex)
		}
		out = append(out, k)
	}
	return out, nil
}

func (t *handleTable) name(idx int) string {
	if n, ok := t.names[idx]; ok {
		return n
	}
	n := fmt.Sprintf("if%d", idx)
	if l, err := t.h.LinkByIndex(idx); err == nil {
		n = l.Attrs().Name
	}
	t.names[idx] = n
	return n
}

func (t *handleTable) route(r Route) (*netlink.Route, error) {
	table := unix.RT_TABLE_MAIN
	if r.Table != 0 {
		table = int(r.Table)
	}
	nr := &netlink.Route{Table: table, Protocol: Protocol, Priority: r.Metric,
		Dst: &net.IPNet{IP: r.Prefix.Addr().AsSlice(), Mask: net.CIDRMask(r.Prefix.Bits(), r.Prefix.Addr().BitLen())}}
	nr.Family = unix.AF_INET
	if r.Prefix.Addr().Is6() {
		nr.Family = unix.AF_INET6
	}
	if r.Blackhole {
		nr.Type = unix.RTN_BLACKHOLE
		return nr, nil
	}
	if r.Gateway.IsValid() {
		nr.Gw = r.Gateway.AsSlice()
	}
	if r.Dev != "" {
		l, err := t.h.LinkByName(r.Dev)
		if err != nil {
			return nil, fmt.Errorf("interface %s: %w", r.Dev, err)
		}
		nr.LinkIndex = l.Attrs().Index
		if r.Gateway.IsValid() {
			nr.Flags = int(netlink.FLAG_ONLINK)
		}
	}
	return nr, nil
}

func (t *handleTable) Add(r Route) error {
	nr, err := t.route(r)
	if err != nil {
		return err
	}
	return t.h.RouteAdd(nr)
}

func (t *handleTable) Del(r Route) error {
	nr, err := t.route(r)
	if err != nil {
		// The interface is gone, and the kernel removed its routes with it.
		return nil //nolint:nilerr // nothing left to delete
	}
	return t.h.RouteDel(nr)
}

// Rules are the agent's rules (its Protocol), IPv4.
func (t *handleTable) Rules() ([]Rule, error) {
	rs, err := t.h.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	var out []Rule
	for _, r := range rs {
		if r.Protocol != Protocol || r.Src == nil {
			continue
		}
		a, _ := netip.AddrFromSlice(r.Src.IP)
		out = append(out, Rule{Src: a.Unmap(), Table: uint32(r.Table)})
	}
	return out, nil
}

func (t *handleTable) rule(r Rule) *netlink.Rule {
	nr := netlink.NewRule()
	nr.Family = unix.AF_INET
	nr.Src = &net.IPNet{IP: r.Src.AsSlice(), Mask: net.CIDRMask(32, 32)}
	nr.Table = int(r.Table)
	nr.Priority = RulePriority
	nr.Protocol = Protocol
	return nr
}

func (t *handleTable) AddRule(r Rule) error { return t.h.RuleAdd(t.rule(r)) }

func (t *handleTable) DelRule(r Rule) error { return t.h.RuleDel(t.rule(r)) }
