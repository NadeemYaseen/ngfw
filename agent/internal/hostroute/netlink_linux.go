package hostroute

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"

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

// SyncTunnels makes the agent's tunnel devices in the namespace at path those in want (ADR-0113
// §3): each a persistent TUN with its address, up, forwarding to its peer with loose
// reverse-path filtering. Devices the agent created (alias TunnelAlias) and no longer wants are
// deleted; no other device is touched.
func SyncTunnels(path string, want []Tunnel) error {
	ns, err := netns.GetFromPath(path)
	if err != nil {
		return fmt.Errorf("tunnels: namespace %s: %w", path, err)
	}
	defer ns.Close()
	// The tun ioctls and /proc/sys/net act on the calling thread's namespace.
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := netns.Get()
		if err != nil {
			done <- err
			return
		}
		defer orig.Close()
		if err := netns.Set(ns); err != nil {
			done <- err
			return
		}
		err = syncTunnels(want)
		if rerr := netns.Set(orig); rerr != nil {
			done <- errors.Join(err, rerr)
			return // the thread stays locked and is discarded with the goroutine
		}
		runtime.UnlockOSThread()
		done <- err
	}()
	return <-done
}

func syncTunnels(want []Tunnel) error {
	var errs []error
	links, err := netlink.LinkList()
	if err != nil {
		return err
	}
	for _, l := range links {
		if staleTunnel(l, want) {
			if err := netlink.LinkDel(l); err != nil {
				errs = append(errs, fmt.Errorf("tunnel %s: delete: %w", l.Attrs().Name, err))
			}
		}
	}
	for _, t := range want {
		if err := syncTunnel(t); err != nil {
			errs = append(errs, fmt.Errorf("tunnel %s: %w", t.Name, err))
		}
	}
	return errors.Join(errs...)
}

// staleTunnel reports whether the device is one of the agent's tunnels that is no longer
// wanted and may be deleted now. A tunnel a process still holds open (a TUN has carrier while
// attached) is left for a later resync: the renderers stop OpenVPN after the data plane is
// reconciled, and a tun deleted under it leaves OpenVPN spinning on a dead descriptor, deaf
// to SIGTERM, so the stop and the commit time out (lab, 2026-12-24).
// The VXLAN and dummy devices of the TLS copy (ADR-0182) are held by no process: they go when
// no longer wanted.
func staleTunnel(l netlink.Link, want []Tunnel) bool {
	a := l.Attrs()
	if a.Alias != TunnelAlias || slices.ContainsFunc(want, func(t Tunnel) bool { return t.Name == a.Name }) {
		return false
	}
	return l.Type() != "tuntap" || a.RawFlags&unix.IFF_LOWER_UP == 0
}

func syncTunnel(t Tunnel) error {
	if !reDev.MatchString(t.Name) || (t.Peer != "" && !reDev.MatchString(t.Peer)) {
		return errors.New("invalid device name")
	}
	if t.Kind != "" {
		return syncCopyDevice(t)
	}
	l, err := netlink.LinkByName(t.Name)
	if err != nil {
		tt := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: t.Name, MTU: t.MTU}, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_DEFAULTS | netlink.TUNTAP_NO_PI}
		if err := netlink.LinkAdd(tt); err != nil {
			return err
		}
		if l, err = netlink.LinkByName(t.Name); err != nil {
			return err
		}
	} else if l.Attrs().Alias != TunnelAlias {
		if _, ok := l.(*netlink.Tuntap); !ok {
			return errors.New("a device of that name exists and is not a tunnel")
		}
	}
	if l.Attrs().Alias != TunnelAlias {
		if err := netlink.LinkSetAlias(l, TunnelAlias); err != nil {
			return err
		}
	}
	if t.MTU != 0 && l.Attrs().MTU != t.MTU {
		if err := netlink.LinkSetMTU(l, t.MTU); err != nil {
			return err
		}
	}
	have, err := netlink.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	found := false
	for _, a := range have {
		p, _ := netip.AddrFromSlice(a.IP)
		ones, _ := a.Mask.Size()
		if netip.PrefixFrom(p.Unmap(), ones) == t.Address {
			found = true
			continue
		}
		if err := netlink.AddrDel(l, &a); err != nil {
			return err
		}
	}
	if !found && t.Address.IsValid() {
		a := &netlink.Addr{IPNet: &net.IPNet{IP: t.Address.Addr().AsSlice(), Mask: net.CIDRMask(t.Address.Bits(), 32)}}
		if err := netlink.AddrAdd(l, a); err != nil {
			return err
		}
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(l); err != nil {
			return err
		}
	}
	for _, dev := range []string{t.Name, t.Peer} {
		if dev == "" {
			continue
		}
		if _, err := netlink.LinkByName(dev); err != nil {
			continue // the peer appears with VPP; the next sync sets it
		}
		for _, kv := range [][2]string{{"forwarding", "1"}, {"rp_filter", "2"}, {"accept_redirects", "0"}, {"send_redirects", "0"}} {
			if err := setConf(dev, kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// syncCopyDevice keeps a VXLAN or dummy device of the TLS copy: made as wanted (a device of
// that name that differs is replaced), no IPv6, no forwarding, up.
func syncCopyDevice(t Tunnel) error {
	mac, err := net.ParseMAC(t.MAC)
	if t.MAC != "" && err != nil {
		return fmt.Errorf("MAC %q: %w", t.MAC, err)
	}
	attrs := netlink.LinkAttrs{Name: t.Name, MTU: t.MTU, HardwareAddr: mac}
	var want netlink.Link
	switch t.Kind {
	case "vxlan":
		if !t.Local.IsValid() || t.VNI == 0 || t.Port == 0 {
			return errors.New("vxlan: VNI, local address and port are required")
		}
		want = &netlink.Vxlan{LinkAttrs: attrs, VxlanId: int(t.VNI), SrcAddr: t.Local.AsSlice(), Port: int(t.Port), Learning: false}
	case "dummy":
		want = &netlink.Dummy{LinkAttrs: attrs}
	default:
		return fmt.Errorf("unknown device kind %q", t.Kind)
	}
	l, err := netlink.LinkByName(t.Name)
	if err == nil && !copyDeviceMatches(l, t) {
		if l.Attrs().Alias != TunnelAlias {
			return errors.New("a device of that name exists and is not the agent's")
		}
		if err := netlink.LinkDel(l); err != nil {
			return err
		}
		err = errors.New("replaced")
	}
	if err != nil {
		if err := netlink.LinkAdd(want); err != nil {
			return err
		}
		if l, err = netlink.LinkByName(t.Name); err != nil {
			return err
		}
	}
	if l.Attrs().Alias != TunnelAlias {
		if err := netlink.LinkSetAlias(l, TunnelAlias); err != nil {
			return err
		}
	}
	// Before it is up: no router solicitations, no addresses of its own.
	if err := setConf6(t.Name, "disable_ipv6", "1"); err != nil {
		return err
	}
	if err := setConf(t.Name, "forwarding", "0"); err != nil {
		return err
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		return netlink.LinkSetUp(l)
	}
	return nil
}

func copyDeviceMatches(l netlink.Link, t Tunnel) bool {
	a := l.Attrs()
	if a.MTU != t.MTU || (t.MAC != "" && !strings.EqualFold(a.HardwareAddr.String(), t.MAC)) {
		return false
	}
	switch v := l.(type) {
	case *netlink.Vxlan:
		local, _ := netip.AddrFromSlice(v.SrcAddr)
		return t.Kind == "vxlan" && v.VxlanId == int(t.VNI) && v.Port == int(t.Port) && local.Unmap() == t.Local && !v.Learning
	case *netlink.Dummy:
		return t.Kind == "dummy"
	}
	return false
}

func setConf6(dev, key, value string) error {
	p := "/proc/sys/net/ipv6/conf/" + dev + "/" + key
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == value {
		return nil
	}
	if err := os.WriteFile(p, []byte(value), 0o644); err != nil {
		return fmt.Errorf("device %s: ipv6 %s: %w", dev, key, err)
	}
	return nil
}

var reDev = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

func setConf(dev, key, value string) error {
	p := "/proc/sys/net/ipv4/conf/" + dev + "/" + key
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == value {
		return nil
	}
	if err := os.WriteFile(p, []byte(value), 0o644); err != nil {
		return fmt.Errorf("tunnel %s: %s: %w", dev, key, err)
	}
	return nil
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

// Rules are the agent's rules (its Protocol): IPv4, and IPv6 source rules.
func (t *handleTable) Rules() ([]Rule, error) {
	rs, err := t.h.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	var out []Rule
	for _, r := range rs {
		if r.Protocol != Protocol {
			continue
		}
		switch {
		case r.IifName != "" && r.Priority == RulePriority+1: // RuleList leaves Type unset: the blackhole's priority is its own
			out = append(out, Rule{IIF: r.IifName, Blackhole: true})
		case r.IifName != "":
			out = append(out, Rule{IIF: r.IifName, Table: uint32(r.Table)})
		case r.Src != nil:
			a, _ := netip.AddrFromSlice(r.Src.IP)
			out = append(out, Rule{Src: a.Unmap(), Table: uint32(r.Table)})
		}
	}
	return out, nil
}

func (t *handleTable) rule(r Rule) *netlink.Rule {
	nr := netlink.NewRule()
	nr.Family = unix.AF_INET
	switch {
	case r.IIF != "":
		nr.IifName = r.IIF
	case r.Src.Is6():
		nr.Family = unix.AF_INET6
		nr.Src = &net.IPNet{IP: r.Src.AsSlice(), Mask: net.CIDRMask(128, 128)}
	default:
		nr.Src = &net.IPNet{IP: r.Src.AsSlice(), Mask: net.CIDRMask(32, 32)}
	}
	if r.Blackhole {
		nr.Type = unix.FR_ACT_BLACKHOLE
	} else {
		nr.Table = int(r.Table)
	}
	nr.Priority = r.priority()
	nr.Protocol = Protocol
	return nr
}

func (t *handleTable) AddRule(r Rule) error { return t.h.RuleAdd(t.rule(r)) }

func (t *handleTable) DelRule(r Rule) error { return t.h.RuleDel(t.rule(r)) }
