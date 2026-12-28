package vpprender

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"

	"go.fd.io/govpp/api"

	"github.com/gencore/ngfw/agent/internal/vppapi/dhcp"
	"github.com/gencore/ngfw/agent/internal/vppapi/dhcp6_ia_na_client_cp"
	"github.com/gencore/ngfw/agent/internal/vppapi/dhcp6_pd_client_cp"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/rd_cp"
)

// IPv6 from the ISP and delegated prefixes with VPP's own control planes (ADR-0079).
//
// VPP has no dump call for them: the DHCPv6 clients and the prefix-group addresses are read from
// the debug CLI ("show dhcp6 clients", "show ip6 pd clients", "show ip6 addresses"); router
// discovery (rd_cp) cannot be read at all, so the adapter remembers what this connection set.

// v6State is what VPP's IPv6 control planes hold for one interface.
type v6State struct {
	address bool   // DHCPv6 address client (IA_NA)
	pdGroup string // prefix-delegation client's prefix group ("" = off)
	from    string // prefix group of the interface's delegated address ("" = none)
	suffix  netip.Prefix
}

var (
	reDHCP6Client = regexp.MustCompile(`(?m)^sw_if_index: (\d+)\b`)
	reDHCP6PD     = regexp.MustCompile(`(?m)^sw_if_index: (\d+), prefix group: ([^,\s]+)`)
	reV6Prefixed  = regexp.MustCompile(`(?m)^sw_if_index: (\d+), prefix_group: ([^,\s]+), address: (\S+)`)
)

// parseV6Clients reads the three CLI listings into per-interface state.
func parseV6Clients(clients, pd, addrs string) map[interface_types.InterfaceIndex]v6State {
	out := map[interface_types.InterfaceIndex]v6State{}
	sw := func(s string) interface_types.InterfaceIndex {
		n, _ := strconv.ParseUint(s, 10, 32)
		return interface_types.InterfaceIndex(n)
	}
	for _, m := range reDHCP6Client.FindAllStringSubmatch(clients, -1) {
		s := out[sw(m[1])]
		s.address = true
		out[sw(m[1])] = s
	}
	for _, m := range reDHCP6PD.FindAllStringSubmatch(pd, -1) {
		s := out[sw(m[1])]
		s.pdGroup = m[2]
		out[sw(m[1])] = s
	}
	for _, m := range reV6Prefixed.FindAllStringSubmatch(addrs, -1) {
		p, err := netip.ParsePrefix(m[3])
		if err != nil {
			continue
		}
		s := out[sw(m[1])]
		if s.from == "" { // one per interface is ours; more come from the CLI
			s.from, s.suffix = m[2], p
		}
		out[sw(m[1])] = s
	}
	return out
}

// readV6 returns VPP's IPv6 client state per interface.
func (g *GoVPP) readV6(ctx context.Context) (map[interface_types.InterfaceIndex]v6State, error) {
	var outs [3]string
	for k, cmd := range []string{"show dhcp6 clients", "show ip6 pd clients", "show ip6 addresses"} {
		out, err := g.cli(ctx, cmd)
		if err != nil {
			return nil, err
		}
		outs[k] = out
	}
	return parseV6Clients(outs[0], outs[1], outs[2]), nil
}

// fillV6 sets the IPv6 client fields of a read-back interface.
func (g *GoVPP) fillV6(i *Interface, sw interface_types.InterfaceIndex, v6 map[interface_types.InterfaceIndex]v6State) {
	s := v6[sw]
	i.V6Address = s.address
	i.V6PD = s.pdGroup != "" && s.pdGroup == i.Name
	i.V6From, i.V6Suffix = s.from, s.suffix
	g.mu.RLock()
	auto, known := g.v6auto[sw]
	g.mu.RUnlock()
	switch {
	case known:
		i.V6Auto = auto
	case i.Kind == KindDevice || i.Kind == KindAFPacket || i.Kind == KindAFXDP || i.Kind == KindVLAN || i.Kind == KindBond:
		i.V6AutoUnknown = true
	}
}

// setIPv6 brings an interface's IPv6 clients and delegated address to i (ADR-0079).
func (g *GoVPP) setIPv6(ctx context.Context, i Interface) error {
	sw, err := g.idx(i.Name)
	if err != nil {
		return err
	}
	all, err := g.readV6(ctx)
	if err != nil {
		return err
	}
	cur := all[sw]
	if i.V6Auto || i.V6From != "" {
		if _, err := ip.NewServiceClient(g.conn).SwInterfaceIP6EnableDisable(ctx, &ip.SwInterfaceIP6EnableDisable{SwIfIndex: sw, Enable: true}); err != nil && !errors.Is(err, api.VPPApiError(-81)) { // -81: already enabled
			return fmt.Errorf("enable IPv6 on %s: %w", i.Name, err)
		}
	}
	// The DUID is VPP's own: a DUID-LL from the first Ethernet NIC in its hardware table, the
	// same NIC after every restart. dhcp6_duid_ll_set cannot replace it: VPP 26.10 copies the
	// message pointer instead of the DUID (ADR-0079).
	if i.V6Address || i.V6PD {
		g.mu.Lock()
		on := g.dhcp6On
		g.mu.Unlock()
		if !on {
			if _, err := dhcp.NewServiceClient(g.conn).DHCP6ClientsEnableDisable(ctx, &dhcp.DHCP6ClientsEnableDisable{Enable: true}); err != nil {
				return fmt.Errorf("enable DHCPv6 clients: %w", err)
			}
			g.mu.Lock()
			g.dhcp6On = true
			g.mu.Unlock()
		}
	}
	// Router discovery: idempotent in VPP, so asserted whenever the state is not known.
	g.mu.RLock()
	auto, known := g.v6auto[sw]
	g.mu.RUnlock()
	if !known || auto != i.V6Auto {
		if _, err := rd_cp.NewServiceClient(g.conn).IP6NdAddressAutoconfig(ctx, &rd_cp.IP6NdAddressAutoconfig{SwIfIndex: sw, Enable: i.V6Auto, InstallDefaultRoutes: i.V6Auto}); err != nil {
			return fmt.Errorf("router discovery on %s: %w", i.Name, err)
		}
		g.mu.Lock()
		g.v6auto[sw] = i.V6Auto
		g.mu.Unlock()
	}
	if cur.address != i.V6Address {
		if _, err := dhcp6_ia_na_client_cp.NewServiceClient(g.conn).DHCP6ClientEnableDisable(ctx, &dhcp6_ia_na_client_cp.DHCP6ClientEnableDisable{SwIfIndex: sw, Enable: i.V6Address}); err != nil {
			return fmt.Errorf("DHCPv6 address client on %s: %w", i.Name, err)
		}
	}
	pd := dhcp6_pd_client_cp.NewServiceClient(g.conn)
	want := ""
	if i.V6PD {
		want = i.Name
	}
	if cur.pdGroup != want {
		if cur.pdGroup != "" {
			if _, err := pd.DHCP6PdClientEnableDisable(ctx, &dhcp6_pd_client_cp.DHCP6PdClientEnableDisable{SwIfIndex: sw, PrefixGroup: cur.pdGroup}); err != nil {
				return fmt.Errorf("prefix delegation client on %s: %w", i.Name, err)
			}
		}
		if want != "" {
			if _, err := pd.DHCP6PdClientEnableDisable(ctx, &dhcp6_pd_client_cp.DHCP6PdClientEnableDisable{SwIfIndex: sw, PrefixGroup: want, Enable: true}); err != nil {
				return fmt.Errorf("prefix delegation client on %s: %w", i.Name, err)
			}
		}
	}
	if cur.from != i.V6From || cur.suffix != i.V6Suffix {
		if cur.from != "" {
			if _, err := pd.IP6AddDelAddressUsingPrefix(ctx, &dhcp6_pd_client_cp.IP6AddDelAddressUsingPrefix{SwIfIndex: sw, PrefixGroup: cur.from,
				AddressWithPrefix: v6WithPrefix(cur.suffix)}); err != nil {
				return fmt.Errorf("delegated address on %s: %w", i.Name, err)
			}
		}
		if i.V6From != "" {
			if _, err := pd.IP6AddDelAddressUsingPrefix(ctx, &dhcp6_pd_client_cp.IP6AddDelAddressUsingPrefix{SwIfIndex: sw, PrefixGroup: i.V6From,
				AddressWithPrefix: v6WithPrefix(i.V6Suffix), IsAdd: true}); err != nil {
				return fmt.Errorf("delegated address on %s: %w", i.Name, err)
			}
		}
	}
	return nil
}

func v6WithPrefix(p netip.Prefix) ip_types.IP6AddressWithPrefix {
	return ip_types.IP6AddressWithPrefix{Address: p.Addr().As16(), Len: uint8(p.Bits())}
}

// V6Addresses implements V6Reader: the IPv6 addresses of the named interfaces.
func (g *GoVPP) V6Addresses(ctx context.Context, names []string) (map[string][]netip.Prefix, error) {
	ipc := ip.NewServiceClient(g.conn)
	out := map[string][]netip.Prefix{}
	for _, n := range names {
		sw, err := g.idx(n)
		if err != nil {
			continue // not created yet
		}
		as, err := ipc.IPAddressDump(ctx, &ip.IPAddressDump{SwIfIndex: sw, IsIPv6: true})
		if err != nil {
			return nil, err
		}
		addrs, err := collect(as.Recv)
		if err != nil {
			return nil, fmt.Errorf("ip_address_dump %s: %w", n, err)
		}
		for _, a := range addrs {
			out[n] = append(out[n], fromPrefix(ip_types.Prefix(a.Prefix)))
		}
	}
	return out, nil
}
