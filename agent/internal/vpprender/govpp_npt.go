package vpprender

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/npt66"
	"github.com/gencore/ngfw/agent/internal/vppapi/rd_cp"
)

// IPv6 multi-WAN (ADR-0171): NPTv6 bindings (VPP's npt66 with patch 0017's dump) and the
// default routers of router discovery (patch 0018's dump).

func fromIP6Prefix(p ip_types.IP6Prefix) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16(p.Address), int(p.Len))
}

func toIP6Prefix(p netip.Prefix) ip_types.IP6Prefix {
	return ip_types.IP6Prefix{Address: p.Addr().As16(), Len: uint8(p.Bits())}
}

// dumpNPT reads the NPTv6 bindings; a VPP without npt66 (or without its dump) sets NoNPT.
func (g *GoVPP) dumpNPT(ctx context.Context, st *State, names map[interface_types.InterfaceIndex]string) error {
	s, err := npt66.NewServiceClient(g.conn).Npt66BindingDump(ctx, &npt66.Npt66BindingDump{})
	var ds []*npt66.Npt66BindingDetails
	if err == nil {
		ds, err = collect(s.Recv)
	}
	if isUnknownMsg(err) {
		st.NoNPT = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("npt66_binding_dump: %w", err)
	}
	for _, d := range ds {
		if n := names[d.SwIfIndex]; n != "" {
			st.NPT[n] = NPTBinding{Internal: fromIP6Prefix(d.Internal), External: fromIP6Prefix(d.External)}
		}
	}
	return nil
}

// dumpRARouters reads the default routers learned from router advertisements, the lowest
// address per interface. A VPP without patch 0018 lists none: a multi-WAN link then needs its
// ipv6_gateway configured (the main table's default route cannot tell them apart once the
// agent's own paths outrank router discovery's).
func (g *GoVPP) dumpRARouters(ctx context.Context, st *State, names map[interface_types.InterfaceIndex]string) error {
	s, err := rd_cp.NewServiceClient(g.conn).IP6NdDefaultRouterDump(ctx, &rd_cp.IP6NdDefaultRouterDump{})
	var ds []*rd_cp.IP6NdDefaultRouterDetails
	if err == nil {
		ds, err = collect(s.Recv)
	}
	if isUnknownMsg(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ip6_nd_default_router_dump: %w", err)
	}
	for _, d := range ds {
		n, r := names[d.SwIfIndex], netip.AddrFrom16(d.Router)
		if n == "" || d.Lifetime <= 0 {
			continue
		}
		if c, ok := st.RARouters[n]; !ok || r.Less(c) {
			st.RARouters[n] = r
		}
	}
	return nil
}

// nptExec sets or removes the binding of op's interface.
func (g *GoVPP) nptExec(ctx context.Context, op Op) error {
	sw, err := g.idx(op.Interface.Name)
	if err != nil {
		return err
	}
	_, err = npt66.NewServiceClient(g.conn).Npt66BindingAddDel(ctx, &npt66.Npt66BindingAddDel{IsAdd: op.Kind == OpSetNPT, SwIfIndex: sw,
		Internal: toIP6Prefix(op.NPT.Internal), External: toIP6Prefix(op.NPT.External)})
	if err != nil {
		return fmt.Errorf("npt66 binding %s: %w", op.Interface.Name, err)
	}
	return nil
}
