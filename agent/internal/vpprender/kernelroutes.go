package vpprender

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip"
)

// KernelRoute is a route linux-cp copied into VPP from a kernel table of the data-plane
// namespace.
type KernelRoute struct {
	Prefix netip.Prefix
	// Src is linux-cp's FIB source (lcp-rt or lcp-rt-dynamic).
	Src uint8
	// Live: a path still forwards (an interface of VPP's or a next hop).
	Live bool
	// Drop: a path drops by the kernel route's own type (blackhole, unreachable, prohibit).
	// The special drop path VPP starts linux-cp's source with is neither Live nor Drop.
	Drop bool
}

// stale says whether only VPP's special drop path is left of linux-cp's copy.
func (k KernelRoute) stale() bool { return !k.Live && !k.Drop }

// kernelRouteReader is a data plane that can list linux-cp's copies of kernel routes and delete
// one left behind.
type kernelRouteReader interface {
	KernelRoutes(ctx context.Context, table uint32, v6 bool) ([]KernelRoute, error)
	DeleteKernelRoute(ctx context.Context, table uint32, r KernelRoute) error
}

// KernelRoutes lists linux-cp's routes in VPP table (its FIB sources lcp-rt and lcp-rt-dynamic)
// where linux-cp's source is the one in use: VPP describes a route by its best source, so a copy
// behind another source (the agent's own route) cannot be judged and is not listed. A kernel
// table maps to the VPP table of the same number, the main table to 0.
func (g *GoVPP) KernelRoutes(ctx context.Context, table uint32, v6 bool) ([]KernelRoute, error) {
	ss, err := fib.NewServiceClient(g.conn).FibSourceDump(ctx, &fib.FibSourceDump{})
	if err != nil {
		return nil, err
	}
	srcs, err := collect(ss.Recv)
	if err != nil {
		return nil, err
	}
	is, err := interfaces.NewServiceClient(g.conn).SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	ifs, err := collect(is.Recv)
	if err != nil {
		return nil, err
	}
	exists := map[uint32]bool{}
	for _, d := range ifs {
		exists[uint32(d.SwIfIndex)] = true
	}
	var out []KernelRoute
	ipc := ip.NewServiceClient(g.conn)
	for _, s := range srcs {
		if !strings.HasPrefix(s.Src.Name, "lcp-rt") {
			continue
		}
		rs, err := ipc.IPRouteV2Dump(ctx, &ip.IPRouteV2Dump{Src: s.Src.ID, Table: ip.IPTable{TableID: table, IsIP6: v6}})
		if err != nil {
			return nil, err
		}
		routes, err := collect(rs.Recv)
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			if r.Route.Src != s.Src.ID {
				continue
			}
			k := KernelRoute{Prefix: fromPrefix(r.Route.Prefix), Src: s.Src.ID}
			for _, p := range r.Route.Paths {
				switch p.Type {
				case fib_types.FIB_API_PATH_TYPE_DROP, fib_types.FIB_API_PATH_TYPE_ICMP_UNREACH, fib_types.FIB_API_PATH_TYPE_ICMP_PROHIBIT:
					k.Drop = true
				default:
					// The special drop path comes with neither an interface nor a next hop; a path
					// left on a deleted interface forwards nothing either.
					if nh := nextHop(p); (p.SwIfIndex != noInterface && exists[p.SwIfIndex]) || (nh.IsValid() && !nh.IsUnspecified()) {
						k.Live = true
					}
				}
			}
			out = append(out, k)
		}
	}
	return out, nil
}

// DeleteKernelRoute takes linux-cp's source off a route: what is left once the kernel route
// was withdrawn (see settleKernelRoutes).
func (g *GoVPP) DeleteKernelRoute(ctx context.Context, table uint32, r KernelRoute) error {
	_, err := ip.NewServiceClient(g.conn).IPRouteAddDelV2(ctx, &ip.IPRouteAddDelV2{IsAdd: false,
		Route: ip.IPRouteV2{TableID: table, Prefix: toPrefix(r.Prefix), Src: r.Src}})
	return err
}

// kernelRouteWait bounds the wait for linux-cp to take a withdrawn kernel route's paths out of
// VPP.
const kernelRouteWait = 2 * time.Second

// settleKernelRoutes cleans up after linux-cp once a reconcile is done. linux-cp copies the
// namespace's kernel routes into VPP and leaves a drop behind when one is withdrawn: it adds an
// attached route with the attached entry flag, so VPP's FIB starts linux-cp's source on the
// entry with a special drop path before the route's own, and the removal takes the route's path
// and keeps the drop. The prefix stays a black hole under linux-cp's source (VPP 26.10, seen with
// the PPPoE server's pool routes 2026-12-25: the next use of the pool's addresses was dropped).
// For each withdrawn prefix where linux-cp's source is now in use, settleKernelRoutes waits
// (linux-cp handles the kernel's messages after the fact) until no path of it forwards, then
// takes linux-cp's source off. A prefix the kernel still routes another way keeps a live path
// and is left alone. It returns the prefixes still live after the wait.
func settleKernelRoutes(ctx context.Context, dp Dataplane, gone []hostroute.Route) (left []netip.Prefix, err error) {
	kr, ok := dp.(kernelRouteReader)
	if !ok || len(gone) == 0 {
		return nil, nil
	}
	type key struct {
		table uint32
		v6    bool
	}
	want := map[key]map[netip.Prefix]bool{}
	for _, r := range gone {
		if !r.Prefix.IsValid() {
			continue
		}
		k := key{r.Table, r.Prefix.Addr().Is6()}
		if want[k] == nil {
			want[k] = map[netip.Prefix]bool{}
		}
		want[k][r.Prefix.Masked()] = true
	}
	deadline := time.Now().Add(kernelRouteWait)
	for {
		left = left[:0]
		var stale []func() error
		for k, ps := range want {
			have, err := kr.KernelRoutes(ctx, k.table, k.v6)
			if err != nil {
				continue // the table may be gone: nothing of linux-cp's is left there
			}
			for _, h := range have {
				if !ps[h.Prefix] {
					continue
				}
				switch {
				case h.Live:
					left = append(left, h.Prefix)
				case h.stale():
					table, h := k.table, h
					stale = append(stale, func() error { return kr.DeleteKernelRoute(ctx, table, h) })
				}
			}
		}
		if len(left) == 0 || time.Now().After(deadline) || ctx.Err() != nil {
			for _, del := range stale {
				if e := del(); e != nil && err == nil {
					err = e
				}
			}
			return left, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// tableRoute is a linux-cp route with the VPP table it is in.
type tableRoute struct {
	table uint32
	route KernelRoute
}

// lcpRoutesVia lists linux-cp's routes, in every table, that forward only through interface sw.
// They are orphaned when sw's linux-cp pair is deleted: the kernel drops its routes over the
// pair's tap with the tap, but linux-cp no longer knows the tap when those messages arrive, so
// VPP keeps its copies, which no longer resolve and drop the prefix (VPP 26.10, seen 2026-12-28
// with FRR's OSPF routes when the interface they used left the configuration). A route that has
// another path through a different interface is left to linux-cp, which still gets the kernel's
// update for it.
func (g *GoVPP) lcpRoutesVia(ctx context.Context, sw uint32) ([]tableRoute, error) {
	ss, err := fib.NewServiceClient(g.conn).FibSourceDump(ctx, &fib.FibSourceDump{})
	if err != nil {
		return nil, err
	}
	srcs, err := collect(ss.Recv)
	if err != nil {
		return nil, err
	}
	ipc := ip.NewServiceClient(g.conn)
	ts, err := ipc.IPTableDump(ctx, &ip.IPTableDump{})
	if err != nil {
		return nil, err
	}
	tables, err := collect(ts.Recv)
	if err != nil {
		return nil, err
	}
	var out []tableRoute
	for _, s := range srcs {
		if !strings.HasPrefix(s.Src.Name, "lcp-rt") {
			continue
		}
		for _, t := range tables {
			rs, err := ipc.IPRouteV2Dump(ctx, &ip.IPRouteV2Dump{Src: s.Src.ID, Table: ip.IPTable{TableID: t.Table.TableID, IsIP6: t.Table.IsIP6}})
			if err != nil {
				return nil, err
			}
			routes, err := collect(rs.Recv)
			if err != nil {
				return nil, err
			}
			for _, r := range routes {
				if r.Route.Src != s.Src.ID {
					continue
				}
				via, other := false, false
				for _, p := range r.Route.Paths {
					switch {
					case p.SwIfIndex == sw:
						via = true
					case p.SwIfIndex != noInterface:
						other = true
					}
				}
				if via && !other {
					out = append(out, tableRoute{t.Table.TableID, KernelRoute{Prefix: fromPrefix(r.Route.Prefix), Src: s.Src.ID}})
				}
			}
		}
	}
	return out, nil
}
