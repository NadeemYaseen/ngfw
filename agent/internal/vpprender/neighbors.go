package vpprender

import (
	"context"
	"errors"
	"io"
	"net/netip"

	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_neighbor"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
)

// Neighbor is an entry of VPP's neighbor table (ARP for IPv4, ND for IPv6).
type Neighbor struct {
	Interface string
	Addr      netip.Addr
	MAC       string
	Static    bool
}

// Neighbors returns VPP's neighbor table, for MAC address objects (FW-13, ADR-0072).
func (g *GoVPP) Neighbors(ctx context.Context) ([]Neighbor, error) {
	c := ip_neighbor.NewServiceClient(g.conn)
	var out []Neighbor
	for _, af := range []ip_types.AddressFamily{ip_types.ADDRESS_IP4, ip_types.ADDRESS_IP6} {
		stream, err := c.IPNeighborDump(ctx, &ip_neighbor.IPNeighborDump{SwIfIndex: interface_types.InterfaceIndex(noInterface), Af: af})
		if err != nil {
			return nil, err
		}
		for {
			d, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			n := d.Neighbor
			a, ok := netip.AddrFromSlice(n.IPAddress.ToIP())
			if !ok {
				continue
			}
			out = append(out, Neighbor{Interface: g.Name(uint32(n.SwIfIndex)), Addr: a.Unmap(), MAC: n.MacAddress.String(),
				Static: n.Flags&ip_neighbor.IP_API_NEIGHBOR_FLAG_STATIC != 0})
		}
	}
	return out, nil
}
