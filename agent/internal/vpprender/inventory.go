package vpprender

import (
	"context"
	"maps"

	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
)

// InterfaceInfo is one VPP interface as monitoring sees it (SNMP IF-MIB, ADR-0080).
type InterfaceInfo struct {
	SwIfIndex uint32
	VPPName   string
	// Name is the configuration's name of an interface the renderer owns ("" for the others:
	// bond members, internal taps).
	Name      string
	DevType   string // VPP's interface_dev_type: "dpdk", "af_packet", "bond", "Loopback", …
	SubID     uint32 // non-zero for VLAN sub-interfaces
	AdminUp   bool
	LinkUp    bool
	SpeedMbps uint32 // 0 when unknown
	MAC       []byte
	MTU       uint32 // L3 MTU
}

// Inventory lists every VPP interface with its state.
func (g *GoVPP) Inventory(ctx context.Context) ([]InterfaceInfo, error) {
	ds, err := interfaces.NewServiceClient(g.conn).SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	all, err := collect(ds.Recv)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	names := maps.Clone(g.names)
	g.mu.Unlock()
	out := make([]InterfaceInfo, 0, len(all))
	for _, d := range all {
		i := InterfaceInfo{SwIfIndex: uint32(d.SwIfIndex), VPPName: d.InterfaceName, Name: names[d.SwIfIndex], DevType: d.InterfaceDevType, SubID: d.SubID,
			AdminUp: d.Flags&interface_types.IF_STATUS_API_FLAG_ADMIN_UP != 0, LinkUp: d.Flags&interface_types.IF_STATUS_API_FLAG_LINK_UP != 0}
		if d.LinkSpeed != ^uint32(0) {
			i.SpeedMbps = d.LinkSpeed / 1000
		}
		if d.L2Address != (ethernet_types.MacAddress{}) {
			i.MAC = append([]byte(nil), d.L2Address[:]...)
		}
		if len(d.Mtu) > 0 && d.Mtu[0] != 0 {
			i.MTU = d.Mtu[0]
		} else {
			i.MTU = uint32(d.LinkMtu)
		}
		out = append(out, i)
	}
	return out, nil
}
