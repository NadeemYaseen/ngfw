package vpprender

import (
	"testing"

	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
)

// TestUplinkParent: a VLAN uplink's control tap takes its parent's MAC address. On the lab the
// tap of a PPPoE client on VLAN 100 got a random address (VPP reports none for the
// sub-interface), and pppd ignored every PADO sent to the uplink's address.
func TestUplinkParent(t *testing.T) {
	mac, _ := ethernet_types.ParseMacAddress("52:54:00:9c:02:03")
	for _, c := range []struct {
		name   string
		d      interfaces.SwInterfaceDetails
		parent interface_types.InterfaceIndex
		ok     bool
	}{
		{"physical", interfaces.SwInterfaceDetails{SwIfIndex: 2, SupSwIfIndex: 2, L2Address: mac}, 0, false},
		{"VLAN without an address", interfaces.SwInterfaceDetails{SwIfIndex: 3, SupSwIfIndex: 2}, 2, true},
		{"VLAN with its own address", interfaces.SwInterfaceDetails{SwIfIndex: 3, SupSwIfIndex: 2, L2Address: mac}, 0, false},
	} {
		p, ok := uplinkParent(&c.d)
		if p != c.parent || ok != c.ok {
			t.Errorf("%s: parent %d %v, want %d %v", c.name, p, ok, c.parent, c.ok)
		}
	}
}
