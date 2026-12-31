package vpprender

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/tapv2"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// OpenVPN's way into VPP (DP-20, ADR-0113 §3): a TUN-mode tap named after vpn.openvpn.interface,
// its host side gc-<interface> in the data-plane namespace. OpenVPN's own tun there carries the
// interface's name; the agent's rules send what arrives on it to the tap, and the kernel
// forwards what VPP sends to the pool back to OpenVPN.
const (
	// openvpnTapID is the tap's instance: one OpenVPN server.
	openvpnTapID = 4087
	// OpenVPNTable is the namespace's kernel table for the clients' traffic.
	OpenVPNTable = 1194
	openvpnMTU   = 1500
)

var openvpnName = regexp.MustCompile(`^ovpn[0-9]{1,4}$`)

// OpenVPNHostIf is the host side of the OpenVPN interface's tap.
func OpenVPNHostIf(iface string) string { return "gc-" + iface }

// compileOpenVPN adds the clients' interface of vpn.openvpn: numbered with the server's address
// in the pool, so VPP routes the pool to it. No linux-cp pair: OpenVPN's tun has the name.
func compileOpenVPN(cfg *appconfig.Config, st *State) appconfig.Problems {
	o := cfg.VPN.OpenVPN
	if o == nil || o.Disabled {
		return nil
	}
	if !openvpnName.MatchString(o.Interface) {
		return appconfig.Problems{problem("/vpn/openvpn/interface", "dataplane.openvpn", "OpenVPN: the interface is named ovpnN")}
	}
	addr, ok := o.ServerAddress()
	if !ok {
		return appconfig.Problems{problem("/vpn/openvpn/pool", "dataplane.openvpn", "OpenVPN: %q is not an IPv4 prefix", o.Pool)}
	}
	st.Interfaces[o.Interface] = Interface{Name: o.Interface, Kind: KindTun, Port: OpenVPNHostIf(o.Interface), Up: true, MTU: openvpnMTU,
		Addresses: []netip.Prefix{addr}}
	return nil
}

// tunHostRoutes are the kernel table and rules of the OpenVPN interface: what arrives on
// OpenVPN's tun goes to VPP by the tap, and nothing else (a blackhole rule after the table, so
// a missing tap never lets the clients' traffic fall through to the main table).
func tunHostRoutes(st *State) ([]hostroute.Route, []hostroute.Rule) {
	var routes []hostroute.Route
	var rules []hostroute.Rule
	for _, n := range st.ordered() {
		i := st.Interfaces[n]
		if i.Kind != KindTun {
			continue
		}
		routes = append(routes, hostroute.Route{Table: OpenVPNTable, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0), Dev: i.Port, Metric: 1})
		rules = append(rules, hostroute.Rule{IIF: i.Name, Table: OpenVPNTable}, hostroute.Rule{IIF: i.Name, Blackhole: true})
	}
	return routes, rules
}

// tunnels are the kernel devices of the TUN interfaces: OpenVPN's tun, which the agent creates
// and addresses (OpenVPN runs with ifconfig-noexec), so services can bind the server address
// before OpenVPN starts.
func tunnels(st *State) []hostroute.Tunnel {
	var out []hostroute.Tunnel
	for _, n := range st.ordered() {
		i := st.Interfaces[n]
		if i.Kind != KindTun || len(i.Addresses) == 0 {
			continue
		}
		out = append(out, hostroute.Tunnel{Name: i.Name, Address: i.Addresses[0], MTU: int(i.MTU), Peer: i.Port})
	}
	// TLS inspection's decrypted copy for Suricata goes through two kernel devices, there while
	// the proxy's TAP is (ADR-0182).
	if st.TLS.Tap {
		out = append(out, hostroute.TLSCopyTunnels()...)
	}
	return out
}

// ---- GoVPP

func (g *GoVPP) addTun(ctx context.Context, i Interface) error {
	r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: openvpnTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 1024, RxRingSz: 1024, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: i.Port,
		HostMtuSet: true, HostMtuSize: i.MTU, TapFlags: tapv2.TAP_API_FLAG_TUN})
	if err != nil {
		return fmt.Errorf("tun tap %s: %w", i.Name, err)
	}
	return g.tag(ctx, r.SwIfIndex, i.Name)
}

func (g *GoVPP) delTun(ctx context.Context, sw interface_types.InterfaceIndex) error {
	_, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: sw})
	return err
}

// tunTaps are the TUN-mode taps, by interface, with their host-side names.
func (g *GoVPP) tunTaps(ctx context.Context) (map[interface_types.InterfaceIndex]string, error) {
	out := map[interface_types.InterfaceIndex]string{}
	ts, err := dumpOptional(func() ([]*tapv2.SwInterfaceTapV2Details, error) {
		s, err := tapv2.NewServiceClient(g.conn).SwInterfaceTapV2Dump(ctx, &tapv2.SwInterfaceTapV2Dump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("sw_interface_tap_v2_dump: %w", err)
	}
	// The same dump says whether the mirror TAPs carry GSO super-frames (IDS-11).
	g.idsGSO, g.zeekGSO = false, false
	for _, t := range ts {
		if t.TapFlags&tapv2.TAP_API_FLAG_TUN != 0 {
			out[interface_types.InterfaceIndex(t.SwIfIndex)] = t.HostIfName
		}
		gso := t.TapFlags&tapv2.TAP_API_FLAG_GSO != 0
		switch idx := interface_types.InterfaceIndex(t.SwIfIndex); {
		case g.hasIDS && idx == g.idsIdx:
			g.idsGSO = gso
		case g.hasZeek && idx == g.zeekIdx:
			g.zeekGSO = gso
		}
	}
	return out, nil
}
