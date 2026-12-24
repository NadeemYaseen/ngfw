package vpprender

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/pppoe"
	"github.com/gencore/ngfw/agent/internal/vppapi/tapv2"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// PPPoE WAN client (DP-13, ADR-0051). pppd dials on a control tap in the data-plane namespace;
// the pppoe plugin (with patch 0002) sends its discovery out of the source interface and hands
// the session's control frames back to it. Once pppd holds a session, the agent registers it in
// VPP, which then carries the session's IP traffic itself on the session interface.

// PPPoESession is a session pppd holds, as the agent's PPPoE watcher reports it.
type PPPoESession struct {
	ID uint16
	// PeerMAC is the access concentrator's MAC address, lower case.
	PeerMAC     string
	Local, Peer netip.Addr
}

// PPPoEControl is the PPPoE control plane: a tap in the data-plane namespace, carrying the
// source interface's MAC address, where pppd runs; the source is the control plane's uplink.
type PPPoEControl struct {
	// Source is the logical name of the uplink (interface, VLAN or bond).
	Source string
	// MAC is the source's configured MAC address ("" = its own): the tap is created with the
	// source's address, so a new address means a new tap.
	MAC string
}

const (
	// PPPoEHostIf is the control tap's name in the data-plane namespace: pppd's interface.
	PPPoEHostIf = "gc-pppoe"
	// PPPoETag marks the control tap; the source and its configured MAC follow.
	PPPoETag    = TagPrefix + "pppoe-cp:"
	pppoeTapID  = 4089
	pppoeMSSGap = 40 // IPv4 and TCP headers
)

func (c PPPoEControl) tag() string { return PPPoETag + c.Source + "|" + c.MAC }

func parsePPPoETag(tag string) (PPPoEControl, bool) {
	rest, ok := strings.CutPrefix(tag, PPPoETag)
	if !ok {
		return PPPoEControl{}, false
	}
	src, mac, _ := strings.Cut(rest, "|")
	return PPPoEControl{Source: src, MAC: mac}, true
}

// compilePPPoE adds the control plane of the (single, validated) PPPoE interface and, while pppd
// holds a session, its session interface with the address and default route the ISP assigned.
// Without a session the interface is Down: zones, routes and NAT that name it are kept for when
// the session comes.
func compilePPPoE(cfg *appconfig.Config, st *State, session func(name string) (PPPoESession, bool)) appconfig.Problems {
	var probs appconfig.Problems
	for k, pp := range cfg.Network.PPPoE {
		path := fmt.Sprintf("/network/pppoe/%d", k)
		st.Down[pp.Name] = true
		if pp.Disabled {
			continue
		}
		src, ok := st.Interfaces[pp.Source]
		if !ok || src.l2() {
			probs = append(probs, problem(path+"/source", "dataplane.bad_pppoe_source", "PPPoE %s: source %s is not a data-plane interface", pp.Name, pp.Source))
			continue
		}
		if st.PPPoE != nil {
			probs = append(probs, problem(path, "dataplane.pppoe_count", "only one PPPoE interface is supported"))
			continue
		}
		st.PPPoE = &PPPoEControl{Source: pp.Source, MAC: src.MAC}
		if session == nil {
			continue
		}
		s, ok := session(pp.Name)
		if !ok || !s.Local.Is4() || !s.Peer.Is4() || s.ID == 0 || s.PeerMAC == "" {
			continue
		}
		mtu := uint32(pp.SessionMTU())
		st.Interfaces[pp.Name] = Interface{Name: pp.Name, Kind: KindPPPoE, Parent: pp.Source, MTU: mtu, Up: true, LCP: true,
			Addresses: []netip.Prefix{netip.PrefixFrom(s.Local, 32)}, MSS: uint16(mtu) - pppoeMSSGap,
			PPPoEID: s.ID, PeerMAC: strings.ToLower(s.PeerMAC), Peer: s.Peer}
		delete(st.Down, pp.Name)
		if !pp.NoDefaultRoute {
			key := RouteKey{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0), NextHop: s.Peer, Interface: pp.Name}
			st.Routes[key] = Route{RouteKey: key, Preference: 1}
		}
	}
	return probs
}

// ---- GoVPP

func (g *GoVPP) dumpPPPoE(ctx context.Context) (map[interface_types.InterfaceIndex]*pppoe.PppoeSessionDetails, error) {
	ds, err := dumpOptional(func() ([]*pppoe.PppoeSessionDetails, error) {
		s, err := pppoe.NewServiceClient(g.conn).PppoeSessionDump(ctx, &pppoe.PppoeSessionDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("pppoe_session_dump: %w", err)
	}
	out := map[interface_types.InterfaceIndex]*pppoe.PppoeSessionDetails{}
	for _, d := range ds {
		out[d.SwIfIndex] = d
	}
	return out, nil
}

func (g *GoVPP) addPPPoESession(ctx context.Context, i Interface) error {
	mac, err := ethernet_types.ParseMacAddress(i.PeerMAC)
	if err != nil {
		return fmt.Errorf("pppoe %s: access concentrator MAC %q: %w", i.Name, i.PeerMAC, err)
	}
	r, err := pppoe.NewServiceClient(g.conn).PppoeAddDelSession(ctx, &pppoe.PppoeAddDelSession{IsAdd: true, SessionID: i.PPPoEID,
		ClientIP: toAddress(i.Peer), DecapVrfID: i.Table, ClientMac: mac})
	if isUnknownMsg(err) {
		return fmt.Errorf("pppoe %s: VPP has no pppoe plugin (startup.conf plugins)", i.Name)
	}
	if err != nil {
		// The plugin finds the uplink from the access concentrator's frames: a session it has
		// not seen is refused (a stale session after a VPP restart; pppd redials).
		return fmt.Errorf("pppoe %s: session %d with %s: %w", i.Name, i.PPPoEID, i.PeerMAC, err)
	}
	return g.tag(ctx, r.SwIfIndex, i.Name)
}

func (g *GoVPP) delPPPoESession(ctx context.Context, i Interface) error {
	mac, err := ethernet_types.ParseMacAddress(i.PeerMAC)
	if err != nil {
		return err
	}
	_, err = pppoe.NewServiceClient(g.conn).PppoeAddDelSession(ctx, &pppoe.PppoeAddDelSession{IsAdd: false, SessionID: i.PPPoEID,
		ClientIP: toAddress(i.Peer), DecapVrfID: i.Table, ClientMac: mac})
	return err
}

// uplinkParent returns the parent of a sub-interface (VLAN) uplink whose dump carries no MAC
// address. pppd discards discovery answers not addressed to its own MAC, so a control tap with
// a random address never completes discovery on a VLAN uplink (lab, 2026-12-24: PADO sent,
// "Timeout waiting for PADO packets").
func uplinkParent(d *interfaces.SwInterfaceDetails) (interface_types.InterfaceIndex, bool) {
	if d.SupSwIfIndex == uint32(d.SwIfIndex) || d.L2Address != (ethernet_types.MacAddress{}) {
		return 0, false
	}
	return interface_types.InterfaceIndex(d.SupSwIfIndex), true
}

// addPPPoECP creates the control tap with the uplink's MAC address (the access concentrator
// answers the address discovery came from) and makes it the plugin's control plane, with the
// uplink as the way out for discovery (patch 0002). A half-made control plane is removed again.
func (g *GoVPP) addPPPoECP(ctx context.Context, c PPPoEControl) error {
	src, err := g.idx(c.Source)
	if err != nil {
		return err
	}
	ic := interfaces.NewServiceClient(g.conn)
	ds, err := ic.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: src})
	if err != nil {
		return err
	}
	all, err := collect(ds.Recv)
	if err != nil || len(all) == 0 {
		return fmt.Errorf("pppoe uplink %s: %w", c.Source, errors.Join(err, errors.New("not in VPP")))
	}
	up := all[0]
	if parent, ok := uplinkParent(up); ok {
		// A VLAN uplink: VPP reports no address for a sub-interface; it sends with its parent's.
		ds, err := ic.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: parent})
		if err != nil {
			return err
		}
		ps, err := collect(ds.Recv)
		if err != nil || len(ps) == 0 {
			return fmt.Errorf("pppoe uplink %s: parent: %w", c.Source, errors.Join(err, errors.New("not in VPP")))
		}
		up.L2Address = ps[0].L2Address
	}
	r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: pppoeTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 256, RxRingSz: 256, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: PPPoEHostIf,
		HostMacAddrSet: true, HostMacAddr: up.L2Address, Tag: c.tag()})
	if err != nil {
		return fmt.Errorf("pppoe control tap: %w", err)
	}
	pc := pppoe.NewServiceClient(g.conn)
	err = func() error {
		if _, err := ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}); err != nil {
			return err
		}
		if _, err := pc.PppoeAddDelCp(ctx, &pppoe.PppoeAddDelCp{SwIfIndex: r.SwIfIndex, IsAdd: 1}); err != nil {
			if isUnknownMsg(err) {
				return errors.New("VPP has no pppoe plugin (startup.conf plugins)")
			}
			return err
		}
		if _, err := pc.PppoeCpSetUplink(ctx, &pppoe.PppoeCpSetUplink{SwIfIndex: src, IsAdd: true}); err != nil {
			if isUnknownMsg(err) {
				return errors.New("VPP's pppoe plugin lacks the control-plane uplink (dataplane/patches/0002)")
			}
			return err
		}
		return nil
	}()
	if err != nil {
		_, _ = pc.PppoeAddDelCp(ctx, &pppoe.PppoeAddDelCp{SwIfIndex: r.SwIfIndex, IsAdd: 0})
		_, _ = tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: r.SwIfIndex})
		return fmt.Errorf("pppoe control plane on %s: %w", c.Source, err)
	}
	g.pppoeIdx, g.hasPPPoE = r.SwIfIndex, true
	return nil
}

func (g *GoVPP) delPPPoECP(ctx context.Context) error {
	if !g.hasPPPoE {
		return nil
	}
	pc := pppoe.NewServiceClient(g.conn)
	if _, err := pc.PppoeCpSetUplink(ctx, &pppoe.PppoeCpSetUplink{IsAdd: false}); err != nil && !isUnknownMsg(err) {
		return err
	}
	if _, err := pc.PppoeAddDelCp(ctx, &pppoe.PppoeAddDelCp{SwIfIndex: g.pppoeIdx, IsAdd: 0}); err != nil && !isUnknownMsg(err) {
		return err
	}
	if _, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.pppoeIdx}); err != nil {
		return err
	}
	g.hasPPPoE = false
	return nil
}
