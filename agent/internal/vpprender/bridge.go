package vpprender

import (
	"context"
	"fmt"
	"strings"

	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/l2"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Bridges (DP-05, ADR-0047). A bridge is a VPP bridge domain, tagged like the other owned
// objects, with a loopback as its routed interface (BVI). The BVI is the interface that the rest
// of the configuration sees, with the bridge's name, addresses, zone, ACLs and linux-cp pair. The
// members (ports, VLANs, bonds) are interfaces in L2 mode: they keep their own identity, carry no
// address, zone, ACL or linux-cp pair, and the L3 stages (firewall, NAT, flows, DPI, inspection)
// skip them. Traffic between two members is switched, not routed, and so not filtered: the
// members form one segment, like ports of a switch.

// bridgeMACAge is how long (minutes) the bridge remembers a MAC address it has not seen.
const bridgeMACAge = 5

// compileBridges adds the bridges and puts their members into L2 mode. It runs after the
// interfaces, bonds and VLANs (any of which may be a member).
func compileBridges(cfg *appconfig.Config, st *State, base func(string, appconfig.IPConfig, string) Interface) appconfig.Problems {
	var probs appconfig.Problems
	for k, b := range cfg.Network.Bridges {
		path := fmt.Sprintf("/network/bridges/%d", k)
		ok := true
		for j, m := range b.Members {
			i, found := st.Interfaces[m]
			switch {
			case !found:
				probs = append(probs, problem(fmt.Sprintf("%s/members/%d", path, j), "dataplane.bad_member", "bridge %s: member %s is not a data-plane interface", b.Name, m))
				ok = false
			case i.Kind == KindWireGuard || i.Kind == KindIPsec || i.Kind == KindBridge:
				probs = append(probs, problem(fmt.Sprintf("%s/members/%d", path, j), "dataplane.bad_member", "bridge %s: %s is a %s interface; bridges take ports, VLANs and bonds", b.Name, m, i.Kind))
				ok = false
			}
		}
		if !ok {
			continue
		}
		br := base(b.Name, b.IPConfig, path)
		br.Kind = KindBridge
		st.Interfaces[br.Name] = br
		for _, m := range b.Members {
			i := st.Interfaces[m]
			i.Bridge, i.LCP, i.DHCP, i.Addresses = b.Name, false, false, nil
			st.Interfaces[m] = i
		}
	}
	return probs
}

// l2 reports whether the interface is a bridge member (switched, not routed).
func (i Interface) l2() bool { return i.Bridge != "" }

// bridgeInfo is what the dump learns about one owned bridge domain.
type bridgeInfo struct {
	id      uint32
	bvi     interface_types.InterfaceIndex
	members []interface_types.InterfaceIndex
}

// dumpBridges reads the owned (tagged) bridge domains.
func (g *GoVPP) dumpBridges(ctx context.Context) (map[string]*bridgeInfo, error) {
	ds, err := l2.NewServiceClient(g.conn).BridgeDomainDump(ctx, &l2.BridgeDomainDump{BdID: noInterface, SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	all, err := collect(ds.Recv)
	if err != nil {
		return nil, fmt.Errorf("bridge_domain_dump: %w", err)
	}
	out := map[string]*bridgeInfo{}
	for _, d := range all {
		name, ok := strings.CutPrefix(d.BdTag, TagPrefix)
		if !ok {
			continue
		}
		b := &bridgeInfo{id: d.BdID, bvi: d.BviSwIfIndex}
		for _, m := range d.SwIfDetails {
			if m.SwIfIndex != d.BviSwIfIndex {
				b.members = append(b.members, m.SwIfIndex)
			}
		}
		out[name] = b
	}
	return out, nil
}

// addBridge creates the bridge domain and its BVI.
func (g *GoVPP) addBridge(ctx context.Context, i Interface) error {
	lc := l2.NewServiceClient(g.conn)
	r, err := lc.BridgeDomainAddDelV2(ctx, &l2.BridgeDomainAddDelV2{BdID: noInterface, Flood: true, UuFlood: true, Forward: true,
		Learn: true, MacAge: bridgeMACAge, BdTag: TagPrefix + i.Name, IsAdd: true})
	if err != nil {
		return fmt.Errorf("bridge %s: %w", i.Name, err)
	}
	lo, err := interfaces.NewServiceClient(g.conn).CreateLoopbackInstance(ctx, &interfaces.CreateLoopbackInstance{})
	if err != nil {
		return fmt.Errorf("bridge %s: loopback: %w", i.Name, err)
	}
	if err := g.tag(ctx, lo.SwIfIndex, i.Name); err != nil {
		return err
	}
	if _, err := lc.SwInterfaceSetL2Bridge(ctx, &l2.SwInterfaceSetL2Bridge{RxSwIfIndex: lo.SwIfIndex, BdID: r.BdID,
		PortType: l2.L2_API_PORT_TYPE_BVI, Enable: true}); err != nil {
		return fmt.Errorf("bridge %s: BVI: %w", i.Name, err)
	}
	g.mu.Lock()
	g.bridges[i.Name] = r.BdID
	g.mu.Unlock()
	return nil
}

// delBridge releases the members still in the bridge, then deletes the BVI and the domain.
func (g *GoVPP) delBridge(ctx context.Context, i Interface, sw interface_types.InterfaceIndex) error {
	bridges, err := g.dumpBridges(ctx)
	if err != nil {
		return err
	}
	b := bridges[i.Name]
	lc := l2.NewServiceClient(g.conn)
	if b != nil {
		for _, m := range b.members {
			if _, err := lc.SwInterfaceSetL2Bridge(ctx, &l2.SwInterfaceSetL2Bridge{RxSwIfIndex: m, BdID: b.id, Enable: false}); err != nil {
				return fmt.Errorf("bridge %s: releasing a member: %w", i.Name, err)
			}
			g.setMember(m, "")
		}
		if _, err := lc.SwInterfaceSetL2Bridge(ctx, &l2.SwInterfaceSetL2Bridge{RxSwIfIndex: sw, BdID: b.id, PortType: l2.L2_API_PORT_TYPE_BVI, Enable: false}); err != nil {
			return fmt.Errorf("bridge %s: BVI: %w", i.Name, err)
		}
	}
	if _, err := interfaces.NewServiceClient(g.conn).DeleteLoopback(ctx, &interfaces.DeleteLoopback{SwIfIndex: sw}); err != nil {
		return fmt.Errorf("bridge %s: loopback: %w", i.Name, err)
	}
	if b != nil {
		if _, err := lc.BridgeDomainAddDelV2(ctx, &l2.BridgeDomainAddDelV2{BdID: b.id, IsAdd: false}); err != nil {
			return fmt.Errorf("bridge %s: %w", i.Name, err)
		}
	}
	g.mu.Lock()
	delete(g.bridges, i.Name)
	g.mu.Unlock()
	return nil
}

// setBridgeMember puts an interface into its bridge, or back to L3 when it left one.
func (g *GoVPP) setBridgeMember(ctx context.Context, sw interface_types.InterfaceIndex, bridge string) error {
	g.mu.Lock()
	cur, id := g.memberOf[sw], g.bridges[bridge]
	g.mu.Unlock()
	if cur == bridge {
		return nil
	}
	lc := l2.NewServiceClient(g.conn)
	if cur != "" {
		if _, err := lc.SwInterfaceSetL2Bridge(ctx, &l2.SwInterfaceSetL2Bridge{RxSwIfIndex: sw, Enable: false}); err != nil {
			return fmt.Errorf("leaving bridge %s: %w", cur, err)
		}
		g.setMember(sw, "")
	}
	if bridge == "" {
		return nil
	}
	if id == 0 {
		return fmt.Errorf("bridge %s does not exist", bridge)
	}
	if _, err := lc.SwInterfaceSetL2Bridge(ctx, &l2.SwInterfaceSetL2Bridge{RxSwIfIndex: sw, BdID: id, Enable: true}); err != nil {
		return fmt.Errorf("joining bridge %s: %w", bridge, err)
	}
	g.setMember(sw, bridge)
	return nil
}

func (g *GoVPP) setMember(sw interface_types.InterfaceIndex, bridge string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if bridge == "" {
		delete(g.memberOf, sw)
	} else {
		g.memberOf[sw] = bridge
	}
}
