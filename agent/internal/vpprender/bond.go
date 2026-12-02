package vpprender

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/bond"
	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/lacp"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Link aggregation (DP-05, ADR-0046). A bond is a VPP bond interface over physical devices.
// Members are not interfaces of their own in the rendered state: they carry no address, zone,
// ACL or linux-cp pair, and the bond's identity includes them, so changing the member set
// re-creates the bond (members change rarely; a brief outage on that bond is accepted).
// LACP and XOR hash on layer 3 and 4 (the usual choice for a router: flows of one host pair
// spread over the links), so the switch side may use any hash.

// bondMembers maps each member interface name to its bond, for the interface loop to skip.
func bondMembers(cfg *appconfig.Config) map[string]string {
	out := map[string]string{}
	for _, b := range cfg.Network.Bonds {
		for _, m := range b.Members {
			out[m] = b.Name
		}
	}
	return out
}

// compileBonds adds the bonds. It runs after the physical interfaces (whose ports it resolves)
// and before the VLANs, which may sit on a bond.
func compileBonds(cfg *appconfig.Config, ports map[string]Port, management map[string]bool, st *State, base func(string, appconfig.IPConfig, string) Interface) appconfig.Problems {
	var probs appconfig.Problems
	ifaces := map[string]appconfig.Interface{}
	for _, i := range cfg.Network.Interfaces {
		ifaces[i.Name] = i
	}
	for k, b := range cfg.Network.Bonds {
		path := fmt.Sprintf("/network/bonds/%d", k)
		i := base(b.Name, b.IPConfig, path)
		i.Kind, i.BondMode, i.BondFast = KindBond, string(b.Mode), b.LACPFast
		ok := true
		for j, m := range b.Members {
			mp := fmt.Sprintf("%s/members/%d", path, j)
			ifc, known := ifaces[m]
			port, hasPort := ports[m]
			switch {
			case !known || management[m]:
				probs = append(probs, problem(mp, "dataplane.bad_member", "bond %s: member %s is not a data-plane interface", b.Name, m))
				ok = false
			case !hasPort:
				probs = append(probs, problem(mp, "dataplane.no_port", "bond %s: member %s has no port in agent.json dataplane.ports", b.Name, m))
				ok = false
			case port.Host != "":
				probs = append(probs, problem(mp, "dataplane.bad_member", "bond %s: member %s is a host (af_packet) port; bonds take NIC ports", b.Name, m))
				ok = false
			default:
				dev := port.Device
				if dev == "" {
					dev = ifc.Name
				}
				i.Members = append(i.Members, dev)
			}
		}
		if !ok {
			continue
		}
		slices.Sort(i.Members)
		st.Interfaces[i.Name] = i
	}
	return probs
}

func toBondMode(m string) bond.BondMode {
	switch m {
	case string(appconfig.BondActiveBackup):
		return bond.BOND_API_MODE_ACTIVE_BACKUP
	case string(appconfig.BondXOR):
		return bond.BOND_API_MODE_XOR
	}
	return bond.BOND_API_MODE_LACP
}

func fromBondMode(m bond.BondMode) string {
	switch m {
	case bond.BOND_API_MODE_ACTIVE_BACKUP:
		return string(appconfig.BondActiveBackup)
	case bond.BOND_API_MODE_XOR:
		return string(appconfig.BondXOR)
	case bond.BOND_API_MODE_LACP:
		return string(appconfig.BondLACP)
	}
	return strings.ToLower(strings.TrimPrefix(m.String(), "BOND_API_MODE_"))
}

// bondInfo is what the dump learns about one VPP bond.
type bondInfo struct {
	mode    string
	fast    bool
	members []string // device names, sorted
}

// dumpBonds reads the bonds and their members. A VPP without bonds (none created) answers with
// an empty list; the bond API is in VPP core, so it always exists.
func (g *GoVPP) dumpBonds(ctx context.Context) (map[interface_types.InterfaceIndex]*bondInfo, error) {
	bc := bond.NewServiceClient(g.conn)
	out := map[interface_types.InterfaceIndex]*bondInfo{}
	ds, err := bc.SwBondInterfaceDump(ctx, &bond.SwBondInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	bonds, err := collect(ds.Recv)
	if err != nil {
		return nil, fmt.Errorf("sw_bond_interface_dump: %w", err)
	}
	for _, b := range bonds {
		info := &bondInfo{mode: fromBondMode(b.Mode)}
		ms, err := bc.SwMemberInterfaceDump(ctx, &bond.SwMemberInterfaceDump{SwIfIndex: b.SwIfIndex})
		if err != nil {
			return nil, err
		}
		members, err := collect(ms.Recv)
		if err != nil {
			return nil, fmt.Errorf("sw_member_interface_dump: %w", err)
		}
		for _, m := range members {
			info.members = append(info.members, m.InterfaceName)
			info.fast = info.fast || !m.IsLongTimeout
		}
		slices.Sort(info.members)
		if info.mode != string(appconfig.BondLACP) {
			info.fast = false // the LACP rate means nothing for the other modes
		}
		out[b.SwIfIndex] = info
	}
	return out, nil
}

// deviceIndex finds a VPP device by name (bond members are not tagged).
func (g *GoVPP) deviceIndex(ctx context.Context, name string) (interface_types.InterfaceIndex, error) {
	ic := interfaces.NewServiceClient(g.conn)
	ds, err := ic.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface), NameFilterValid: true, NameFilter: name})
	if err != nil {
		return 0, err
	}
	all, err := collect(ds.Recv)
	if err != nil {
		return 0, err
	}
	for _, d := range all {
		if d.InterfaceName == name {
			return d.SwIfIndex, nil
		}
	}
	return 0, fmt.Errorf("VPP has no device %s (check startup.conf and agent.json dataplane.ports)", name)
}

// addBond creates the bond, sets the members' MTU, adds them and brings them up (a member that is down never
// joins the aggregate).
func (g *GoVPP) addBond(ctx context.Context, i Interface) error {
	bc := bond.NewServiceClient(g.conn)
	req := &bond.BondCreate2{Mode: toBondMode(i.BondMode), Lb: bond.BOND_API_LB_ALGO_L34, ID: noInterface}
	if i.MAC != "" {
		mac, err := ethernet_types.ParseMacAddress(i.MAC)
		if err != nil {
			return err
		}
		req.UseCustomMac, req.MacAddress = true, mac
	}
	r, err := bc.BondCreate2(ctx, req)
	if err != nil {
		return fmt.Errorf("bond %s: %w", i.Name, err)
	}
	if err := g.tag(ctx, r.SwIfIndex, i.Name); err != nil {
		return err
	}
	ic := interfaces.NewServiceClient(g.conn)
	for _, m := range i.Members {
		sw, err := g.deviceIndex(ctx, m)
		if err != nil {
			return fmt.Errorf("bond %s: %w", i.Name, err)
		}
		// The members' hardware MTU is set before they join (frames of the bond's MTU must fit
		// on every link); an MTU change therefore re-creates the bond (identity).
		if _, err := ic.HwInterfaceSetMtu(ctx, &interfaces.HwInterfaceSetMtu{SwIfIndex: sw, Mtu: uint16(i.MTU)}); err != nil {
			return fmt.Errorf("bond %s: mtu %d on member %s: %w", i.Name, i.MTU, m, err)
		}
		if _, err := bc.BondAddMember(ctx, &bond.BondAddMember{SwIfIndex: sw, BondSwIfIndex: r.SwIfIndex,
			IsLongTimeout: !i.BondFast}); err != nil {
			return fmt.Errorf("bond %s: adding member %s: %w", i.Name, m, err)
		}
		if _, err := ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: sw, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}); err != nil {
			return fmt.Errorf("bond %s: member %s up: %w", i.Name, m, err)
		}
	}
	return nil
}

// BondMemberStatus is the live state of one bond member.
type BondMemberStatus struct {
	Port   string // VPP device name
	LinkUp bool
	// LACP only: InUse is set while the member collects and distributes (it carries traffic);
	// Partner is the switch's LACP system id; Defaulted means no LACP partner is heard.
	InUse     bool
	Partner   string
	Defaulted bool
}

// BondStatus is the live state of one owned bond.
type BondStatus struct {
	Name          string
	Mode          string
	ActiveMembers int
	Members       []BondMemberStatus
}

// LACP actor/partner state bits (IEEE 802.1AX).
const (
	lacpCollecting   = 0x10
	lacpDistributing = 0x20
	lacpDefaulted    = 0x40
)

// BondStatus reads the owned bonds: link state of each member, and LACP negotiation.
func (g *GoVPP) BondStatus(ctx context.Context) ([]BondStatus, error) {
	ic := interfaces.NewServiceClient(g.conn)
	ds, err := ic.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	all, err := collect(ds.Recv)
	if err != nil {
		return nil, err
	}
	linkUp := map[interface_types.InterfaceIndex]bool{}
	for _, d := range all {
		linkUp[d.SwIfIndex] = d.Flags&interface_types.IF_STATUS_API_FLAG_LINK_UP != 0
	}
	type lacpInfo struct {
		actor, partner uint8
		system         string
	}
	lacps := map[interface_types.InterfaceIndex]lacpInfo{}
	ls, err := dumpOptional(func() ([]*lacp.SwInterfaceLacpDetails, error) {
		s, err := lacp.NewServiceClient(g.conn).SwInterfaceLacpDump(ctx, &lacp.SwInterfaceLacpDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, err
	}
	for _, l := range ls {
		lacps[l.SwIfIndex] = lacpInfo{actor: l.ActorState, partner: l.PartnerState, system: l.PartnerSystem.String()}
	}
	bc := bond.NewServiceClient(g.conn)
	bs, err := bc.SwBondInterfaceDump(ctx, &bond.SwBondInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	bonds, err := collect(bs.Recv)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	names := maps.Clone(g.names)
	g.mu.Unlock()
	out := []BondStatus{}
	for _, b := range bonds {
		name, owned := names[b.SwIfIndex]
		if !owned {
			continue
		}
		st := BondStatus{Name: name, Mode: fromBondMode(b.Mode), ActiveMembers: int(b.ActiveMembers), Members: []BondMemberStatus{}}
		ms, err := bc.SwMemberInterfaceDump(ctx, &bond.SwMemberInterfaceDump{SwIfIndex: b.SwIfIndex})
		if err != nil {
			return nil, err
		}
		members, err := collect(ms.Recv)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			s := BondMemberStatus{Port: m.InterfaceName, LinkUp: linkUp[m.SwIfIndex]}
			if l, ok := lacps[m.SwIfIndex]; ok {
				s.InUse = l.actor&(lacpCollecting|lacpDistributing) == lacpCollecting|lacpDistributing
				s.Defaulted = l.actor&lacpDefaulted != 0
				if !s.Defaulted {
					s.Partner = l.system
				}
			}
			st.Members = append(st.Members, s)
		}
		slices.SortFunc(st.Members, func(a, b BondMemberStatus) int { return strings.Compare(a.Port, b.Port) })
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b BondStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// LinkStatus is the live state of one owned interface.
type LinkStatus struct {
	Name      string
	AdminUp   bool
	LinkUp    bool
	SpeedMbps uint32 // 0 when the driver does not report it
	MAC       string
}

// LinkStatus reads admin and link state of the owned interfaces (bonds' members are not owned:
// see BondStatus).
func (g *GoVPP) LinkStatus(ctx context.Context) ([]LinkStatus, error) {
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
	out := []LinkStatus{}
	for _, d := range all {
		name, owned := names[d.SwIfIndex]
		if !owned {
			continue
		}
		l := LinkStatus{Name: name, AdminUp: d.Flags&interface_types.IF_STATUS_API_FLAG_ADMIN_UP != 0,
			LinkUp: d.Flags&interface_types.IF_STATUS_API_FLAG_LINK_UP != 0}
		// ~0 is "unknown" (virtio and tunnels report it): no speed rather than 4294967 Mbit/s.
		if d.LinkSpeed != ^uint32(0) {
			l.SpeedMbps = d.LinkSpeed / 1000
		}
		if d.L2Address != (ethernet_types.MacAddress{}) { // tunnels have no MAC
			l.MAC = d.L2Address.String()
		}
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b LinkStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
