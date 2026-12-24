package vpprender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/lcp"
	"github.com/gencore/ngfw/agent/internal/vppapi/pppoe"
	"github.com/gencore/ngfw/agent/internal/vppapi/tapv2"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// PPPoE server (DP-17, ADR-0092). pppoe-server runs on a control tap in the data-plane namespace;
// VPP's pppoe plugin hands it the PPPoE frames of the served interfaces (patch 0009). The server
// has an anchor: a loopback named like the server, holding its address and a linux-cp TUN pair,
// with each profile's pool routed to it. A live session is a pppoe_session interface unnumbered
// to the anchor, bound to the anchor's ACLs and with its features, and punting traffic for the
// appliance to the anchor's host side.

// PPPoEServerControl is the server's control plane: the tap and the interfaces it serves.
type PPPoEServerControl struct {
	// Interfaces are the served interfaces, sorted.
	Interfaces []string
}

const (
	// PPPoEServerHostIf is the control tap in the data-plane namespace: pppoe-server's
	// interface.
	PPPoEServerHostIf = "gc-pppoes"
	// PPPoEServerTag marks the control tap.
	PPPoEServerTag = TagPrefix + "pppoe-scp"
	// PPPoEServerMAC is the tap's host-side address; the plugin addresses the control frames
	// it hands over to it (patch 0009). It never appears on the wire: the plugin answers
	// clients from their port's address.
	PPPoEServerMAC    = "02:47:43:50:50:53"
	pppoeServerTapID  = 4088 // 4090 is the flow export's tap
	sessionNameSuffix = ":"
)

// PPPoEServerSession is a live session of the PPPoE server, as the agent's pppoesrv reports it.
type PPPoEServerSession struct {
	ID      uint16
	MAC     string
	Address netip.Addr
	// Profile is the user's profile now (another when over quota, ADR-0093 §3); Notice puts the
	// session in notice mode (§4).
	Profile string
	Notice  bool
}

// noticeTag names the ACL pair of sessions in notice mode.
func noticeTag(server string, out bool) string {
	if out {
		return outTag(server + "!notice")
	}
	return inTag(server + "!notice")
}

// noticeACLs let a session in notice mode reach only the notice address: DNS, HTTP and ICMP
// (ADR-0093 §4). Stateless: what comes back is from the notice address.
func noticeACLs(notice netip.Addr) (in, out []ACLRule) {
	n, any, all := netip.PrefixFrom(notice, 32), netip.MustParsePrefix("0.0.0.0/0"), AnyPort
	in = []ACLRule{
		{Action: ACLPermit, Src: any, Dst: n, Proto: 17, SrcPort: all, DstPort: PortRange{53, 53}},
		{Action: ACLPermit, Src: any, Dst: n, Proto: 6, SrcPort: all, DstPort: PortRange{53, 53}},
		{Action: ACLPermit, Src: any, Dst: n, Proto: 6, SrcPort: all, DstPort: PortRange{80, 80}},
		{Action: ACLPermit, Src: any, Dst: n, Proto: 1, SrcPort: PortRange{0, 255}, DstPort: PortRange{0, 255}},
		{Action: ACLDeny, Src: any, Dst: any, SrcPort: all, DstPort: all},
	}
	out = []ACLRule{
		{Action: ACLPermit, Src: n, Dst: any, SrcPort: all, DstPort: all},
		{Action: ACLDeny, Src: any, Dst: any, SrcPort: all, DstPort: all},
	}
	return in, out
}

// SessionInterface names a server session's VPP interface, <server>:<session id>: a name the
// configuration cannot give an interface.
func SessionInterface(server string, id uint16) string {
	return server + sessionNameSuffix + strconv.Itoa(int(id))
}

// ParseSessionInterface splits a server session's interface name into the server and the
// PPPoE session ID.
func ParseSessionInterface(name string) (server string, id uint16, ok bool) {
	server, n, found := strings.Cut(name, sessionNameSuffix)
	v, err := strconv.ParseUint(n, 10, 16)
	if !found || err != nil || v == 0 || server == "" {
		return "", 0, false
	}
	return server, uint16(v), true
}

// isServerSession says whether an owned interface name is a PPPoE server session's.
func isServerSession(name string) bool { return strings.Contains(name, sessionNameSuffix) }

// compilePPPoEServer adds the server's anchor, the routes of its pools and its control plane.
// It runs with the other interfaces, so zones, ACLs and features cover the anchor.
func compilePPPoEServer(cfg *appconfig.Config, st *State) appconfig.Problems {
	s := cfg.Network.PPPoEServer
	if s == nil {
		return nil
	}
	path := "/network/pppoe_server"
	if s.Disabled {
		st.Down[s.Name] = true
		return nil
	}
	addr, err := netip.ParseAddr(s.Address)
	if err != nil || !addr.Is4() {
		return appconfig.Problems{problem(path+"/address", "dataplane.pppoe_server_address", "%q is not an IPv4 address", s.Address)}
	}
	var probs appconfig.Problems
	ctl := &PPPoEServerControl{}
	for k, n := range s.Interfaces {
		i, ok := st.Interfaces[n]
		if !ok || i.l2() {
			probs = append(probs, problem(fmt.Sprintf("%s/interfaces/%d", path, k), "dataplane.bad_pppoe_server_if", "PPPoE server: %s is not a routed data-plane interface", n))
			continue
		}
		ctl.Interfaces = append(ctl.Interfaces, n)
	}
	slices.Sort(ctl.Interfaces)
	mtu := uint32(s.SessionMTU())
	addrs := []netip.Prefix{netip.PrefixFrom(addr, 32)}
	if n, err := netip.ParseAddr(s.NoticeAddress); err == nil && n.Is4() && n != addr {
		// The notice page's address (ADR-0093 §4), and the ACLs of sessions in notice mode.
		addrs = append(addrs, netip.PrefixFrom(n, 32))
		in, out := noticeACLs(n)
		st.ACLs[noticeTag(s.Name, false)], st.ACLs[noticeTag(s.Name, true)] = in, out
	}
	st.Interfaces[s.Name] = Interface{Name: s.Name, Kind: KindLoopback, Up: true, MTU: mtu, LCP: true, Addresses: addrs}
	for _, p := range s.Profiles {
		pool, err := netip.ParsePrefix(p.Pool)
		if err != nil {
			continue // the validator refused it
		}
		key := RouteKey{Prefix: pool.Masked(), Interface: s.Name}
		st.Routes[key] = Route{RouteKey: key, Preference: 1}
	}
	if len(ctl.Interfaces) > 0 {
		st.PPPoEServer = ctl
	}
	return probs
}

// compilePPPoEServerSessions adds the live sessions, last: each takes the anchor's ACLs, zone
// and features (ADR-0092 §5), so a subscriber costs no ACL of its own.
func compilePPPoEServerSessions(cfg *appconfig.Config, st *State, sessions []PPPoEServerSession) {
	s := cfg.Network.PPPoEServer
	if s == nil || s.Disabled {
		return
	}
	anchor, ok := st.Interfaces[s.Name]
	if !ok {
		return
	}
	for _, x := range sessions {
		if x.ID == 0 || !x.Address.Is4() || x.MAC == "" {
			continue
		}
		n := SessionInterface(s.Name, x.ID)
		st.Interfaces[n] = Interface{Name: n, Kind: KindPPPoE, Up: true, MTU: anchor.MTU, MSS: uint16(anchor.MTU) - pppoeMSSGap,
			PPPoEID: x.ID, PeerMAC: strings.ToLower(x.MAC), Peer: x.Address, Unnumbered: s.Name, Punt: s.Name,
			InACL: anchor.InACL, OutACL: anchor.OutACL, Table: anchor.Table}
		if x.Notice {
			// Notice mode: only the notice page; no zone, features or queue of the anchor.
			if _, ok := st.ACLs[noticeTag(s.Name, false)]; ok {
				i := st.Interfaces[n]
				i.InACL, i.OutACL = noticeTag(s.Name, false), noticeTag(s.Name, true)
				st.Interfaces[n] = i
				continue
			}
		}
		inherit(st, s.Name, n)
	}
}

// inherit gives interface to what the compile gave anchor, interface by interface.
func inherit(st *State, anchor, to string) {
	if z, ok := st.Zones[anchor]; ok {
		st.Zones[to] = z
	}
	if st.DPI[anchor] {
		st.DPI[to] = true
	}
	if m, ok := st.URPF[anchor]; ok {
		st.URPF[to] = m
	}
	if m, ok := st.IPS.Steer[anchor]; ok {
		st.IPS.Steer[to] = m
	}
	if st.IDS.Mirror[anchor] {
		st.IDS.Mirror[to] = true
	}
	if st.NAT.Inside[anchor] {
		st.NAT.Inside[to] = true
	}
	for _, out := range []bool{false, true} {
		k := AppPolicyKey{Interface: anchor, Output: out}
		if v, ok := st.AppPolicy[k]; ok {
			st.AppPolicy[AppPolicyKey{Interface: to, Output: out}] = slices.Clone(v)
		}
		if v, ok := st.IPSPolicy[k]; ok {
			st.IPSPolicy[AppPolicyKey{Interface: to, Output: out}] = v
		}
		if v, ok := st.QoS.Points[k]; ok {
			st.QoS.Points[AppPolicyKey{Interface: to, Output: out}] = v
		}
	}
}

// ---- GoVPP

// addPPPoEServerCP creates the control tap (fixed host MAC) and serves the interfaces by it.
func (g *GoVPP) addPPPoEServerCP(ctx context.Context, c PPPoEServerControl) error {
	mac, _ := ethernet_types.ParseMacAddress(PPPoEServerMAC)
	r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: pppoeServerTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 256, RxRingSz: 256, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: PPPoEServerHostIf,
		HostMacAddrSet: true, HostMacAddr: mac, Tag: PPPoEServerTag})
	if err != nil {
		return fmt.Errorf("pppoe server control tap: %w", err)
	}
	if _, err := interfaces.NewServiceClient(g.conn).SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}); err != nil {
		_, _ = tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: r.SwIfIndex})
		return err
	}
	g.pppoeSrvIdx, g.hasPPPoESrv = r.SwIfIndex, true
	return g.setPPPoEServerCP(ctx, c)
}

// setPPPoEServerCP makes the served interfaces exactly c's.
func (g *GoVPP) setPPPoEServerCP(ctx context.Context, c PPPoEServerControl) error {
	if !g.hasPPPoESrv {
		return errors.New("pppoe server control tap missing")
	}
	have, err := g.pppoeServerMappings(ctx)
	if err != nil {
		return err
	}
	want := map[interface_types.InterfaceIndex]bool{}
	for _, n := range c.Interfaces {
		sw, err := g.idx(n)
		if err != nil {
			return err
		}
		want[sw] = true
	}
	mac, _ := ethernet_types.ParseMacAddress(PPPoEServerMAC)
	pc := pppoe.NewServiceClient(g.conn)
	set := func(sw interface_types.InterfaceIndex, add bool) error {
		_, err := pc.PppoeCpAddDelInterface(ctx, &pppoe.PppoeCpAddDelInterface{IsAdd: add, CpSwIfIndex: g.pppoeSrvIdx, SwIfIndex: sw, CpMac: mac})
		if isUnknownMsg(err) {
			return errors.New("VPP's pppoe plugin lacks per-interface control planes (dataplane/patches/0009)")
		}
		return err
	}
	for sw := range have {
		if !want[sw] {
			if err := set(sw, false); err != nil {
				return fmt.Errorf("pppoe server: stop serving %s: %w", g.names[sw], err)
			}
		}
	}
	for sw := range want {
		if !have[sw] {
			if err := set(sw, true); err != nil {
				return fmt.Errorf("pppoe server: serve %s: %w", g.names[sw], err)
			}
		}
	}
	return nil
}

func (g *GoVPP) delPPPoEServerCP(ctx context.Context) error {
	if !g.hasPPPoESrv {
		return nil
	}
	if err := g.setPPPoEServerCP(ctx, PPPoEServerControl{}); err != nil && !strings.Contains(err.Error(), "0009") {
		return err
	}
	if _, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.pppoeSrvIdx}); err != nil {
		return err
	}
	g.hasPPPoESrv = false
	return nil
}

// pppoeServerMappings are the interfaces the server's control tap serves.
func (g *GoVPP) pppoeServerMappings(ctx context.Context) (map[interface_types.InterfaceIndex]bool, error) {
	out := map[interface_types.InterfaceIndex]bool{}
	if !g.hasPPPoESrv {
		return out, nil
	}
	ds, err := dumpOptional(func() ([]*pppoe.PppoeCpInterfaceDetails, error) {
		s, err := pppoe.NewServiceClient(g.conn).PppoeCpInterfaceDump(ctx, &pppoe.PppoeCpInterfaceDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("pppoe_cp_interface_dump: %w", err)
	}
	for _, d := range ds {
		if d.CpSwIfIndex == g.pppoeSrvIdx {
			out[d.SwIfIndex] = true
		}
	}
	return out, nil
}

// readPPPoEServer reads the control plane's served interfaces back into st.
func (g *GoVPP) readPPPoEServer(ctx context.Context, st *State) error {
	if !g.hasPPPoESrv {
		return nil
	}
	m, err := g.pppoeServerMappings(ctx)
	if err != nil {
		return err
	}
	c := &PPPoEServerControl{}
	for sw := range m {
		if n, ok := g.names[sw]; ok {
			c.Interfaces = append(c.Interfaces, n)
		}
	}
	slices.Sort(c.Interfaces)
	st.PPPoEServer = c
	return nil
}

// lcpHosts maps each linux-cp pair's host interface (VPP side) to its phy interface.
func (g *GoVPP) lcpHosts(ctx context.Context) (map[interface_types.InterfaceIndex]interface_types.InterfaceIndex, error) {
	out := map[interface_types.InterfaceIndex]interface_types.InterfaceIndex{}
	ls, err := lcp.NewServiceClient(g.conn).LcpItfPairGet(ctx, &lcp.LcpItfPairGet{Cursor: noInterface})
	if err != nil {
		return nil, err
	}
	for {
		d, _, err := ls.Recv()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("lcp_itf_pair_get: %w", err)
		}
		if d != nil {
			out[d.HostSwIfIndex] = d.PhySwIfIndex
		}
	}
}

// setPunt redirects IPv4 punted on i to the host side of i.Punt's linux-cp pair (or removes
// the redirect when i.Punt is empty).
func (g *GoVPP) setPunt(ctx context.Context, i Interface, add bool) error {
	sw, err := g.idx(i.Name)
	if err != nil {
		return err
	}
	var paths []fib_types.FibPath
	if add {
		via, err := g.idx(i.Punt)
		if err != nil {
			return err
		}
		hosts, err := g.lcpHosts(ctx)
		if err != nil {
			return err
		}
		host := interface_types.InterfaceIndex(noInterface)
		for h, phy := range hosts {
			if phy == via {
				host = h
			}
		}
		if host == interface_types.InterfaceIndex(noInterface) {
			return fmt.Errorf("punt %s: %s has no linux-cp pair", i.Name, i.Punt)
		}
		paths = []fib_types.FibPath{{SwIfIndex: uint32(host), Proto: fib_types.FIB_API_PATH_NH_PROTO_IP4}}
	}
	_, err = ip.NewServiceClient(g.conn).AddDelIPPuntRedirectV2(ctx, &ip.AddDelIPPuntRedirectV2{IsAdd: add,
		Punt: ip.PuntRedirectV2{RxSwIfIndex: sw, Af: ip_types.ADDRESS_IP4, NPaths: uint32(len(paths)), Paths: paths}})
	if err != nil {
		return fmt.Errorf("punt redirect on %s: %w", i.Name, err)
	}
	return nil
}

// readPunts returns, by rx interface, the interface whose host side IPv4 punts go to.
func (g *GoVPP) readPunts(ctx context.Context) (map[interface_types.InterfaceIndex]string, error) {
	out := map[interface_types.InterfaceIndex]string{}
	s, err := ip.NewServiceClient(g.conn).IPPuntRedirectV2Dump(ctx, &ip.IPPuntRedirectV2Dump{SwIfIndex: interface_types.InterfaceIndex(noInterface), Af: ip_types.ADDRESS_IP4})
	if err != nil {
		return nil, err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, fmt.Errorf("ip_punt_redirect_v2_dump: %w", err)
	}
	var hosts map[interface_types.InterfaceIndex]interface_types.InterfaceIndex
	for _, d := range ds {
		if len(d.Punt.Paths) == 0 {
			continue
		}
		if hosts == nil {
			if hosts, err = g.lcpHosts(ctx); err != nil {
				return nil, err
			}
		}
		// linux-cp redirects each pair's own phy to its host; only redirects from another
		// interface are the renderer's.
		if phy, ok := hosts[interface_types.InterfaceIndex(d.Punt.Paths[0].SwIfIndex)]; ok && phy != d.Punt.RxSwIfIndex {
			out[d.Punt.RxSwIfIndex] = g.names[phy]
		}
	}
	return out, nil
}
