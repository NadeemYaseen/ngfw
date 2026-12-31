package vpprender

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.fd.io/govpp/adapter"
	"go.fd.io/govpp/api"

	"github.com/gencore/ngfw/agent/internal/vppapi/acl"
	"github.com/gencore/ngfw/agent/internal/vppapi/acl_types"
	afpacket "github.com/gencore/ngfw/agent/internal/vppapi/af_packet"
	afxdp "github.com/gencore/ngfw/agent/internal/vppapi/af_xdp"
	"github.com/gencore/ngfw/agent/internal/vppapi/bond"
	"github.com/gencore/ngfw/agent/internal/vppapi/det44"
	"github.com/gencore/ngfw/agent/internal/vppapi/dhcp"
	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/feature"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/flowprobe"
	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/agent/internal/vppapi/gfw"
	"github.com/gencore/ngfw/agent/internal/vppapi/gsteer"
	"github.com/gencore/ngfw/agent/internal/vppapi/ikev2"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip6_nd"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ipfix_export"
	"github.com/gencore/ngfw/agent/internal/vppapi/ipip"
	"github.com/gencore/ngfw/agent/internal/vppapi/ipsec"
	"github.com/gencore/ngfw/agent/internal/vppapi/lcp"
	"github.com/gencore/ngfw/agent/internal/vppapi/memif"
	"github.com/gencore/ngfw/agent/internal/vppapi/mss_clamp"
	nat "github.com/gencore/ngfw/agent/internal/vppapi/nat44_ed"
	"github.com/gencore/ngfw/agent/internal/vppapi/nat64"
	"github.com/gencore/ngfw/agent/internal/vppapi/nat_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/policer"
	"github.com/gencore/ngfw/agent/internal/vppapi/policer_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/span"
	"github.com/gencore/ngfw/agent/internal/vppapi/tapv2"
	"github.com/gencore/ngfw/agent/internal/vppapi/tunnel_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/urpf"
	"github.com/gencore/ngfw/agent/internal/vppapi/vlib"
	wg "github.com/gencore/ngfw/agent/internal/vppapi/wireguard"
	"github.com/gencore/ngfw/agent/internal/vppmetrics"
	"github.com/gencore/ngfw/pkg/policy"
)

// RouteSource is the FIB source the agent's static routes use. Priority 15 is above linux-cp's
// lcp-rt (16.2), so configured static routes win over dynamic ones (ADR-0026 §3).
const (
	RouteSource         = "gencore-static"
	routeSourcePriority = 15
	tablePrefix         = "gc:"
	noInterface         = ^uint32(0)
)

// GoVPP is the Dataplane adapter for a real VPP over the binary API.
type GoVPP struct {
	conn api.Connection
	src  uint8
	// Netns is the network namespace of linux-cp and the flow export TAP (default dataplane).
	Netns string
	// HostNetns is the namespace path of VPP's kernel ports (AF_XDP's link setup); empty: the
	// agent's own, as on an appliance. The live tests' VPP runs in a container.
	HostNetns string
	// CustomAppsPath is where the custom applications file is written for gdpi (ADR-0120);
	// CustomAppsVPPPath is the same file as VPP sees it when VPP runs in a container (the live
	// tests), empty when it is the same path.
	CustomAppsPath, CustomAppsVPPPath string

	mu        sync.RWMutex                              // guards index and names for Name()
	index     map[string]interface_types.InterfaceIndex // logical name → sw_if_index, refreshed by Dump
	bridges   map[string]uint32                         // owned bridge name → bd_id, refreshed by Dump
	memberOf  map[interface_types.InterfaceIndex]string // bridge member → bridge name, refreshed by Dump
	names     map[interface_types.InterfaceIndex]string
	acls      map[string]uint32 // owned ACL tag → acl_index, refreshed by Dump
	exportIdx interface_types.InterfaceIndex
	hasExport bool
	// The TLS inspection proxy's TAP (ADR-0181).
	hasTLS  bool
	tlsIdx  interface_types.InterfaceIndex
	idsIdx  interface_types.InterfaceIndex
	hasIDS  bool
	zeekIdx interface_types.InterfaceIndex
	hasZeek bool
	// idsGSO and zeekGSO: the mirror TAP carries GSO super-frames (IDS-11). An agent before
	// that made TAPs without GSO, which VPP drops super-frames on; they are recreated.
	idsGSO, zeekGSO bool
	// gsteer TAP pair (ADR-0035): [0] to Suricata, [1] back.
	ipsIdx   [2]interface_types.InterfaceIndex
	hasIPS   [2]bool
	ipsMemif [2]bool // the pair interface is a memif (else a TAP)
	// pppoeIdx is the PPPoE control tap (ADR-0051).
	pppoeIdx interface_types.InterfaceIndex
	hasPPPoE bool
	// pppoeSrvIdx is the PPPoE server's control tap (ADR-0092).
	pppoeSrvIdx interface_types.InterfaceIndex
	hasPPPoESrv bool
	// natLogging is the NAT event export state this connection set (VPP cannot report it).
	natLogging bool
	// v6auto is the router-discovery state this connection set per interface (rd_cp has no
	// dump, ADR-0079); dhcp6On whether the DHCPv6 clients were enabled (under mu).
	v6auto  map[interface_types.InterfaceIndex]bool
	dhcp6On bool
	// natTimeouts are the session timeouts this connection set (VPP has no getter), and
	// natSessionLimit the session limit.
	natTimeouts     NATTimeouts
	natSessionLimit uint32
	// wgPeers maps WGPeer keys to VPP peer indexes.
	wgPeers map[string]uint32
	// ipsecSrc is the FIB source of the remote-access client routes (ipsecSource; under mu).
	ipsecSrc   uint8
	ipsecSrcOK bool
}

// aclIndex returns the VPP acl_index of an owned ACL tag.
func (g *GoVPP) aclIndex(tag string) (uint32, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	i, ok := g.acls[tag]
	return i, ok
}

// ACLIndex is aclIndex for rule hit counters (ADR-0030 §1).
func (g *GoVPP) ACLIndex(tag string) (uint32, bool) { return g.aclIndex(tag) }

// Name returns the logical name of a VPP interface index for flow records ("" if not owned).
func (g *GoVPP) Name(idx uint32) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.names[interface_types.InterfaceIndex(idx)]
}

// Indexes returns the VPP interface indexes the agent owns.
func (g *GoVPP) Indexes() []uint32 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]uint32, 0, len(g.names))
	for i := range g.names {
		out = append(out, uint32(i))
	}
	return out
}

// NewGoVPP binds to a connection and registers the agent's route source. Source ids are not
// stable across VPP restarts, so call it again after every reconnect.
func NewGoVPP(ctx context.Context, conn api.Connection) (*GoVPP, error) {
	g := &GoVPP{conn: conn, Netns: "dataplane", index: map[string]interface_types.InterfaceIndex{}, names: map[interface_types.InterfaceIndex]string{},
		acls: map[string]uint32{}, bridges: map[string]uint32{}, memberOf: map[interface_types.InterfaceIndex]string{}, v6auto: map[interface_types.InterfaceIndex]bool{}}
	// Per-rule match counters for rule hits (ADR-0030 §1); idempotent, and lost on a VPP restart.
	if _, err := acl.NewServiceClient(conn).ACLStatsIntfCountersEnable(ctx, &acl.ACLStatsIntfCountersEnable{Enable: true}); err != nil {
		return nil, fmt.Errorf("enable ACL counters: %w", err)
	}
	fc := fib.NewServiceClient(conn)
	stream, err := fc.FibSourceDump(ctx, &fib.FibSourceDump{})
	if err != nil {
		return nil, err
	}
	found := false
	for {
		d, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if d.Src.Name == RouteSource {
			g.src, found = d.Src.ID, true
		}
	}
	if !found {
		r, err := fc.FibSourceAdd(ctx, &fib.FibSourceAdd{Src: fib.FibSource{Name: RouteSource, Priority: routeSourcePriority}})
		if err != nil {
			return nil, fmt.Errorf("register FIB source %s: %w", RouteSource, err)
		}
		g.src = r.ID
	}
	return g, nil
}

// ---- conversions

func toAddress(a netip.Addr) ip_types.Address {
	if a.Is4() {
		return ip_types.Address{Af: ip_types.ADDRESS_IP4, Un: ip_types.AddressUnionIP4(a.As4())}
	}
	return ip_types.Address{Af: ip_types.ADDRESS_IP6, Un: ip_types.AddressUnionIP6(a.As16())}
}

func fromAddress(a ip_types.Address) netip.Addr {
	if a.Af == ip_types.ADDRESS_IP4 {
		return netip.AddrFrom4(a.Un.GetIP4())
	}
	return netip.AddrFrom16(a.Un.GetIP6())
}

func toPrefix(p netip.Prefix) ip_types.Prefix {
	return ip_types.Prefix{Address: toAddress(p.Addr()), Len: uint8(p.Bits())}
}

func fromPrefix(p ip_types.Prefix) netip.Prefix {
	return netip.PrefixFrom(fromAddress(p.Address), int(p.Len))
}

func collect[T any](recv func() (*T, error)) ([]*T, error) {
	var out []*T
	for {
		d, err := recv()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
}

// errRetryCursor is VPP's VNET_API_ERROR_EAGAIN: a cursor-paged dump (REPLY_AND_DETAILS_MACRO)
// stopped early, because it ran past its time slice or the client's queue filled, and its
// reply carries the cursor to resume from.
const errRetryCursor = api.VPPApiError(-165)

// paged reads a cursor-paged dump to its end: open starts the stream at a cursor, cursorOf
// reads the reply's cursor. A busy VPP answers part of the dump with errRetryCursor (seen on
// the lab appliance as "lcp_itf_pair_get: Retry stream call with cursor", which failed a
// commit), and the rest comes from calling again at the cursor.
func paged[D, R any](open func(cursor uint32) (func() (*D, *R, error), error), cursorOf func(*R) uint32, each func(*D)) error {
	cursor := noInterface
	for range 1 << 16 {
		recv, err := open(cursor)
		if err != nil {
			return err
		}
		for {
			d, r, err := recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, errRetryCursor) && r != nil {
				cursor = cursorOf(r)
				break
			}
			if err != nil {
				return err
			}
			if d != nil {
				each(d)
			}
		}
	}
	return fmt.Errorf("dump did not end after %d retries at a cursor", 1<<16)
}

// ---- Dump

// Dump implements Dataplane (ADR-0026 §3: tagged interfaces, gc: tables, routes of our source).
func (g *GoVPP) Dump(ctx context.Context) (*State, error) {
	ic := interfaces.NewServiceClient(g.conn)
	st := NewState()
	ds, err := ic.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	all, err := collect(ds.Recv)
	if err != nil {
		return nil, fmt.Errorf("sw_interface_dump: %w", err)
	}
	index, names := map[string]interface_types.InterfaceIndex{}, map[interface_types.InterfaceIndex]string{}
	g.hasExport, g.hasIDS, g.hasIPS, g.ipsMemif, g.hasPPPoE, g.hasPPPoESrv = false, false, [2]bool{}, [2]bool{}, false, false
	g.hasZeek, g.hasTLS = false, false
	for _, d := range all {
		if c, ok := parsePPPoETag(d.Tag); ok {
			g.pppoeIdx, g.hasPPPoE, st.PPPoE = d.SwIfIndex, true, &c
			continue
		}
		if d.Tag == PPPoEServerTag {
			g.pppoeSrvIdx, g.hasPPPoESrv = d.SwIfIndex, true
			continue
		}
		if d.Tag == ExportTag {
			g.exportIdx, g.hasExport = d.SwIfIndex, true
			continue
		}
		if d.Tag == TLSTag {
			g.tlsIdx, g.hasTLS = d.SwIfIndex, true
			st.TLS.Tap = true
			continue
		}
		if d.Tag == IDSTag {
			g.idsIdx, g.hasIDS = d.SwIfIndex, true
			continue
		}
		if d.Tag == ZeekTag {
			g.zeekIdx, g.hasZeek = d.SwIfIndex, true
			continue
		}
		if k := slices.Index([]string{IPSTxTag, IPSRxTag}, d.Tag); k >= 0 {
			g.ipsIdx[k], g.hasIPS[k], g.ipsMemif[k] = d.SwIfIndex, true, d.InterfaceDevType == "memif"
			continue
		}
		if name, ok := strings.CutPrefix(d.Tag, TagPrefix); ok {
			index[name], names[d.SwIfIndex] = d.SwIfIndex, name
		}
	}
	g.mu.Lock()
	g.index, g.names = index, names
	g.mu.Unlock()
	hosts := map[interface_types.InterfaceIndex]string{}
	// A DPDK-only appliance does not load the af_packet plugin (and may omit dhcp): no such
	// interfaces then, rather than a failed readback (first lab run on DPDK, 2026-11-26).
	afs, err := dumpOptional(func() ([]*afpacket.AfPacketDetails, error) {
		as, err := afpacket.NewServiceClient(g.conn).AfPacketDump(ctx, &afpacket.AfPacketDump{})
		if err != nil {
			return nil, err
		}
		return collect(as.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("af_packet_dump: %w", err)
	}
	for _, a := range afs {
		hosts[a.SwIfIndex] = a.HostIfName
	}
	tuns, err := g.tunTaps(ctx)
	if err != nil {
		return nil, err
	}
	dhcpOn := map[interface_types.InterfaceIndex]bool{}
	clients, err := dumpOptional(func() ([]*dhcp.DHCPClientDetails, error) {
		dcs, err := dhcp.NewServiceClient(g.conn).DHCPClientDump(ctx, &dhcp.DHCPClientDump{})
		if err != nil {
			return nil, err
		}
		return collect(dcs.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("dhcp_client_dump: %w", err)
	}
	for _, c := range clients {
		dhcpOn[c.Client.SwIfIndex] = true
		if r := fromAddress(c.Lease.RouterAddress); c.Lease.State == dhcp.DHCP_CLIENT_STATE_API_BOUND && r.IsValid() && !r.IsUnspecified() && names[c.Client.SwIfIndex] != "" {
			st.DHCPRouters[names[c.Client.SwIfIndex]] = r
		}
		if c.Lease.State == dhcp.DHCP_CLIENT_STATE_API_BOUND && names[c.Client.SwIfIndex] != "" {
			for _, d := range c.Lease.DomainServer {
				if a := fromAddress(d.Address); a.IsValid() {
					st.DHCPDNS[names[c.Client.SwIfIndex]] = append(st.DHCPDNS[names[c.Client.SwIfIndex]], a)
				}
			}
		}
	}
	bridges, err := g.dumpBridges(ctx)
	if err != nil {
		return nil, err
	}
	bviOf, memberOf, bdIDs := map[interface_types.InterfaceIndex]string{}, map[interface_types.InterfaceIndex]string{}, map[string]uint32{}
	for name, b := range bridges {
		bviOf[b.bvi], bdIDs[name] = name, b.id
		for _, m := range b.members {
			memberOf[m] = name
		}
	}
	g.mu.Lock()
	g.bridges, g.memberOf = bdIDs, memberOf
	g.mu.Unlock()
	bondIfs, err := g.dumpBonds(ctx)
	if err != nil {
		return nil, err
	}
	wgIfs, err := g.dumpWireGuard(ctx, st)
	if err != nil {
		return nil, err
	}
	pppoeIfs, err := g.dumpPPPoE(ctx)
	if err != nil {
		return nil, err
	}
	if err := g.dumpURPF(ctx, st); err != nil {
		return nil, err
	}
	tunnels, err := g.dumpIPsec(ctx, st)
	if err != nil {
		return nil, err
	}
	if err := g.dumpCoPP(ctx, st); err != nil {
		return nil, err
	}
	if _, err := g.dumpLLDP(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpACLTimeouts(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpNPT(ctx, st, names); err != nil {
		return nil, err
	}
	if err := g.dumpRARouters(ctx, st, names); err != nil {
		return nil, err
	}
	lcpOn := map[interface_types.InterfaceIndex]bool{}
	if err := g.lcpPairs(ctx, func(d *lcp.LcpItfPairDetails) { lcpOn[d.PhySwIfIndex] = true }); err != nil {
		return nil, err
	}

	// ACLs tagged gc: and the per-interface bindings (ADR-0027 §7).
	ac := acl.NewServiceClient(g.conn)
	acls := map[string]uint32{}
	tagOf := map[uint32]string{}
	ads, err := ac.ACLDump(ctx, &acl.ACLDump{ACLIndex: noInterface})
	if err != nil {
		return nil, err
	}
	aclList, err := collect(ads.Recv)
	if err != nil {
		return nil, fmt.Errorf("acl_dump: %w", err)
	}
	for _, a := range aclList {
		tagOf[a.ACLIndex] = a.Tag
		if !strings.HasPrefix(a.Tag, TagPrefix) {
			continue
		}
		acls[a.Tag] = a.ACLIndex
		rules := make([]ACLRule, 0, len(a.R))
		for _, r := range a.R {
			rules = append(rules, fromACLRule(r))
		}
		st.ACLs[a.Tag] = rules
	}
	g.mu.Lock()
	g.acls = acls
	g.mu.Unlock()
	bound := map[interface_types.InterfaceIndex][2]string{}
	bds, err := ac.ACLInterfaceListDump(ctx, &acl.ACLInterfaceListDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	bindings, err := collect(bds.Recv)
	if err != nil {
		return nil, fmt.Errorf("acl_interface_list_dump: %w", err)
	}
	for _, b := range bindings {
		// Anything other than exactly our one ACL per direction reads as foreign and is rebound.
		side := func(list []uint32) string {
			switch len(list) {
			case 0:
				return ""
			case 1:
				return tagOf[list[0]]
			}
			return "(several)"
		}
		n := min(int(b.NInput), len(b.Acls))
		bound[b.SwIfIndex] = [2]string{side(b.Acls[:n]), side(b.Acls[n:])}
	}

	ipc := ip.NewServiceClient(g.conn)
	unnumbered := map[interface_types.InterfaceIndex]interface_types.InterfaceIndex{}
	uds, err := ipc.IPUnnumberedDump(ctx, &ip.IPUnnumberedDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	unums, err := collect(uds.Recv)
	if err != nil {
		return nil, fmt.Errorf("ip_unnumbered_dump: %w", err)
	}
	for _, u := range unums {
		unnumbered[u.SwIfIndex] = u.IPSwIfIndex
	}
	mss, err := g.dumpMSS(ctx)
	if err != nil {
		return nil, err
	}
	punts, err := g.readPunts(ctx)
	if err != nil {
		return nil, err
	}
	if err := g.readPPPoEServer(ctx, st); err != nil {
		return nil, err
	}
	v6, err := g.readV6(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range all {
		name, owned := g.names[d.SwIfIndex]
		if !owned {
			continue
		}
		i := Interface{Name: name, Up: d.Flags&interface_types.IF_STATUS_API_FLAG_ADMIN_UP != 0, MAC: d.L2Address.String(),
			DHCP: dhcpOn[d.SwIfIndex], LCP: lcpOn[d.SwIfIndex], InACL: bound[d.SwIfIndex][0], OutACL: bound[d.SwIfIndex][1]}
		switch {
		case pppoeIfs[d.SwIfIndex] != nil:
			s := pppoeIfs[d.SwIfIndex]
			i.Kind, i.Parent, i.PPPoEID, i.PeerMAC, i.Peer = KindPPPoE, g.names[s.EncapIfIndex], s.SessionID, s.ClientMac.String(), fromAddress(s.ClientIP)
			if isServerSession(name) {
				i.Parent = "" // the port a server session runs over is the plugin's to know
			}
			i.MAC = "" // the session has no address of its own
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case uint32(d.SwIfIndex) != d.SupSwIfIndex:
			i.Kind, i.Parent, i.VLAN = KindVLAN, g.names[interface_types.InterfaceIndex(d.SupSwIfIndex)], d.SubOuterVlanID
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case hosts[d.SwIfIndex] != "":
			i.Kind, i.Port, i.MTU = KindAFPacket, hosts[d.SwIfIndex], uint32(d.LinkMtu)
		case d.InterfaceDevType == afXDPDevType:
			// VPP names it <kernel interface>/<instance> (the renderer gives no name).
			host := d.InterfaceName
			if k := strings.LastIndexByte(host, '/'); k > 0 {
				host = host[:k]
			}
			i.Kind, i.Port = KindAFXDP, host
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case tuns[d.SwIfIndex] != "":
			i.Kind, i.Port, i.MAC = KindTun, tuns[d.SwIfIndex], "" // a TUN has no link-layer address
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case tunnels.ipip[d.SwIfIndex] != nil:
			t := tunnels.ipip[d.SwIfIndex]
			i.Kind, i.TunSrc, i.TunDst = KindIPIP, fromAddress(t.Src), fromAddress(t.Dst)
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case hasKey(tunnels.itfs, d.SwIfIndex):
			i.Kind, i.P2MP = KindIPsec, tunnels.itfs[d.SwIfIndex]
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case bviOf[d.SwIfIndex] != "" && bviOf[d.SwIfIndex] == name:
			i.Kind = KindBridge
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
			// The ACL plugin's L2 features on a BVI are drift: the bindings are set again,
			// which turns them off (bviL2ACL).
			if i.InACL != "" || i.OutACL != "" {
				leak, err := g.bviL2ACLOn(ctx, d.SwIfIndex)
				if err != nil {
					return nil, err
				}
				if leak {
					i.InACL, i.OutACL = "", ""
				}
			}
		case strings.HasPrefix(d.InterfaceName, "loop"):
			i.Kind = KindLoopback
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case bondIfs[d.SwIfIndex] != nil:
			b := bondIfs[d.SwIfIndex]
			i.Kind, i.BondMode, i.BondFast, i.Members = KindBond, b.mode, b.fast, b.members
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		case wgIfs[d.SwIfIndex] != nil:
			w := wgIfs[d.SwIfIndex]
			i.Kind, i.WGPort, i.WGSource, i.WGPublic = KindWireGuard, w.Port, fromAddress(w.SrcIP), base64.StdEncoding.EncodeToString(w.PublicKey)
			if len(d.Mtu) > 0 {
				i.MTU = d.Mtu[0]
			}
		default:
			i.Kind, i.Port, i.MTU = KindDevice, d.InterfaceName, uint32(d.LinkMtu)
		}
		i.Unnumbered = g.names[unnumbered[d.SwIfIndex]]
		i.Punt = punts[d.SwIfIndex]
		i.Bridge = memberOf[d.SwIfIndex]
		g.fillV6(&i, d.SwIfIndex, v6)
		i.MSS = mss[d.SwIfIndex]
		t, err := ic.SwInterfaceGetTable(ctx, &interfaces.SwInterfaceGetTable{SwIfIndex: d.SwIfIndex})
		if err != nil {
			return nil, fmt.Errorf("sw_interface_get_table %s: %w", name, err)
		}
		i.Table = t.VrfID
		for _, v6 := range []bool{false, true} {
			as, err := ipc.IPAddressDump(ctx, &ip.IPAddressDump{SwIfIndex: d.SwIfIndex, IsIPv6: v6})
			if err != nil {
				return nil, err
			}
			addrs, err := collect(as.Recv)
			if err != nil {
				return nil, fmt.Errorf("ip_address_dump %s: %w", name, err)
			}
			for _, a := range addrs {
				p := fromPrefix(ip_types.Prefix(a.Prefix))
				if !p.Addr().IsLinkLocalUnicast() {
					i.Addresses = append(i.Addresses, p)
				}
			}
		}
		sortPrefixes(i.Addresses)
		st.Interfaces[name] = i
	}
	// After the interfaces' addresses: the master's virtual addresses are taken out of them.
	if err := g.dumpVRRP(ctx, st); err != nil {
		return nil, err
	}

	if err := g.dumpNAT(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpDHCPRelay(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpFlows(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpGfwV2(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpDenyLog(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpShapers(ctx, st); err != nil {
		return nil, err
	}
	if !st.NoDPI {
		if err := g.dumpCapture(ctx, st); err != nil {
			return nil, err
		}
		if err := g.dumpURLDB(ctx, st); err != nil {
			return nil, err
		}
		if err := g.dumpCustomApps(ctx, st); err != nil {
			return nil, err
		}
		if err := g.dumpBypass(ctx, st); err != nil {
			return nil, err
		}
		if err := g.dumpWAN(ctx, st); err != nil {
			return nil, err
		}
	} else {
		st.NoCapture, st.NoWAN = true, true
	}
	if err := g.dumpDPI(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpIDS(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpZeek(ctx, st); err != nil {
		return nil, err
	}
	if err := g.dumpSteer(ctx, st); err != nil {
		return nil, err
	}

	tables := []uint32{0}
	ts, err := ipc.IPTableDump(ctx, &ip.IPTableDump{})
	if err != nil {
		return nil, err
	}
	tds, err := collect(ts.Recv)
	if err != nil {
		return nil, fmt.Errorf("ip_table_dump: %w", err)
	}
	for _, t := range tds {
		if !t.Table.IsIP6 && t.Table.TableID != 0 && t.Table.TableID != ExportTable && strings.HasPrefix(t.Table.Name, tablePrefix) {
			st.Tables[t.Table.TableID] = strings.TrimPrefix(t.Table.Name, tablePrefix)
			tables = append(tables, t.Table.TableID)
		}
	}
	for _, id := range tables {
		for _, v6 := range []bool{false, true} {
			rs, err := ipc.IPRouteV2Dump(ctx, &ip.IPRouteV2Dump{Src: g.src, Table: ip.IPTable{TableID: id, IsIP6: v6}})
			if err != nil {
				return nil, err
			}
			routes, err := collect(rs.Recv)
			if err != nil {
				return nil, fmt.Errorf("ip_route_v2_dump table %d: %w", id, err)
			}
			for _, r := range routes {
				if r.Route.Src != g.src {
					continue
				}
				for _, p := range r.Route.Paths {
					key := RouteKey{Table: id, Prefix: fromPrefix(r.Route.Prefix)}
					if p.Type == fib_types.FIB_API_PATH_TYPE_DROP {
						key.Blackhole = true
					} else {
						if p.SwIfIndex != noInterface {
							key.Interface = g.names[interface_types.InterfaceIndex(p.SwIfIndex)]
						}
						if nh := nextHop(p); nh.IsValid() && !nh.IsUnspecified() {
							key.NextHop = nh
							key.ViaMain = id != 0 && p.TableID == 0
						}
					}
					st.Routes[key] = Route{RouteKey: key, Preference: p.Preference, Weight: p.Weight}
				}
			}
		}
	}
	return st, nil
}

func nextHop(p fib_types.FibPath) netip.Addr {
	if p.Proto == fib_types.FIB_API_PATH_NH_PROTO_IP6 {
		return netip.AddrFrom16(p.Nh.Address.GetIP6())
	}
	return netip.AddrFrom4(p.Nh.Address.GetIP4())
}

// ---- Exec

func (g *GoVPP) idx(name string) (interface_types.InterfaceIndex, error) {
	g.mu.RLock()
	i, ok := g.index[name]
	g.mu.RUnlock()
	if !ok {
		return 0, fmt.Errorf("interface %s is not known to VPP", name)
	}
	return i, nil
}

// Exec implements Dataplane.
func (g *GoVPP) Exec(ctx context.Context, op Op) error {
	ic := interfaces.NewServiceClient(g.conn)
	ipc := ip.NewServiceClient(g.conn)
	switch op.Kind {
	case OpAddTable, OpDelTable:
		for _, v6 := range []bool{false, true} {
			if _, err := ipc.IPTableAddDel(ctx, &ip.IPTableAddDel{IsAdd: op.Kind == OpAddTable,
				Table: ip.IPTable{TableID: op.Table, IsIP6: v6, Name: fmt.Sprintf("%stable-%d", tablePrefix, op.Table)}}); err != nil {
				return err
			}
		}
		return nil
	case OpAddInterface:
		return g.addInterface(ctx, op.Interface)
	case OpDelInterface:
		return g.delInterface(ctx, op.Interface)
	case OpSetInterface:
		return g.setInterface(ctx, op.Interface)
	case OpAddAddress, OpDelAddress:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		_, err = ic.SwInterfaceAddDelAddress(ctx, &interfaces.SwInterfaceAddDelAddress{SwIfIndex: sw, IsAdd: op.Kind == OpAddAddress,
			Prefix: ip_types.AddressWithPrefix(toPrefix(op.Address))})
		if op.Kind == OpDelAddress && errors.Is(err, api.ADDRESS_NOT_FOUND_FOR_INTERFACE) {
			// Already gone: linux-nl mirrors the kernel deleting a VLAN's addresses with its
			// linux-cp device, which the diff removed first.
			return nil
		}
		return err
	case OpAddLCP, OpDelLCP:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		// A PPPoE session and WireGuard and IPsec tunnels carry IP without an Ethernet header:
		// their host side is a TUN.
		typ := lcp.LCP_API_ITF_HOST_TAP
		if op.Interface.Kind == KindPPPoE || op.Interface.Kind == KindWireGuard || op.Interface.Kind == KindIPsec || op.Interface.Kind == KindLoopback {
			typ = lcp.LCP_API_ITF_HOST_TUN
		}
		// The routes linux-cp copied over the pair go with it (lcpRoutesVia).
		var orphans []tableRoute
		if op.Kind == OpDelLCP {
			if orphans, err = g.lcpRoutesVia(ctx, uint32(sw)); err != nil {
				return err
			}
		}
		_, err = lcp.NewServiceClient(g.conn).LcpItfPairAddDelV2(ctx, &lcp.LcpItfPairAddDelV2{IsAdd: op.Kind == OpAddLCP, SwIfIndex: sw,
			HostIfName: op.Interface.Name, HostIfType: typ})
		if err != nil {
			return err
		}
		for _, o := range orphans {
			if err := g.DeleteKernelRoute(ctx, o.table, o.route); err != nil {
				return fmt.Errorf("route %s that linux-cp copied over %s: %w", o.route.Prefix, op.Interface.Name, err)
			}
		}
		return nil
	case OpAddPPPoESrvCP:
		return g.addPPPoEServerCP(ctx, op.PPPoEServer)
	case OpSetPPPoESrvCP:
		return g.setPPPoEServerCP(ctx, op.PPPoEServer)
	case OpDelPPPoESrvCP:
		return g.delPPPoEServerCP(ctx)
	case OpSetPunt:
		return g.setPunt(ctx, op.Interface, op.Interface.Punt != "")
	case OpCutAddr:
		return g.cutAddr(ctx, op.Cut, true, op.Keep)
	case OpUncutAddr:
		a := op.Cut
		if !a.IsValid() {
			a = netip.IPv4Unspecified() // every cut
		}
		return g.cutAddr(ctx, a, false, nil)
	case OpAddPPPoECP:
		return g.addPPPoECP(ctx, op.PPPoE)
	case OpDelPPPoECP:
		return g.delPPPoECP(ctx)
	case OpAddRoute, OpDelRoute:
		return g.route(ctx, op.Route, op.Kind == OpAddRoute)
	case OpSetACL:
		return g.setACL(ctx, op.ACL, op.Rules)
	case OpDelACL:
		idx, ok := g.aclIndex(op.ACL)
		if !ok {
			return fmt.Errorf("acl %s is not known to VPP", op.ACL)
		}
		if _, err := acl.NewServiceClient(g.conn).ACLDel(ctx, &acl.ACLDel{ACLIndex: idx}); err != nil {
			return err
		}
		g.mu.Lock()
		delete(g.acls, op.ACL)
		g.mu.Unlock()
		return nil
	case OpBindACL:
		return g.bindACL(ctx, op.Interface)
	case OpEnableNAT:
		_, err := nat.NewServiceClient(g.conn).Nat44EdPluginEnableDisable(ctx, &nat.Nat44EdPluginEnableDisable{Enable: true, Sessions: natSessions})
		return err
	case OpEnableDet44:
		// Inside and outside in the default VRF (ADR-0140). det44 answers 1 when it is already
		// enabled: it has no state to read back, so the read-back infers it from its objects.
		_, err := det44.NewServiceClient(g.conn).Det44PluginEnableDisable(ctx, &det44.Det44PluginEnableDisable{Enable: true})
		if errors.Is(err, api.VPPApiError(1)) {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("det44_plugin_enable_disable: %w", err)
		}
		return nil
	case OpEnableNAT64:
		// nat64 answers 1 when it is already enabled, like det44; its read-back infers it from
		// its objects. Table sizes are nat64's defaults (DP-03 sizes them per hardware).
		_, err := nat64.NewServiceClient(g.conn).Nat64PluginEnableDisable(ctx, &nat64.Nat64PluginEnableDisable{Enable: true})
		if errors.Is(err, api.VPPApiError(1)) {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("nat64_plugin_enable_disable: %w", err)
		}
		return nil
	case OpDet44Timeouts:
		t := op.NATTimeouts
		if _, err := det44.NewServiceClient(g.conn).Det44SetTimeouts(ctx, &det44.Det44SetTimeouts{UDP: t.UDP, TCPEstablished: t.TCPEstablished,
			TCPTransitory: t.TCPTransitory, ICMP: t.ICMP}); err != nil {
			return fmt.Errorf("det44_set_timeouts: %w", err)
		}
		return nil
	case OpSetURPF:
		return g.setURPF(ctx, op.Interface.Name, op.URPF)
	case OpSetCoPP:
		return g.setCoPP(ctx, op.Rate)
	case OpSetACLTimeouts:
		t := op.ACLTimeouts
		_, err := acl.NewServiceClient(g.conn).ACLPluginSessionTimeoutsSet(ctx, &acl.ACLPluginSessionTimeoutsSet{UDPIdle: t[0], TCPIdle: t[1], TCPTransient: t[2]})
		return err
	case OpSetLLDP:
		return g.setLLDP(ctx, op.LLDPName)
	case OpSetLLDPPort:
		return g.setLLDPPort(ctx, op)
	case OpAddVRRP:
		return g.addVRRP(ctx, op.VRRP)
	case OpDelVRRP:
		return g.delVRRP(ctx, op.VRRP)
	case OpSetMSS:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		dir := mss_clamp.MSS_CLAMP_DIR_RX | mss_clamp.MSS_CLAMP_DIR_TX
		m := op.Interface.MSS
		if m == 0 {
			dir = mss_clamp.MSS_CLAMP_DIR_NONE
		}
		_, err = mss_clamp.NewServiceClient(g.conn).MssClampEnableDisable(ctx, &mss_clamp.MssClampEnableDisable{SwIfIndex: sw,
			IPv4Mss: m, IPv6Mss: max(m, 20) - 20, IPv4Direction: dir, IPv6Direction: dir})
		if isUnknownMsg(err) {
			return fmt.Errorf("mss clamp on %s: VPP has no mss_clamp plugin (startup.conf plugins)", op.Interface.Name)
		}
		return err
	case OpSetIPv6:
		return g.setIPv6(ctx, op.Interface)
	case OpUnnumbered:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		src, err := g.idx(op.Interface.Unnumbered)
		if err != nil {
			return err
		}
		_, err = interfaces.NewServiceClient(g.conn).SwInterfaceSetUnnumbered(ctx, &interfaces.SwInterfaceSetUnnumbered{SwIfIndex: src, UnnumberedSwIfIndex: sw, IsAdd: true})
		return err
	case OpClearUnnumbered:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		src, err := g.idx(op.Interface.Unnumbered)
		if err != nil {
			return err
		}
		_, err = interfaces.NewServiceClient(g.conn).SwInterfaceSetUnnumbered(ctx, &interfaces.SwInterfaceSetUnnumbered{SwIfIndex: src, UnnumberedSwIfIndex: sw, IsAdd: false})
		return err
	case OpDelIKE:
		_, err := ikev2.NewServiceClient(g.conn).Ikev2ProfileAddDel(ctx, &ikev2.Ikev2ProfileAddDel{Name: op.IKE.Name, IsAdd: false})
		return err
	case OpAddWGPeer:
		return g.addWGPeer(ctx, op.WGPeer)
	case OpDelWGPeer:
		idx, ok := g.wgPeers[op.WGPeer.Key()]
		if !ok {
			return fmt.Errorf("wireguard peer %s: index unknown", op.WGPeer.Key())
		}
		if _, err := wg.NewServiceClient(g.conn).WireguardPeerRemove(ctx, &wg.WireguardPeerRemove{PeerIndex: idx}); err != nil {
			return err
		}
		delete(g.wgPeers, op.WGPeer.Key())
		return nil
	case OpNATForward:
		_, err := nat.NewServiceClient(g.conn).Nat44ForwardingEnableDisable(ctx, &nat.Nat44ForwardingEnableDisable{Enable: op.On})
		return err
	case OpNATTimeouts:
		// nat_set_timeouts is marked deprecated in 26.10 but is nat44-ed's only setter. It applies
		// to existing sessions too: their expiry is computed from the current timeouts.
		t := op.NATTimeouts
		if _, err := nat.NewServiceClient(g.conn).NatSetTimeouts(ctx, &nat.NatSetTimeouts{UDP: t.UDP, TCPEstablished: t.TCPEstablished,
			TCPTransitory: t.TCPTransitory, ICMP: t.ICMP}); err != nil {
			return err
		}
		g.natTimeouts = t
		return nil
	case OpNATSessionLimit:
		// Per thread, in the default VRF; it applies to new sessions and does not clear the table.
		if _, err := nat.NewServiceClient(g.conn).Nat44SetSessionLimit(ctx, &nat.Nat44SetSessionLimit{SessionLimit: op.Rate}); err != nil {
			return err
		}
		g.natSessionLimit = op.Rate
		return nil
	case OpNATLogging:
		// nat_ipfix_enable_disable is marked deprecated in 26.10 but has no replacement yet. A
		// domain of its own keeps NAT template ids apart from flowprobe's (ADR-0039).
		if _, err := nat.NewServiceClient(g.conn).NatIpfixEnableDisable(ctx, &nat.NatIpfixEnableDisable{Enable: op.On, DomainID: NATLogDomain, SrcPort: NATLogSrcPort}); err != nil {
			return err
		}
		g.natLogging = op.On
		return nil
	case OpAddNAT, OpDelNAT:
		return g.natOp(ctx, op.NAT, op.Kind == OpAddNAT)
	case OpAddDHCPRelayItf, OpDelDHCPRelayItf:
		idx, err := g.idx(op.DHCPRelayItf.Interface)
		if err != nil {
			return err
		}
		_, err = dhcp.NewServiceClient(g.conn).DHCPProxyItfEnableDisable(ctx, &dhcp.DHCPProxyItfEnableDisable{
			SwIfIndex: idx, IsIPv6: op.DHCPRelayItf.V6, Enable: op.Kind == OpAddDHCPRelayItf})
		if isUnknownMsg(err) {
			return fmt.Errorf("%s: VPP's dhcp plugin has no per-interface relay (VPP patch 0016 missing)", op)
		}
		return err
	case OpAddDHCPRelay, OpDelDHCPRelay:
		r := op.DHCPRelay
		_, err := dhcp.NewServiceClient(g.conn).DHCPProxyConfig(ctx, &dhcp.DHCPProxyConfig{RxVrfID: r.Table, ServerVrfID: r.Table,
			IsAdd: op.Kind == OpAddDHCPRelay, DHCPServer: toAddress(r.Server), DHCPSrcAddress: toAddress(r.Source)})
		if err != nil {
			return fmt.Errorf("dhcp relay %s: %w", r, err)
		}
		return nil
	case OpAddTLSTap:
		return g.addTLSTap(ctx)
	case OpDelTLSTap:
		return g.delTLSTap(ctx)
	case OpAddExport:
		return g.addExport(ctx)
	case OpDelExport:
		return g.delExport(ctx)
	case OpFlowParams:
		_, err := flowprobe.NewServiceClient(g.conn).FlowprobeSetParams(ctx, &flowprobe.FlowprobeSetParams{
			RecordFlags: flowprobe.FLOWPROBE_RECORD_FLAG_L3 | flowprobe.FLOWPROBE_RECORD_FLAG_L4, ActiveTimer: op.Flows.Active, PassiveTimer: op.Flows.Passive})
		return err
	case OpAddFlowprobe, OpDelFlowprobe:
		return g.flowprobe(ctx, op.Interface.Name, op.Kind == OpAddFlowprobe)
	case OpAddIDS:
		return g.addIDS(ctx)
	case OpDelIDS:
		if !g.hasIDS {
			return nil
		}
		if _, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.idsIdx}); err != nil {
			return fmt.Errorf("ids tap: %w", err)
		}
		g.hasIDS = false
		return nil
	case OpAddIPS:
		fail := ipsFail{closed: op.FailClosed, busyOpen: op.BusyFailOpen}
		if op.Memif {
			return g.addIPSMemif(ctx, fail)
		}
		return g.addIPS(ctx, fail)
	case OpSetIPSPolicy, OpDelIPSPolicy:
		sw, err := g.idx(op.AppKey.Interface)
		if err != nil {
			return err
		}
		// v2 carries each entry's IPS profile (ADR-0054).
		req := &gdpi.GdpiIpsPolicySetV2{SwIfIndex: sw, IsOutput: op.AppKey.Output, IsAdd: op.Kind == OpSetIPSPolicy}
		if op.Kind == OpSetIPSPolicy {
			idx, ok := g.aclIndex(op.IPSPolicy.ACL)
			if !ok {
				return fmt.Errorf("ips policy: acl %s not in VPP", op.IPSPolicy.ACL)
			}
			req.ACLIndex = idx
			for k, m := range op.IPSPolicy.Modes {
				p := NoProfile
				if k < len(op.IPSPolicy.Profiles) {
					p = op.IPSPolicy.Profiles[k]
				}
				req.Entries = append(req.Entries, gdpi.GdpiIpsEntry{Mode: m, Profile: p})
			}
		}
		if _, err := gdpi.NewServiceClient(g.conn).GdpiIpsPolicySetV2(ctx, req); err != nil {
			return fmt.Errorf("gdpi ips policy %s: %w", op.AppKey.Interface, err)
		}
		return nil
	case OpSetShaper, OpDelShaper:
		return g.setShaper(ctx, op.ShaperKey, op.Shaper, op.Kind == OpDelShaper)
	case OpCaptureOn, OpSetCaptureProfile, OpDelCaptureProfile:
		return g.execCapture(ctx, op)
	case OpLoadURLDB:
		return g.execURLDB(ctx, op)
	case OpLoadCustomApps:
		return g.execCustomApps(ctx, op)
	case OpSetIPSBypass:
		return g.execBypass(ctx, op)
	case OpSetQoSClass, OpDelQoSClass:
		c := op.QoSClass
		req := &gdpi.GdpiQosClassSet{Index: uint32(op.QoSIndex), IsAdd: op.Kind == OpSetQoSClass, Per: c.Per, Dscp: c.DSCP, Priority: c.Priority, Capture: c.Capture,
			UploadKbps: c.UpKbps, DownloadKbps: c.DownKbps, Name: c.Name}
		if _, err := gdpi.NewServiceClient(g.conn).GdpiQosClassSet(ctx, req); err != nil {
			return fmt.Errorf("gdpi qos class %d: %w", op.QoSIndex, err)
		}
		return nil
	case OpSetWANLinks, OpSetWANRoutes:
		return g.wanExec(ctx, op)
	case OpSetNPT, OpDelNPT:
		return g.nptExec(ctx, op)
	case OpSetQoSACL, OpDelQoSACL:
		idx, ok := g.aclIndex(op.ACL)
		if !ok && !strings.HasPrefix(op.ACL, foreignACL) {
			return fmt.Errorf("qos map: acl %s not in VPP", op.ACL)
		}
		if !ok {
			if _, err := fmt.Sscanf(op.ACL, foreignACL+"%d)", &idx); err != nil {
				return fmt.Errorf("qos map %s: %w", op.ACL, err)
			}
		}
		req := &gdpi.GdpiQosACLSet{ACLIndex: idx}
		if op.Kind == OpSetQoSACL {
			req.Classes, req.NEntries = op.QoSClasses, uint32(len(op.QoSClasses))
		}
		if _, err := gdpi.NewServiceClient(g.conn).GdpiQosACLSet(ctx, req); err != nil {
			return fmt.Errorf("gdpi qos map %s: %w", op.ACL, err)
		}
		return nil
	case OpSetQoSPoint, OpDelQoSPoint:
		sw, err := g.idx(op.AppKey.Interface)
		if err != nil {
			return err
		}
		req := &gdpi.GdpiQosPointSet{SwIfIndex: sw, IsOutput: op.AppKey.Output, IsAdd: op.Kind == OpSetQoSPoint}
		if op.Kind == OpSetQoSPoint {
			idx, ok := g.aclIndex(op.ACL)
			if !ok {
				return fmt.Errorf("qos point: acl %s not in VPP", op.ACL)
			}
			req.ACLIndex = idx
		}
		if _, err := gdpi.NewServiceClient(g.conn).GdpiQosPointSet(ctx, req); err != nil {
			return fmt.Errorf("gdpi qos point %s: %w", op.AppKey.Interface, err)
		}
		return nil
	case OpSetQueues:
		req := &gdpi.GdpiQueueTableSet{}
		for _, k := range slices.SortedFunc(maps.Keys(op.Queues), compareQueueKeys) {
			e := op.Queues[k]
			q := gdpi.GdpiQueueEntry{Rank: e.Rank, ClassIndex: e.Class}
			if k.IsMAC() {
				q.IsMac, q.Mac = true, ethernet_types.MacAddress(k.MAC)
			} else {
				q.Prefix, q.Len = toAddress(k.Prefix.Addr()), uint8(k.Prefix.Bits())
			}
			req.Entries = append(req.Entries, q)
		}
		req.NEntries = uint32(len(req.Entries))
		if _, err := gdpi.NewServiceClient(g.conn).GdpiQueueTableSet(ctx, req); err != nil {
			return fmt.Errorf("gdpi queue table: %w", err)
		}
		return nil
	case OpSetQoSUsers:
		req := &gdpi.GdpiQosUsersSet{}
		for _, a := range slices.SortedFunc(maps.Keys(op.QoSUsers), netip.Addr.Compare) {
			req.Users = append(req.Users, gdpi.GdpiQosUser{Addr: a.As4(), User: op.QoSUsers[a]})
		}
		req.NUsers = uint32(len(req.Users))
		if _, err := gdpi.NewServiceClient(g.conn).GdpiQosUsersSet(ctx, req); err != nil {
			return fmt.Errorf("gdpi qos users: %w", err)
		}
		return nil
	case OpSetDenyLog, OpDelDenyLog:
		sw, err := g.idx(op.AppKey.Interface)
		if err != nil {
			return err
		}
		req := &gfw.GfwDenyLogInterfaceSet{SwIfIndex: sw, IsOutput: op.AppKey.Output, IsAdd: op.Kind == OpSetDenyLog}
		if op.Kind == OpSetDenyLog {
			idx, ok := g.aclIndex(op.DenyLog.ACL)
			if !ok {
				return fmt.Errorf("deny log: acl %s not in VPP", op.DenyLog.ACL)
			}
			req.ACLIndex, req.Entries, req.NEntries = idx, op.DenyLog.Entries, uint32(len(op.DenyLog.Entries))
		}
		if _, err := gfw.NewServiceClient(g.conn).GfwDenyLogInterfaceSet(ctx, req); err != nil {
			return fmt.Errorf("gfw deny log %s: %w", op.AppKey.Interface, err)
		}
		return nil
	case OpSetGfwV2:
		t := op.GfwV2.Timeouts
		if _, err := gfw.NewServiceClient(g.conn).GfwV2Set(ctx, &gfw.GfwV2Set{Mode: op.GfwV2.Mode, Established: t[0], TCPEstablished: t[1], Security: t[2], AlgOff: op.GfwV2.ALGOff}); err != nil {
			return fmt.Errorf("gfw v2 mode %d: %w", op.GfwV2.Mode, err)
		}
		return nil
	case OpSetV2Zone:
		var sw interface_types.InterfaceIndex
		var err error
		switch {
		case op.Interface.Name == TLSHostIf && !g.hasTLS && op.V2Zone == GfwV2ZoneNone:
			return nil // the TAP went first, and its binding with it
		case op.Interface.Name == TLSHostIf && g.hasTLS:
			sw = g.tlsIdx
		default:
			if sw, err = g.idx(op.Interface.Name); err != nil {
				return err
			}
		}
		if _, err := gfw.NewServiceClient(g.conn).GfwV2InterfaceSet(ctx, &gfw.GfwV2InterfaceSet{SwIfIndex: sw, Zone: op.V2Zone, AfterNat: op.On}); err != nil {
			return fmt.Errorf("gfw v2 zone %s: %w", op.Interface.Name, err)
		}
		return nil
	case OpSetV2Pair, OpDelV2Pair:
		req := &gfw.GfwV2PairSet{SrcZone: op.V2Key.Src, DstZone: op.V2Key.Dst, ACLIndex: ^uint32(0), DefaultAllow: op.V2Pair.DefaultAllow, IsAdd: op.Kind == OpSetV2Pair,
			LogDefault: op.V2Pair.LogDefault, NLogged: uint32(len(op.V2Pair.Logged)), Logged: op.V2Pair.Logged}
		if op.Kind == OpSetV2Pair && op.V2Pair.ACL != "" {
			idx, ok := g.aclIndex(op.V2Pair.ACL)
			if !ok {
				return fmt.Errorf("gfw v2 pair: acl %s not in VPP", op.V2Pair.ACL)
			}
			req.ACLIndex = idx
		}
		if _, err := gfw.NewServiceClient(g.conn).GfwV2PairSet(ctx, req); err != nil {
			return fmt.Errorf("gfw v2 pair %d>%d: %w", op.V2Key.Src, op.V2Key.Dst, err)
		}
		return nil
	case OpSetV2Flood:
		f := op.V2Flood
		req := &gfw.GfwV2FloodSet{Zone: op.V2Zone, Alarm: f.Alarm[:], Activate: f.Activate[:], Maximum: f.Maximum[:], MaxSessionsPerSource: f.MaxPerSource}
		if _, err := gfw.NewServiceClient(g.conn).GfwV2FloodSet(ctx, req); err != nil {
			return fmt.Errorf("gfw v2 flood zone %d: %w", op.V2Zone, err)
		}
		return nil
	case OpDenyLogOn:
		// The limits keep gfw's defaults (ADR-0056 §3).
		if _, err := gfw.NewServiceClient(g.conn).GfwDenyLogSet(ctx, &gfw.GfwDenyLogSet{Enable: op.On}); err != nil {
			return fmt.Errorf("gfw deny log: %w", err)
		}
		return nil
	case OpSetIPSFail:
		if _, err := gsteer.NewServiceClient(g.conn).GsteerTransportSet(ctx, &gsteer.GsteerTransportSet{TxSwIfIndex: g.ipsIdx[0], RxSwIfIndex: g.ipsIdx[1], FailClosed: op.FailClosed, BusyFailOpen: op.BusyFailOpen}); err != nil {
			return fmt.Errorf("gsteer failure mode: %w", err)
		}
		return nil
	case OpDelIPS:
		return g.delIPS(ctx)
	case OpSetSteer:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		if _, err := gsteer.NewServiceClient(g.conn).GsteerInterfaceSet(ctx, &gsteer.GsteerInterfaceSet{SwIfIndex: sw, Mode: gsteer.GsteerMode(op.Steer)}); err != nil {
			return fmt.Errorf("gsteer %s %s: %w", op.Interface.Name, op.Steer, err)
		}
		return nil
	case OpAddZeek:
		return g.addZeek(ctx)
	case OpDelZeek:
		if !g.hasZeek {
			return nil
		}
		if _, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.zeekIdx}); err != nil {
			return fmt.Errorf("zeek tap: %w", err)
		}
		g.hasZeek = false
		return nil
	case OpAddZeekMirror, OpDelZeekMirror:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		state := span.SPAN_STATE_API_DISABLED
		if op.Kind == OpAddZeekMirror {
			state = span.SPAN_STATE_API_RX_TX
		}
		// VPP's SPAN keeps a set of destinations per source, so this adds or removes the Zeek TAP
		// next to the IDS mirror of the same interface.
		if _, err := span.NewServiceClient(g.conn).SwInterfaceSpanEnableDisable(ctx, &span.SwInterfaceSpanEnableDisable{
			SwIfIndexFrom: sw, SwIfIndexTo: g.zeekIdx, State: state}); err != nil {
			return fmt.Errorf("span %s to Zeek: %w", op.Interface.Name, err)
		}
		return nil
	case OpAddMirror, OpDelMirror:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		state := span.SPAN_STATE_API_DISABLED
		if op.Kind == OpAddMirror {
			state = span.SPAN_STATE_API_RX_TX
		}
		if _, err := span.NewServiceClient(g.conn).SwInterfaceSpanEnableDisable(ctx, &span.SwInterfaceSpanEnableDisable{
			SwIfIndexFrom: sw, SwIfIndexTo: g.idsIdx, State: state}); err != nil {
			return fmt.Errorf("span %s to the IDS: %w", op.Interface.Name, err)
		}
		return nil
	case OpSetAppRule, OpDelAppRule:
		r := op.AppRule
		if _, err := gdpi.NewServiceClient(g.conn).GdpiAppRuleSet(ctx, &gdpi.GdpiAppRuleSet{RuleIndex: op.AppIndex,
			IsAdd: op.Kind == OpSetAppRule, Deny: r.Deny, RuleID: r.RuleID, Apps: r.Apps}); err != nil {
			// gdpi logs the name it could not resolve.
			return fmt.Errorf("gdpi app rule %d (%s): %w; check the application and category names", op.AppIndex, r.Apps, err)
		}
		return nil
	case OpSetAppPolicy, OpDelAppPolicy:
		sw, err := g.idx(op.AppKey.Interface)
		if err != nil {
			return err
		}
		segs := make([]gdpi.GdpiSegment, 0, len(op.Segments))
		if op.Kind == OpSetAppPolicy {
			for _, sg := range op.Segments {
				idx, ok := g.aclIndex(sg.ACL)
				if !ok {
					return fmt.Errorf("app policy %s: acl %s is not known to VPP", op.AppKey.Interface, sg.ACL)
				}
				segs = append(segs, gdpi.GdpiSegment{ACLIndex: idx, RuleIndex: sg.Rule})
			}
		}
		if _, err := gdpi.NewServiceClient(g.conn).GdpiAppPolicySet(ctx, &gdpi.GdpiAppPolicySet{SwIfIndex: sw,
			IsOutput: op.AppKey.Output, NSegments: uint32(len(segs)), Segments: segs}); err != nil {
			return fmt.Errorf("gdpi app policy %s: %w", op.AppKey.Interface, err)
		}
		return nil
	case OpAddDPI, OpDelDPI:
		sw, err := g.idx(op.Interface.Name)
		if err != nil {
			return err
		}
		if _, err := gdpi.NewServiceClient(g.conn).GdpiEnableDisable(ctx, &gdpi.GdpiEnableDisable{SwIfIndex: sw, Enable: op.Kind == OpAddDPI}); err != nil {
			return fmt.Errorf("gdpi on %s: %w", op.Interface.Name, err)
		}
		return nil
	}
	return fmt.Errorf("govpp: unknown op %s", op.Kind)
}

func (g *GoVPP) tag(ctx context.Context, sw interface_types.InterfaceIndex, name string) error {
	_, err := interfaces.NewServiceClient(g.conn).SwInterfaceTagAddDel(ctx, &interfaces.SwInterfaceTagAddDel{IsAdd: true, SwIfIndex: sw, Tag: TagPrefix + name})
	if err == nil {
		g.mu.Lock()
		g.index[name], g.names[sw] = sw, name
		g.mu.Unlock()
	}
	return err
}

func (g *GoVPP) addInterface(ctx context.Context, i Interface) error {
	ic := interfaces.NewServiceClient(g.conn)
	switch i.Kind {
	case KindDevice:
		ds, err := ic.SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface), NameFilterValid: true, NameFilter: i.Port})
		if err != nil {
			return err
		}
		all, err := collect(ds.Recv)
		if err != nil {
			return err
		}
		for _, d := range all {
			if d.InterfaceName == i.Port {
				return g.tag(ctx, d.SwIfIndex, i.Name)
			}
		}
		return fmt.Errorf("VPP has no device %s (check startup.conf and agent.json dataplane.ports)", i.Port)
	case KindAFPacket:
		// CKSUM_GSO makes VPP finish the partial checksums that veth/virtio kernel interfaces hand
		// over; without it every forwarded TCP segment arrives with a bad checksum (ICMP survives,
		// which hides the problem). QDISC_BYPASS matches the CLI default.
		r, err := afpacket.NewServiceClient(g.conn).AfPacketCreateV3(ctx, &afpacket.AfPacketCreateV3{Mode: afpacket.AF_PACKET_API_MODE_ETHERNET,
			HostIfName: i.Port, UseRandomHwAddr: true, NumRxQueues: 1, NumTxQueues: 1,
			Flags: afpacket.AF_PACKET_API_FLAG_QDISC_BYPASS | afpacket.AF_PACKET_API_FLAG_CKSUM_GSO})
		if isUnknownMsg(err) {
			return fmt.Errorf("af_packet on %s: VPP has no af_packet plugin (startup.conf plugins)", i.Port)
		}
		if err != nil {
			return fmt.Errorf("af_packet on %s: %w", i.Port, err)
		}
		return g.tag(ctx, r.SwIfIndex, i.Name)
	case KindAFXDP:
		return g.addAFXDP(ctx, i)
	case KindVLAN:
		parent, err := g.idx(i.Parent)
		if err != nil {
			return err
		}
		r, err := ic.CreateVlanSubif(ctx, &interfaces.CreateVlanSubif{SwIfIndex: parent, VlanID: uint32(i.VLAN)})
		if err != nil {
			return err
		}
		return g.tag(ctx, r.SwIfIndex, i.Name)
	case KindIPsec:
		inst, err := strconv.ParseUint(strings.TrimPrefix(i.Name, "ipsec"), 10, 32)
		if err != nil {
			return fmt.Errorf("ipsec interface name %q: want ipsecN", i.Name)
		}
		mode := tunnel_types.TUNNEL_API_MODE_P2P
		if i.P2MP {
			mode = tunnel_types.TUNNEL_API_MODE_MP
		}
		r, err := ipsec.NewServiceClient(g.conn).IpsecItfCreate(ctx, &ipsec.IpsecItfCreate{Itf: ipsec.IpsecItf{UserInstance: uint32(inst), Mode: mode}})
		if err != nil {
			return fmt.Errorf("ipsec %s: %w", i.Name, err)
		}
		return g.tag(ctx, r.SwIfIndex, i.Name)
	case KindBond:
		return g.addBond(ctx, i)
	case KindBridge:
		return g.addBridge(ctx, i)
	case KindPPPoE:
		return g.addPPPoESession(ctx, i)
	case KindTun:
		return g.addTun(ctx, i)
	case KindLoopback:
		lo, err := interfaces.NewServiceClient(g.conn).CreateLoopbackInstance(ctx, &interfaces.CreateLoopbackInstance{})
		if err != nil {
			return fmt.Errorf("loopback %s: %w", i.Name, err)
		}
		return g.tag(ctx, lo.SwIfIndex, i.Name)
	case KindWireGuard:
		inst, err := strconv.ParseUint(strings.TrimPrefix(i.Name, "wg"), 10, 32)
		if err != nil {
			return fmt.Errorf("wireguard interface name %q: want wgN", i.Name)
		}
		r, err := wg.NewServiceClient(g.conn).WireguardInterfaceCreate(ctx, &wg.WireguardInterfaceCreate{Interface: wg.WireguardInterface{
			UserInstance: uint32(inst), PrivateKey: i.WGPrivate, Port: i.WGPort, SrcIP: toAddress(i.WGSource)}})
		if isUnknownMsg(err) {
			return fmt.Errorf("wireguard %s: VPP has no wireguard plugin (startup.conf plugins)", i.Name)
		}
		if err != nil {
			return fmt.Errorf("wireguard %s: %w", i.Name, err)
		}
		return g.tag(ctx, r.SwIfIndex, i.Name)
	}
	return fmt.Errorf("unknown interface kind %s", i.Kind)
}

func (g *GoVPP) delInterface(ctx context.Context, i Interface) error {
	sw, err := g.idx(i.Name)
	if err != nil {
		return err
	}
	ic := interfaces.NewServiceClient(g.conn)
	if _, err := ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: sw}); err != nil {
		return err
	}
	if err := g.setDHCP(ctx, sw, false); err != nil {
		return err
	}
	if i.V6Auto || i.V6AutoUnknown || i.V6Address || i.V6PD || i.V6From != "" {
		if err := g.setIPv6(ctx, Interface{Name: i.Name}); err != nil {
			return err
		}
	}
	if i.Kind != KindBridge {
		if err := g.setBridgeMember(ctx, sw, ""); err != nil {
			return err
		}
	}
	switch i.Kind {
	case KindBridge:
		err = g.delBridge(ctx, i, sw)
	case KindAFPacket:
		_, err = afpacket.NewServiceClient(g.conn).AfPacketDelete(ctx, &afpacket.AfPacketDelete{HostIfName: i.Port})
	case KindAFXDP:
		_, err = afxdp.NewServiceClient(g.conn).AfXdpDelete(ctx, &afxdp.AfXdpDelete{SwIfIndex: sw})
	case KindVLAN:
		_, err = ic.DeleteSubif(ctx, &interfaces.DeleteSubif{SwIfIndex: sw})
	case KindWireGuard:
		_, err = wg.NewServiceClient(g.conn).WireguardInterfaceDelete(ctx, &wg.WireguardInterfaceDelete{SwIfIndex: sw})
	case KindIPsec:
		_, err = ipsec.NewServiceClient(g.conn).IpsecItfDelete(ctx, &ipsec.IpsecItfDelete{SwIfIndex: sw})
	case KindIPIP:
		_, err = ipip.NewServiceClient(g.conn).IpipDelTunnel(ctx, &ipip.IpipDelTunnel{SwIfIndex: sw})
	case KindPPPoE:
		if i.Punt != "" {
			if err := g.setPunt(ctx, i, false); err != nil {
				return err
			}
		}
		err = g.delPPPoESession(ctx, i)
	case KindLoopback:
		_, err = ic.DeleteLoopback(ctx, &interfaces.DeleteLoopback{SwIfIndex: sw})
	case KindTun:
		err = g.delTun(ctx, sw)
	case KindBond: // releases the members
		_, err = bond.NewServiceClient(g.conn).BondDelete(ctx, &bond.BondDelete{SwIfIndex: sw})
	default: // a device stays in VPP; it is only released
		_, err = ic.SwInterfaceTagAddDel(ctx, &interfaces.SwInterfaceTagAddDel{IsAdd: false, SwIfIndex: sw})
	}
	if err == nil {
		g.mu.Lock()
		delete(g.index, i.Name)
		delete(g.names, sw)
		g.mu.Unlock()
	}
	return err
}

func (g *GoVPP) setDHCP(ctx context.Context, sw interface_types.InterfaceIndex, on bool) error {
	dc := dhcp.NewServiceClient(g.conn)
	ds, err := dc.DHCPClientDump(ctx, &dhcp.DHCPClientDump{})
	if err != nil {
		return err
	}
	clients, err := collect(ds.Recv)
	if err != nil {
		return err
	}
	has := false
	for _, c := range clients {
		has = has || c.Client.SwIfIndex == sw
	}
	if has == on {
		return nil
	}
	_, err = dc.DHCPClientConfig(ctx, &dhcp.DHCPClientConfig{IsAdd: on, Client: dhcp.DHCPClient{SwIfIndex: sw, Hostname: "gencore", WantDHCPEvent: false}})
	return err
}

func (g *GoVPP) setInterface(ctx context.Context, i Interface) error {
	sw, err := g.idx(i.Name)
	if err != nil {
		return err
	}
	ic := interfaces.NewServiceClient(g.conn)
	if i.Kind == KindVLAN || i.Kind == KindWireGuard || i.Kind == KindIPsec || i.Kind == KindBond || i.Kind == KindBridge || i.Kind == KindPPPoE || i.Kind == KindLoopback || i.Kind == KindTun || i.Kind == KindAFXDP { // software interfaces (and the TUN tap's, AF_XDP's IP MTU): no hardware MTU
		_, err = ic.SwInterfaceSetMtu(ctx, &interfaces.SwInterfaceSetMtu{SwIfIndex: sw, Mtu: []uint32{i.MTU, 0, 0, 0}})
	} else {
		_, err = ic.HwInterfaceSetMtu(ctx, &interfaces.HwInterfaceSetMtu{SwIfIndex: sw, Mtu: uint16(i.MTU)})
	}
	if err != nil {
		return fmt.Errorf("mtu %d on %s: %w", i.MTU, i.Name, err)
	}
	if i.MAC != "" {
		mac, err := ethernet_types.ParseMacAddress(i.MAC)
		if err != nil {
			return err
		}
		if _, err := ic.SwInterfaceSetMacAddress(ctx, &interfaces.SwInterfaceSetMacAddress{SwIfIndex: sw, MacAddress: mac}); err != nil {
			return fmt.Errorf("mac on %s: %w", i.Name, err)
		}
	}
	for _, v6 := range []bool{false, true} {
		t, err := ic.SwInterfaceGetTable(ctx, &interfaces.SwInterfaceGetTable{SwIfIndex: sw, IsIPv6: v6})
		if err != nil {
			return err
		}
		if t.VrfID != i.Table {
			if _, err := ic.SwInterfaceSetTable(ctx, &interfaces.SwInterfaceSetTable{SwIfIndex: sw, IsIPv6: v6, VrfID: i.Table}); err != nil {
				return fmt.Errorf("table %d on %s: %w", i.Table, i.Name, err)
			}
		}
	}
	if err := g.setDHCP(ctx, sw, i.DHCP); err != nil {
		return fmt.Errorf("dhcp client on %s: %w", i.Name, err)
	}
	if i.Kind != KindBridge && i.Kind != KindWireGuard && i.Kind != KindIPsec && i.Kind != KindPPPoE && i.Kind != KindTun {
		if err := g.setBridgeMember(ctx, sw, i.Bridge); err != nil {
			return fmt.Errorf("%s: %w", i.Name, err)
		}
	}
	if i.Kind == KindIPsec && !i.P2MP {
		return nil // the SA copier owns a site-to-site tunnel's admin state (ADR-0042 §4, ADR-0077)
	}
	flags := interface_types.IfStatusFlags(0)
	if i.Up {
		flags = interface_types.IF_STATUS_API_FLAG_ADMIN_UP
	}
	_, err = ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: sw, Flags: flags})
	return err
}

func (g *GoVPP) route(ctx context.Context, r Route, add bool) error {
	path := fib_types.FibPath{SwIfIndex: noInterface, Preference: r.Preference, Weight: r.weight(), Proto: fib_types.FIB_API_PATH_NH_PROTO_IP4}
	if r.Prefix.Addr().Is6() {
		path.Proto = fib_types.FIB_API_PATH_NH_PROTO_IP6
	}
	if r.Blackhole {
		path.Type = fib_types.FIB_API_PATH_TYPE_DROP
	}
	if r.Interface != "" {
		sw, err := g.idx(r.Interface)
		if err != nil {
			return err
		}
		path.SwIfIndex = uint32(sw)
	}
	if r.NextHop.IsValid() {
		path.Nh.Address = toAddress(r.NextHop).Un
		path.TableID = r.Table
		if r.ViaMain {
			path.TableID = 0
		}
	}
	_, err := ip.NewServiceClient(g.conn).IPRouteAddDelV2(ctx, &ip.IPRouteAddDelV2{IsAdd: add, IsMultipath: true,
		Route: ip.IPRouteV2{TableID: r.Table, Prefix: toPrefix(r.Prefix), Src: g.src, NPaths: 1, Paths: []fib_types.FibPath{path}}})
	return err
}

// ---- ACLs (ADR-0027)

func toACLRule(r ACLRule) acl_types.ACLRule {
	return acl_types.ACLRule{IsPermit: acl_types.ACLAction(r.Action), SrcPrefix: toPrefix(r.Src), DstPrefix: toPrefix(r.Dst), Proto: ip_types.IPProto(r.Proto),
		SrcportOrIcmptypeFirst: r.SrcPort.First, SrcportOrIcmptypeLast: r.SrcPort.Last,
		DstportOrIcmpcodeFirst: r.DstPort.First, DstportOrIcmpcodeLast: r.DstPort.Last,
		TCPFlagsMask: r.TCPFlagsMask, TCPFlagsValue: r.TCPFlagsValue}
}

func fromACLRule(r acl_types.ACLRule) ACLRule {
	return ACLRule{Action: ACLAction(r.IsPermit), Src: fromPrefix(r.SrcPrefix), Dst: fromPrefix(r.DstPrefix), Proto: uint8(r.Proto),
		SrcPort: PortRange{r.SrcportOrIcmptypeFirst, r.SrcportOrIcmptypeLast}, DstPort: PortRange{r.DstportOrIcmpcodeFirst, r.DstportOrIcmpcodeLast},
		TCPFlagsMask: r.TCPFlagsMask, TCPFlagsValue: r.TCPFlagsValue}
}

// setACL creates the ACL or replaces it in place, which the plugin does atomically.
func (g *GoVPP) setACL(ctx context.Context, tag string, rules []ACLRule) error {
	idx, ok := g.aclIndex(tag)
	if !ok {
		idx = noInterface
	}
	rs := make([]acl_types.ACLRule, 0, len(rules))
	for _, r := range rules {
		rs = append(rs, toACLRule(r))
	}
	reply, err := acl.NewServiceClient(g.conn).ACLAddReplace(ctx, &acl.ACLAddReplace{ACLIndex: idx, Tag: tag, Count: uint32(len(rs)), R: rs})
	if err != nil {
		return fmt.Errorf("acl %s (%d rules): %w", tag, len(rs), err)
	}
	g.mu.Lock()
	g.acls[tag] = reply.ACLIndex
	g.mu.Unlock()
	return nil
}

func (g *GoVPP) bindACL(ctx context.Context, i Interface) error {
	sw, err := g.idx(i.Name)
	if err != nil {
		return err
	}
	var list []uint32
	nIn := uint8(0)
	for k, tag := range []string{i.InACL, i.OutACL} {
		if tag == "" {
			continue
		}
		idx, ok := g.aclIndex(tag)
		if !ok {
			return fmt.Errorf("acl %s is not known to VPP", tag)
		}
		list = append(list, idx)
		if k == 0 {
			nIn = 1
		}
	}
	if i.Kind == KindBridge {
		if err := g.bviL2ACL(ctx, sw, true); err != nil {
			return err
		}
	}
	if _, err = acl.NewServiceClient(g.conn).ACLInterfaceSetACLList(ctx, &acl.ACLInterfaceSetACLList{SwIfIndex: sw, Count: uint8(len(list)), NInput: nIn, Acls: list}); err != nil {
		return err
	}
	if i.Kind == KindBridge {
		return g.bviL2ACL(ctx, sw, false)
	}
	return nil
}

// The ACL plugin's features on the L2 path, by arc, with their L3 counterparts. Binding an ACL
// turns on both. On a bridge's BVI the L2 path carries what the appliance sends into the bridge
// (its own packets and routed traffic, which the BVI's output ACL has judged); the L2 input
// feature would judge it again with the BVI's input ACL, as if it entered the appliance
// (ADR-0176). So on a BVI they are turned off.
var bviL2Features = []struct{ arc, feature, l3arc, l3feature string }{
	{"l2-input-ip4", "acl-plugin-in-ip4-l2", "ip4-unicast", "acl-plugin-in-ip4-fa"},
	{"l2-input-ip6", "acl-plugin-in-ip6-l2", "ip6-unicast", "acl-plugin-in-ip6-fa"},
	{"l2-output-ip4", "acl-plugin-out-ip4-l2", "ip4-output", "acl-plugin-out-ip4-fa"},
	{"l2-output-ip6", "acl-plugin-out-ip6-l2", "ip6-output", "acl-plugin-out-ip6-fa"},
}

func (g *GoVPP) featureOn(ctx context.Context, sw interface_types.InterfaceIndex, arc, name string) (bool, error) {
	r, err := feature.NewServiceClient(g.conn).FeatureIsEnabled(ctx, &feature.FeatureIsEnabled{SwIfIndex: sw, ArcName: arc, FeatureName: name})
	if err != nil {
		return false, fmt.Errorf("feature_is_enabled %s %s: %w", arc, name, err)
	}
	return r.IsEnabled, nil
}

// bviL2ACL prepares a BVI for a binding (restore: the L2 features back where the ACL plugin
// turned them on, so its own enable and disable stay paired) or finishes it (the L2 features
// off).
func (g *GoVPP) bviL2ACL(ctx context.Context, sw interface_types.InterfaceIndex, restore bool) error {
	for _, f := range bviL2Features {
		on, err := g.featureOn(ctx, sw, f.arc, f.feature)
		if err != nil {
			return err
		}
		want := false
		if restore {
			if want, err = g.featureOn(ctx, sw, f.l3arc, f.l3feature); err != nil {
				return err
			}
		}
		if on == want {
			continue
		}
		if _, err := feature.NewServiceClient(g.conn).FeatureEnableDisable(ctx, &feature.FeatureEnableDisable{SwIfIndex: sw, Enable: want, ArcName: f.arc, FeatureName: f.feature}); err != nil {
			return fmt.Errorf("feature_enable_disable %s %s: %w", f.arc, f.feature, err)
		}
	}
	return nil
}

// bviL2ACLOn reports whether an ACL plugin feature is on on a BVI's L2 path.
func (g *GoVPP) bviL2ACLOn(ctx context.Context, sw interface_types.InterfaceIndex) (bool, error) {
	for _, f := range bviL2Features {
		on, err := g.featureOn(ctx, sw, f.arc, f.feature)
		if err != nil || on {
			return on, err
		}
	}
	return false, nil
}

// lcpPairs calls each for every linux-cp interface pair.
func (g *GoVPP) lcpPairs(ctx context.Context, each func(*lcp.LcpItfPairDetails)) error {
	err := paged(func(c uint32) (func() (*lcp.LcpItfPairDetails, *lcp.LcpItfPairGetReply, error), error) {
		s, err := lcp.NewServiceClient(g.conn).LcpItfPairGet(ctx, &lcp.LcpItfPairGet{Cursor: c})
		if err != nil {
			return nil, err
		}
		return s.Recv, nil
	}, func(r *lcp.LcpItfPairGetReply) uint32 { return r.Cursor }, each)
	if err != nil {
		return fmt.Errorf("lcp_itf_pair_get: %w", err)
	}
	return nil
}

// ---- nat44-ed (ADR-0028)

// natSessions sizes the nat44-ed session table per worker. DP-03 tunes it per hardware profile.
const natSessions = 1 << 18

func (g *GoVPP) dumpNAT(ctx context.Context, st *State) error {
	if err := g.dumpDet44(ctx, st); err != nil {
		return err
	}
	if err := g.dumpNAT64(ctx, st); err != nil {
		return err
	}
	nc := nat.NewServiceClient(g.conn)
	cfg, err := nc.Nat44ShowRunningConfig(ctx, &nat.Nat44ShowRunningConfig{})
	if err != nil || cfg.Sessions == 0 {
		return nil // the plugin is not enabled: nothing to read back
	}
	st.NAT.Enabled = true
	// VPP 26.10 reports ipfix_logging_enabled inverted (nat_ipfix_logging_enabled returns
	// !enabled), so the state is what this connection last set: unknown (false) after a
	// connect, which re-asserts it once. Enable and disable are idempotent in VPP (ADR-0039).
	st.NAT.Logging = g.natLogging
	st.NAT.Timeouts = g.natTimeouts
	st.NAT.SessionLimit = g.natSessionLimit
	st.NAT.Forwarding = cfg.ForwardingEnabled
	err = paged(func(c uint32) (func() (*nat.Nat44EdOutputInterfaceDetails, *nat.Nat44EdOutputInterfaceGetReply, error), error) {
		s, err := nc.Nat44EdOutputInterfaceGet(ctx, &nat.Nat44EdOutputInterfaceGet{Cursor: c})
		if err != nil {
			return nil, err
		}
		return s.Recv, nil
	}, func(r *nat.Nat44EdOutputInterfaceGetReply) uint32 { return r.Cursor }, func(d *nat.Nat44EdOutputInterfaceDetails) {
		if n, ok := g.names[d.SwIfIndex]; ok {
			st.NAT.Outputs[n] = true
		}
	})
	if err != nil {
		return fmt.Errorf("nat44_ed_output_interface_get: %w", err)
	}
	ifs, err := nc.Nat44InterfaceDump(ctx, &nat.Nat44InterfaceDump{})
	if err != nil {
		return err
	}
	features, err := collect(ifs.Recv)
	if err != nil {
		return fmt.Errorf("nat44_interface_dump: %w", err)
	}
	for _, d := range features {
		if n, ok := g.names[d.SwIfIndex]; ok && d.Flags&nat_types.NAT_IS_INSIDE != 0 {
			st.NAT.Inside[n] = true
		}
	}
	ias, err := nc.Nat44InterfaceAddrDump(ctx, &nat.Nat44InterfaceAddrDump{})
	if err != nil {
		return err
	}
	ifAddrs, err := collect(ias.Recv)
	if err != nil {
		return fmt.Errorf("nat44_interface_addr_dump: %w", err)
	}
	resolved := map[netip.Addr]bool{} // pool entries that come from interface addresses
	for _, d := range ifAddrs {
		if n, ok := g.names[d.SwIfIndex]; ok {
			st.NAT.IfAddrs[n] = true
			for _, a := range st.Interfaces[n].Addresses {
				resolved[a.Addr()] = true
			}
		}
	}
	as, err := nc.Nat44AddressDump(ctx, &nat.Nat44AddressDump{})
	if err != nil {
		return err
	}
	pool, err := collect(as.Recv)
	if err != nil {
		return fmt.Errorf("nat44_address_dump: %w", err)
	}
	for _, d := range pool {
		if a := netip.AddrFrom4(d.IPAddress); !resolved[a] {
			st.NAT.Pool[a] = true
		}
	}
	ss, err := nc.Nat44StaticMappingDump(ctx, &nat.Nat44StaticMappingDump{})
	if err != nil {
		return err
	}
	statics, err := collect(ss.Recv)
	if err != nil {
		return fmt.Errorf("nat44_static_mapping_dump: %w", err)
	}
	for _, d := range statics {
		if strings.HasPrefix(d.Tag, TagPrefix) {
			m := StaticMapping{Local: netip.AddrFrom4(d.LocalIPAddress), External: netip.AddrFrom4(d.ExternalIPAddress),
				Proto: d.Protocol, LocalPort: d.LocalPort, ExternalPort: d.ExternalPort}
			if d.Flags&nat_types.NAT_IS_ADDR_ONLY != 0 {
				m = StaticMapping{Local: m.Local, External: m.External, AddrOnly: true}
			}
			st.NAT.Statics[d.Tag] = m
		}
	}
	is, err := nc.Nat44IdentityMappingDump(ctx, &nat.Nat44IdentityMappingDump{})
	if err != nil {
		return err
	}
	ids, err := collect(is.Recv)
	if err != nil {
		return fmt.Errorf("nat44_identity_mapping_dump: %w", err)
	}
	for _, d := range ids {
		if strings.HasPrefix(d.Tag, TagPrefix) {
			st.NAT.Statics[d.Tag] = StaticMapping{External: netip.AddrFrom4(d.IPAddress), Proto: d.Protocol, ExternalPort: d.Port, Identity: true,
				AddrOnly: d.Flags&nat_types.NAT_IS_ADDR_ONLY != 0}
		}
	}
	return nil
}

// dumpNAT64 reads nat64 back (FW-03): interfaces, the default table's prefix and the pool.
// Without the plugin there is nothing to read. Like det44, nat64 cannot report whether it is
// enabled; it is taken as enabled when it holds an object.
func (g *GoVPP) dumpNAT64(ctx context.Context, st *State) error {
	nc := nat64.NewServiceClient(g.conn)
	ifs, err := dumpOptional(func() ([]*nat64.Nat64InterfaceDetails, error) {
		s, err := nc.Nat64InterfaceDump(ctx, &nat64.Nat64InterfaceDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("nat64_interface_dump: %w", err)
	}
	pfx, err := dumpOptional(func() ([]*nat64.Nat64PrefixDetails, error) {
		s, err := nc.Nat64PrefixDump(ctx, &nat64.Nat64PrefixDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("nat64_prefix_dump: %w", err)
	}
	pool, err := dumpOptional(func() ([]*nat64.Nat64PoolAddrDetails, error) {
		s, err := nc.Nat64PoolAddrDump(ctx, &nat64.Nat64PoolAddrDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("nat64_pool_addr_dump: %w", err)
	}
	n := &st.NAT.N64
	for _, i := range ifs {
		name, ok := g.names[i.SwIfIndex]
		if !ok {
			continue
		}
		if i.Flags&nat_types.NAT_IS_INSIDE != 0 {
			n.Inside[name] = true
		}
		if i.Flags&nat_types.NAT_IS_OUTSIDE != 0 {
			n.Outside[name] = true
		}
	}
	for _, p := range pfx {
		if p.VrfID == 0 {
			n.Prefixes[netip.PrefixFrom(netip.AddrFrom16(p.Prefix.Address), int(p.Prefix.Len))] = true
		}
	}
	// The agent adds pool addresses for every tenant (vrf ~0, as the CLI does without tenant-vrf).
	for _, a := range pool {
		if a.VrfID == ^uint32(0) || a.VrfID == 0 {
			n.Pool[netip.AddrFrom4(a.Address)] = true
		}
	}
	n.Enabled = n.used()
	return nil
}

// dumpDet44 reads det44 back (CGNAT, ADR-0140): interfaces, mappings and timeouts. Without the
// plugin there is nothing to read. det44 cannot report whether it is enabled; it is taken as
// enabled when it holds an object, and enabling again is harmless.
func (g *GoVPP) dumpDet44(ctx context.Context, st *State) error {
	dc := det44.NewServiceClient(g.conn)
	ifs, err := dumpOptional(func() ([]*det44.Det44InterfaceDetails, error) {
		s, err := dc.Det44InterfaceDump(ctx, &det44.Det44InterfaceDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("det44_interface_dump: %w", err)
	}
	maps, err := dumpOptional(func() ([]*det44.Det44MapDetails, error) {
		s, err := dc.Det44MapDump(ctx, &det44.Det44MapDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("det44_map_dump: %w", err)
	}
	d := &st.NAT.Det
	for _, i := range ifs {
		n, ok := g.names[i.SwIfIndex]
		if !ok {
			continue
		}
		if i.IsInside {
			d.Inside[n] = true
		}
		if i.IsOutside {
			d.Outside[n] = true
		}
	}
	for _, m := range maps {
		d.Maps[netip.PrefixFrom(netip.AddrFrom4(m.InAddr), int(m.InPlen))] = netip.PrefixFrom(netip.AddrFrom4(m.OutAddr), int(m.OutPlen))
	}
	if !d.used() {
		return nil
	}
	// The session limits (patch 0012); a VPP without it has none, det44's own 1000.
	if len(maps) > 0 {
		v2, err := dumpOptional(func() ([]*det44.Det44MapV2Details, error) {
			s, err := dc.Det44MapV2Dump(ctx, &det44.Det44MapV2Dump{})
			if err != nil {
				return nil, err
			}
			return collect(s.Recv)
		})
		if err != nil {
			return fmt.Errorf("det44_map_v2_dump: %w", err)
		}
		for _, m := range v2 {
			if m.SessionLimit != 0 && m.SessionLimit < policy.CGNATMaxSessions {
				d.Limits[netip.PrefixFrom(netip.AddrFrom4(m.InAddr), int(m.InPlen))] = m.SessionLimit
			}
		}
	}
	d.Enabled = true
	if t, err := dc.Det44GetTimeouts(ctx, &det44.Det44GetTimeouts{}); err == nil {
		d.Timeouts = NATTimeouts{UDP: t.UDP, TCPEstablished: t.TCPEstablished, TCPTransitory: t.TCPTransitory, ICMP: t.ICMP}
	}
	return nil
}

// Det44Map is one det44 mapping as VPP reports it, with its live session count.
type Det44Map struct {
	Inside, Outside netip.Prefix
	PortsPerHost    uint16
	SharingRatio    uint32
	Sessions        uint32
}

// Det44Maps lists det44's mappings (GET /api/v1/nat/cgnat); ok is false without the plugin.
func (g *GoVPP) Det44Maps(ctx context.Context) (maps []Det44Map, ok bool, err error) {
	ms, err := func() ([]*det44.Det44MapDetails, error) {
		s, err := det44.NewServiceClient(g.conn).Det44MapDump(ctx, &det44.Det44MapDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if isUnknownMsg(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("det44_map_dump: %w", err)
	}
	out := make([]Det44Map, 0, len(ms))
	for _, m := range ms {
		out = append(out, Det44Map{Inside: netip.PrefixFrom(netip.AddrFrom4(m.InAddr), int(m.InPlen)), Outside: netip.PrefixFrom(netip.AddrFrom4(m.OutAddr), int(m.OutPlen)),
			PortsPerHost: m.PortsPerHost, SharingRatio: m.SharingRatio, Sessions: m.SesNum})
	}
	return out, true, nil
}

// Det44Session is one live det44 session of a subscriber.
type Det44Session struct {
	InsidePort, OutsidePort uint16
	Remote                  netip.AddrPort
	State                   uint8
	Expire                  uint32
}

// Det44Sessions lists a subscriber's live det44 sessions.
func (g *GoVPP) Det44Sessions(ctx context.Context, sub netip.Addr) ([]Det44Session, error) {
	ss, err := dumpOptional(func() ([]*det44.Det44SessionDetails, error) {
		s, err := det44.NewServiceClient(g.conn).Det44SessionDump(ctx, &det44.Det44SessionDump{UserAddr: sub.As4()})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("det44_session_dump: %w", err)
	}
	out := make([]Det44Session, 0, len(ss))
	for _, s := range ss {
		out = append(out, Det44Session{InsidePort: s.InPort, OutsidePort: s.OutPort, Remote: netip.AddrPortFrom(netip.AddrFrom4(s.ExtAddr), s.ExtPort), State: s.State, Expire: s.Expire})
	}
	return out, nil
}

func (g *GoVPP) natOp(ctx context.Context, o NATObject, add bool) error {
	nc := nat.NewServiceClient(g.conn)
	var sw interface_types.InterfaceIndex
	if o.Interface != "" {
		var err error
		if sw, err = g.idx(o.Interface); err != nil {
			return err
		}
	}
	var err error
	switch o.Kind {
	case NATDetInside, NATDetOutside:
		_, err = det44.NewServiceClient(g.conn).Det44InterfaceAddDelFeature(ctx, &det44.Det44InterfaceAddDelFeature{IsAdd: add, IsInside: o.Kind == NATDetInside, SwIfIndex: sw})
	case NATDetMap:
		_, err = det44.NewServiceClient(g.conn).Det44AddDelMap(ctx, &det44.Det44AddDelMap{IsAdd: add, InAddr: o.Prefix.Addr().As4(), InPlen: uint8(o.Prefix.Bits()),
			OutAddr: o.Pool.Addr().As4(), OutPlen: uint8(o.Pool.Bits())})
	case NATDetLimit:
		limit := o.Limit
		if !add {
			limit = 0 // det44's own 1000
		}
		_, err = det44.NewServiceClient(g.conn).Det44MapSetSessionLimit(ctx, &det44.Det44MapSetSessionLimit{InAddr: o.Prefix.Addr().As4(), InPlen: uint8(o.Prefix.Bits()), SessionLimit: limit})
		if isUnknownMsg(err) {
			return fmt.Errorf("det44 %s: this VPP has no per-subscriber session limit (patch 0012)", o.Prefix)
		}
	case NAT64Prefix:
		_, err = nat64.NewServiceClient(g.conn).Nat64AddDelPrefix(ctx, &nat64.Nat64AddDelPrefix{IsAdd: add,
			Prefix: ip_types.IP6Prefix{Address: o.Prefix.Addr().As16(), Len: uint8(o.Prefix.Bits())}})
	case NAT64Pool:
		a := o.Address.As4()
		_, err = nat64.NewServiceClient(g.conn).Nat64AddDelPoolAddrRange(ctx, &nat64.Nat64AddDelPoolAddrRange{IsAdd: add, StartAddr: a, EndAddr: a, VrfID: ^uint32(0)})
	case NAT64Inside, NAT64Outside:
		flags := nat_types.NAT_IS_OUTSIDE
		if o.Kind == NAT64Inside {
			flags = nat_types.NAT_IS_INSIDE
		}
		_, err = nat64.NewServiceClient(g.conn).Nat64AddDelInterface(ctx, &nat64.Nat64AddDelInterface{IsAdd: add, Flags: flags, SwIfIndex: sw})
	case NATOutput:
		_, err = nc.Nat44EdAddDelOutputInterface(ctx, &nat.Nat44EdAddDelOutputInterface{IsAdd: add, SwIfIndex: sw})
	case NATInside:
		_, err = nc.Nat44InterfaceAddDelFeature(ctx, &nat.Nat44InterfaceAddDelFeature{IsAdd: add, Flags: nat_types.NAT_IS_INSIDE, SwIfIndex: sw})
	case NATIfAddr:
		_, err = nc.Nat44AddDelInterfaceAddr(ctx, &nat.Nat44AddDelInterfaceAddr{IsAdd: add, SwIfIndex: sw})
	case NATPool:
		a := o.Address.As4()
		_, err = nc.Nat44AddDelAddressRange(ctx, &nat.Nat44AddDelAddressRange{IsAdd: add, FirstIPAddress: a, LastIPAddress: a})
	case NATStatic:
		m := o.Static
		if m.Identity {
			var flags nat_types.NatConfigFlags
			if m.AddrOnly {
				flags = nat_types.NAT_IS_ADDR_ONLY // every protocol and port of the address
			}
			_, err = nc.Nat44AddDelIdentityMapping(ctx, &nat.Nat44AddDelIdentityMapping{IsAdd: add, Flags: flags, IPAddress: m.External.As4(), Protocol: m.Proto,
				Port: m.ExternalPort, SwIfIndex: interface_types.InterfaceIndex(noInterface), Tag: o.Tag})
			break
		}
		if m.AddrOnly {
			// 1:1 (FW-03): both directions, every protocol and port.
			_, err = nc.Nat44AddDelStaticMappingV2(ctx, &nat.Nat44AddDelStaticMappingV2{IsAdd: add, Flags: nat_types.NAT_IS_ADDR_ONLY,
				LocalIPAddress: m.Local.As4(), ExternalIPAddress: m.External.As4(), ExternalSwIfIndex: interface_types.InterfaceIndex(noInterface), Tag: o.Tag})
			break
		}
		// OUT2IN_ONLY: a port forward only admits incoming connections (the server's own outbound
		// traffic goes through source NAT), and nat44-ed then allows several public ports to
		// forward to the same internal address and port (measured, ADR-0028 §3).
		_, err = nc.Nat44AddDelStaticMappingV2(ctx, &nat.Nat44AddDelStaticMappingV2{IsAdd: add, Flags: nat_types.NAT_IS_OUT2IN_ONLY,
			LocalIPAddress: m.Local.As4(), ExternalIPAddress: m.External.As4(),
			Protocol: m.Proto, LocalPort: m.LocalPort, ExternalPort: m.ExternalPort, ExternalSwIfIndex: interface_types.InterfaceIndex(noInterface), Tag: o.Tag})
	default:
		return fmt.Errorf("unknown nat object %s", o.Kind)
	}
	if err != nil {
		return fmt.Errorf("nat %s: %w", o, err)
	}
	return nil
}

// ---- DHCP relay (ADR-0133)

// dumpDHCPRelay reads VPP's DHCPv4 and DHCPv6 relays; without the dhcp plugin there are none.
func (g *GoVPP) dumpDHCPRelay(ctx context.Context, st *State) error {
	var ps []*dhcp.DHCPProxyDetails
	for _, v6 := range []bool{false, true} {
		got, err := dumpOptional(func() ([]*dhcp.DHCPProxyDetails, error) {
			s, err := dhcp.NewServiceClient(g.conn).DHCPProxyDump(ctx, &dhcp.DHCPProxyDump{IsIP6: v6})
			if err != nil {
				return nil, err
			}
			return collect(s.Recv)
		})
		if err != nil {
			return fmt.Errorf("dhcp_proxy_dump: %w", err)
		}
		for _, p := range got {
			if p.IsIPv6 == v6 {
				ps = append(ps, p)
			}
		}
	}
	for _, p := range ps {
		for _, sv := range p.Servers {
			if st.DHCPRelay == nil {
				st.DHCPRelay = map[DHCPRelay]bool{}
			}
			// VPP's details leave the addresses' family unset (encoded as IPv4): is_ipv6 tells.
			addr := func(a ip_types.Address) netip.Addr {
				if p.IsIPv6 {
					return netip.AddrFrom16(a.Un.GetIP6())
				}
				return netip.AddrFrom4(a.Un.GetIP4())
			}
			st.DHCPRelay[DHCPRelay{Table: p.RxVrfID, Server: addr(sv.DHCPServer), Source: addr(p.DHCPSrcAddress)}] = true
		}
	}
	// The relay interfaces (patch 0016); a VPP without them has none.
	for _, v6 := range []bool{false, true} {
		got, err := dumpOptional(func() ([]*dhcp.DHCPProxyItfDetails, error) {
			s, err := dhcp.NewServiceClient(g.conn).DHCPProxyItfDump(ctx, &dhcp.DHCPProxyItfDump{IsIPv6: v6})
			if err != nil {
				return nil, err
			}
			return collect(s.Recv)
		})
		if err != nil {
			return fmt.Errorf("dhcp_proxy_itf_dump: %w", err)
		}
		for _, d := range got {
			n := g.Name(uint32(d.SwIfIndex))
			if n == "" {
				continue // not the agent's
			}
			if st.DHCPRelayItfs == nil {
				st.DHCPRelayItfs = map[DHCPRelayItf]bool{}
			}
			st.DHCPRelayItfs[DHCPRelayItf{Interface: n, V6: v6}] = true
		}
	}
	return nil
}

// ---- flow export (ADR-0029)

func (g *GoVPP) dumpFlows(ctx context.Context, st *State) error {
	es, err := ipfix_export.NewServiceClient(g.conn).IpfixExporterDump(ctx, &ipfix_export.IpfixExporterDump{})
	if err != nil {
		return err
	}
	exporters, err := collect(es.Recv)
	if err != nil {
		return fmt.Errorf("ipfix_exporter_dump: %w", err)
	}
	exporting := false
	for _, e := range exporters {
		exporting = exporting || fromAddress(e.CollectorAddress) == ExportCollector.Addr() && e.VrfID == ExportTable
	}
	st.Flows.Enabled = g.hasExport && exporting
	fc := flowprobe.NewServiceClient(g.conn)
	if p, err := fc.FlowprobeGetParams(ctx, &flowprobe.FlowprobeGetParams{}); err == nil {
		st.Flows.Active, st.Flows.Passive = p.ActiveTimer, p.PassiveTimer
	}
	fs, err := fc.FlowprobeInterfaceDump(ctx, &flowprobe.FlowprobeInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return err
	}
	features, err := collect(fs.Recv)
	if err != nil {
		return fmt.Errorf("flowprobe_interface_dump: %w", err)
	}
	// Observed: both families recorded (patch 0015). An interface with one only is listed as
	// false, so the diff completes it, or removes it when it is no longer wanted.
	have := map[string]int{}
	for _, f := range features {
		if n := g.Name(uint32(f.SwIfIndex)); n != "" && (f.Which == flowprobe.FLOWPROBE_WHICH_IP4 || f.Which == flowprobe.FLOWPROBE_WHICH_IP6) {
			have[n]++
		}
	}
	for n, k := range have {
		st.Flows.Observe[n] = k == len(flowVariants)
	}
	return nil
}

// flowVariants are the flowprobe variants an observed interface records: IPv4 and IPv6 flows,
// together on one interface since patch 0015 (ADR-0029 addendum).
var flowVariants = []flowprobe.FlowprobeWhich{flowprobe.FLOWPROBE_WHICH_IP4, flowprobe.FLOWPROBE_WHICH_IP6}

// addExport creates the export link: a TAP whose host end (with the collector address) sits in
// the dataplane netns, in a reserved table so export can never leave by a customer interface.
func (g *GoVPP) addExport(ctx context.Context) error {
	if !g.hasExport {
		pfx := ExportCollector
		r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: exportTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
			TxRingSz: 256, RxRingSz: 256, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: ExportHostIf,
			HostIP4PrefixSet: true, HostIP4Prefix: ip_types.IP4AddressWithPrefix{Address: pfx.Addr().As4(), Len: uint8(pfx.Bits())}, Tag: ExportTag})
		if err != nil {
			return fmt.Errorf("export tap: %w", err)
		}
		g.exportIdx, g.hasExport = r.SwIfIndex, true
		ipc := ip.NewServiceClient(g.conn)
		if _, err := ipc.IPTableAddDel(ctx, &ip.IPTableAddDel{IsAdd: true, Table: ip.IPTable{TableID: ExportTable, Name: tablePrefix + "export"}}); err != nil {
			return err
		}
		ic := interfaces.NewServiceClient(g.conn)
		if _, err := ic.SwInterfaceSetTable(ctx, &interfaces.SwInterfaceSetTable{SwIfIndex: r.SwIfIndex, VrfID: ExportTable}); err != nil {
			return err
		}
		if _, err := ic.SwInterfaceAddDelAddress(ctx, &interfaces.SwInterfaceAddDelAddress{SwIfIndex: r.SwIfIndex, IsAdd: true,
			Prefix: ip_types.AddressWithPrefix(toPrefix(ExportSrc))}); err != nil {
			return err
		}
		if _, err := ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}); err != nil {
			return err
		}
	}
	_, err := ipfix_export.NewServiceClient(g.conn).SetIpfixExporter(ctx, &ipfix_export.SetIpfixExporter{CollectorAddress: toAddress(ExportCollector.Addr()),
		CollectorPort: ExportPort, SrcAddress: toAddress(ExportSrc.Addr()), VrfID: ExportTable, PathMtu: exportPathMTU, TemplateInterval: 20})
	return err
}

func (g *GoVPP) delExport(ctx context.Context) error {
	// A zero collector address disables the exporter. VPP still validates the other fields: ~0
	// selects the defaults (a path MTU of 0 is refused).
	if _, err := ipfix_export.NewServiceClient(g.conn).SetIpfixExporter(ctx, &ipfix_export.SetIpfixExporter{
		CollectorAddress: toAddress(netip.IPv4Unspecified()), SrcAddress: toAddress(netip.IPv4Unspecified()),
		VrfID: ^uint32(0), PathMtu: ^uint32(0), TemplateInterval: ^uint32(0)}); err != nil {
		return err
	}
	if g.hasExport {
		if _, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.exportIdx}); err != nil {
			return err
		}
		g.hasExport = false
	}
	_, err := ip.NewServiceClient(g.conn).IPTableAddDel(ctx, &ip.IPTableAddDel{IsAdd: false, Table: ip.IPTable{TableID: ExportTable}})
	return err
}

func (g *GoVPP) flowprobe(ctx context.Context, name string, add bool) error {
	sw, err := g.idx(name)
	if err != nil {
		return err
	}
	// Each variant on its own: an interface may have one of them already (a partly applied
	// change), and flowprobe refuses to add a variant twice or remove one that is not there.
	fc := flowprobe.NewServiceClient(g.conn)
	fs, err := fc.FlowprobeInterfaceDump(ctx, &flowprobe.FlowprobeInterfaceDump{SwIfIndex: sw})
	if err != nil {
		return err
	}
	features, err := collect(fs.Recv)
	if err != nil {
		return fmt.Errorf("flowprobe_interface_dump: %w", err)
	}
	for _, which := range flowVariants {
		has := slices.ContainsFunc(features, func(f *flowprobe.FlowprobeInterfaceDetails) bool { return f.Which == which })
		if has == add {
			continue
		}
		if _, err := fc.FlowprobeInterfaceAddDel(ctx, &flowprobe.FlowprobeInterfaceAddDel{IsAdd: add,
			Which: which, Direction: flowprobe.FLOWPROBE_DIRECTION_BOTH, SwIfIndex: sw}); err != nil {
			return fmt.Errorf("flowprobe %v on %s: %w", which, name, err)
		}
	}
	return nil
}

// ---- live NAT connections (FW-05, ADR-0030 §2)

// NATSession is one nat44-ed session: a live connection through NAT.
type NATSession struct {
	Proto            uint8
	Inside, Outside  netip.AddrPort
	Remote           netip.AddrPort // the external host
	Packets, Bytes   uint64
	IdleSeconds      uint64
	Static, TimedOut bool
}

// NATSessions lists live NAT sessions (users first, then each user's sessions).
func (g *GoVPP) NATSessions(ctx context.Context) ([]NATSession, error) {
	nc := nat.NewServiceClient(g.conn)
	us, err := nc.Nat44UserDump(ctx, &nat.Nat44UserDump{})
	if err != nil {
		return nil, err
	}
	users, err := collect(us.Recv)
	if err != nil {
		return nil, fmt.Errorf("nat44_user_dump: %w", err)
	}
	var out []NATSession
	for _, u := range users {
		ss, err := nc.Nat44UserSessionV3Dump(ctx, &nat.Nat44UserSessionV3Dump{IPAddress: u.IPAddress, VrfID: u.VrfID})
		if err != nil {
			return nil, err
		}
		sessions, err := collect(ss.Recv)
		if err != nil {
			return nil, fmt.Errorf("nat44_user_session_v3_dump: %w", err)
		}
		for _, d := range sessions {
			out = append(out, NATSession{Proto: uint8(d.Protocol),
				Inside:  netip.AddrPortFrom(netip.AddrFrom4(d.InsideIPAddress), d.InsidePort),
				Outside: netip.AddrPortFrom(netip.AddrFrom4(d.OutsideIPAddress), d.OutsidePort),
				Remote:  netip.AddrPortFrom(netip.AddrFrom4(d.ExtHostAddress), d.ExtHostPort),
				Packets: uint64(d.TotalPkts), Bytes: d.TotalBytes, IdleSeconds: d.TimeSinceLastHeard,
				Static: d.Flags&nat_types.NAT_IS_STATIC != 0, TimedOut: d.IsTimedOut})
		}
	}
	return out, nil
}

// CloseNATSession deletes one NAT session by its inside endpoint and remote host. Replies of a
// masqueraded connection can then no longer be translated, which ends the connection.
func (g *GoVPP) CloseNATSession(ctx context.Context, proto uint8, inside, remote netip.AddrPort) error {
	_, err := nat.NewServiceClient(g.conn).Nat44DelSession(ctx, &nat.Nat44DelSession{Address: inside.Addr().As4(), Protocol: proto, Port: inside.Port(),
		Flags: nat_types.NAT_IS_INSIDE | nat_types.NAT_IS_EXT_HOST_VALID, ExtHostAddress: remote.Addr().As4(), ExtHostPort: remote.Port()})
	return err
}

// ErrNoNATSync: the data plane's nat44-ed has no session export and import (VPP patch 0013).
var ErrNoNATSync = errors.New("this data plane cannot sync NAT sessions (needs VPP patch 0013)")

// NATSyncSession is a live TCP or UDP NAT session as the HA session sync carries it (AGT-11,
// ADR-0146): the inside endpoint, the outside endpoint the node chose, the external host the
// inside host sent to, and the inside VRF.
type NATSyncSession struct {
	Proto                   uint8
	Inside, Outside, Remote netip.AddrPort
	VRF                     uint32
	Established, Static     bool
	IdleSeconds             uint32
	// Created is when the session was made (NATSyncPage only).
	Created time.Time
}

// NATSyncSessions lists nat44-ed's live TCP and UDP sessions of every worker in one dump.
func (g *GoVPP) NATSyncSessions(ctx context.Context) ([]NATSyncSession, error) {
	s, err := nat.NewServiceClient(g.conn).Nat44EdHaSessionDump(ctx, &nat.Nat44EdHaSessionDump{})
	if isUnknownMsg(err) {
		return nil, ErrNoNATSync
	}
	if err != nil {
		return nil, fmt.Errorf("nat44_ed_ha_session_dump: %w", err)
	}
	ds, err := collect(s.Recv)
	if isUnknownMsg(err) {
		return nil, ErrNoNATSync
	}
	if err != nil {
		return nil, fmt.Errorf("nat44_ed_ha_session_dump: %w", err)
	}
	out := make([]NATSyncSession, 0, len(ds))
	for _, d := range ds {
		out = append(out, NATSyncSession{Proto: d.Protocol,
			Inside:  netip.AddrPortFrom(netip.AddrFrom4(d.InsideIPAddress), d.InsidePort),
			Outside: netip.AddrPortFrom(netip.AddrFrom4(d.OutsideIPAddress), d.OutsidePort),
			Remote:  netip.AddrPortFrom(netip.AddrFrom4(d.ExtHostAddress), d.ExtHostPort),
			VRF:     d.VrfID, Established: d.TCPEstablished, Static: d.IsStatic, IdleSeconds: d.IdleSeconds})
	}
	return out, nil
}

// ErrNoNATPaging: the data plane's nat44-ed exports its HA sessions only whole (no VPP patch
// 0021).
var ErrNoNATPaging = errors.New("this data plane cannot page NAT sessions (needs VPP patch 0021)")

// NATSyncPage lists at most max of nat44-ed's live TCP and UDP sessions created at or after since
// (zero: any), from position start on (worker in the high 32 bits, session index in the low).
// next is where the next call goes on, 0 at the table's end (ADR-0180, VPP patch 0021).
func (g *GoVPP) NATSyncPage(ctx context.Context, start uint64, max int, since time.Time) (out []NATSyncSession, next uint64, err error) {
	max = min(max, 1000)
	req := &nat.Nat44EdHaSessionV2Dump{StartThread: uint32(start >> 32), StartIndex: uint32(start), Max: uint32(max)}
	if !since.IsZero() {
		req.Since = float64(since.UnixNano()) / 1e9
	}
	s, err := nat.NewServiceClient(g.conn).Nat44EdHaSessionV2Dump(ctx, req)
	if isUnknownMsg(err) {
		return nil, 0, ErrNoNATPaging
	}
	if err != nil {
		return nil, 0, fmt.Errorf("nat44_ed_ha_session_v2_dump: %w", err)
	}
	ds, err := collect(s.Recv)
	if isUnknownMsg(err) {
		return nil, 0, ErrNoNATPaging
	}
	if err != nil {
		return nil, 0, fmt.Errorf("nat44_ed_ha_session_v2_dump: %w", err)
	}
	out = make([]NATSyncSession, 0, len(ds))
	for _, d := range ds {
		x := d.Session
		sec, frac := math.Modf(d.CreatedAt)
		out = append(out, NATSyncSession{Proto: x.Protocol,
			Inside:  netip.AddrPortFrom(netip.AddrFrom4(x.InsideIPAddress), x.InsidePort),
			Outside: netip.AddrPortFrom(netip.AddrFrom4(x.OutsideIPAddress), x.OutsidePort),
			Remote:  netip.AddrPortFrom(netip.AddrFrom4(x.ExtHostAddress), x.ExtHostPort),
			VRF:     x.VrfID, Established: x.TCPEstablished, Static: d.IsStatic, IdleSeconds: d.IdleSeconds,
			Created: time.Unix(int64(sec), int64(frac*1e9))})
	}
	if len(ds) == max && max > 0 {
		last := ds[len(ds)-1]
		next = (uint64(last.ThreadIndex)<<32 | uint64(last.SessionIndex)) + 1
	}
	return out, next, nil
}

// NATSyncImport creates the HA peer's NAT sessions, 1000 to a message. It counts the new ones,
// those already there (refreshed) and those refused: the connection or its outside endpoint is
// translated otherwise here, its VRF is missing, or the table is full.
func (g *GoVPP) NATSyncImport(ctx context.Context, in []NATSyncSession) (imported, refreshed, refused int, err error) {
	c := nat.NewServiceClient(g.conn)
	batch := make([]nat.Nat44EdHaSession, 0, min(len(in), 1000))
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		r, err := c.Nat44EdHaSessionAdd(ctx, &nat.Nat44EdHaSessionAdd{NSessions: uint32(len(batch)), Sessions: batch})
		if isUnknownMsg(err) {
			return ErrNoNATSync
		}
		if err != nil {
			return fmt.Errorf("nat44_ed_ha_session_add: %w", err)
		}
		imported, refreshed, refused = imported+int(r.Imported), refreshed+int(r.Refreshed), refused+int(r.Refused)
		batch = batch[:0]
		return nil
	}
	for _, x := range in {
		if !x.Inside.Addr().Is4() || !x.Outside.Addr().Is4() || !x.Remote.Addr().Is4() {
			refused++
			continue
		}
		batch = append(batch, nat.Nat44EdHaSession{
			InsideIPAddress: x.Inside.Addr().As4(), InsidePort: x.Inside.Port(),
			OutsideIPAddress: x.Outside.Addr().As4(), OutsidePort: x.Outside.Port(),
			ExtHostAddress: x.Remote.Addr().As4(), ExtHostPort: x.Remote.Port(),
			Protocol: x.Proto, VrfID: x.VRF, TCPEstablished: x.Established})
		if len(batch) == 1000 {
			if err := flush(); err != nil {
				return imported, refreshed, refused, err
			}
		}
	}
	return imported, refreshed, refused, flush()
}

// ClientRate is one client's live rates from gdpi (ADR-0064 §2): bits and packets per second
// over the last second, up = from the client.
type ClientRate struct {
	Addr netip.Addr
	// MAC is the client's, when gdpi counts an IPv6 client by it or saw an IPv4 client's first
	// connection on-link (ADR-0170 §4); nil otherwise.
	MAC                            net.HardwareAddr
	UpBps, DownBps, UpPps, DownPps uint64
	Flows                          uint32
}

// ClientRates returns up to max clients by current rate, highest first. ErrNoClientRates when
// gdpi is missing or too old to count clients.
func (g *GoVPP) ClientRates(ctx context.Context, max uint32) ([]ClientRate, error) {
	s, err := gdpi.NewServiceClient(g.conn).GdpiClientDump(ctx, &gdpi.GdpiClientDump{Max: max})
	if err != nil {
		if isUnknownMsg(err) {
			return nil, ErrNoClientRates
		}
		return nil, err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		if isUnknownMsg(err) {
			return nil, ErrNoClientRates
		}
		return nil, fmt.Errorf("gdpi_client_dump: %w", err)
	}
	out := make([]ClientRate, 0, len(ds))
	for _, d := range ds {
		c := ClientRate{Addr: fromAddress(d.Addr), UpBps: d.UpBps, DownBps: d.DownBps, UpPps: d.UpPps, DownPps: d.DownPps, Flows: d.Flows}
		if d.HasMac {
			c.MAC = net.HardwareAddr(slices.Clone(d.Mac[:]))
		}
		out = append(out, c)
	}
	return out, nil
}

// ErrNoClientRates: the data plane cannot count clients (no gdpi, or one before API 0.8.0).
var ErrNoClientRates = errors.New("the data plane does not count clients (gdpi missing or too old)")

// dumpOptional runs a dump from a plugin that may not be loaded; an unknown message means none.
func dumpOptional[T any](dump func() ([]T, error)) ([]T, error) {
	r, err := dump()
	if isUnknownMsg(err) {
		return nil, nil
	}
	return r, err
}

// dumpDPI reads where gdpi inspects; without the gdpi plugin it sets NoDPI.
func (g *GoVPP) dumpDPI(ctx context.Context, st *State) error {
	ds, err := func() ([]*gdpi.GdpiInterfaceDetails, error) {
		s, err := gdpi.NewServiceClient(g.conn).GdpiInterfaceDump(ctx, &gdpi.GdpiInterfaceDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if isUnknownMsg(err) {
		st.NoDPI = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_interface_dump: %w", err)
	}
	for _, d := range ds {
		if n := g.Name(uint32(d.SwIfIndex)); n != "" {
			st.DPI[n] = true
		}
	}
	if err := g.dumpApps(ctx, st); err != nil {
		return err
	}
	if err := g.dumpIPSPolicy(ctx, st); err != nil {
		return err
	}
	return g.dumpQoS(ctx, st)
}

// dumpWAN reads gdpi's multi-WAN links and policy routes back (ADR-0073). A gdpi without
// multi-WAN sets NoWAN.
func (g *GoVPP) dumpWAN(ctx context.Context, st *State) error {
	c := gdpi.NewServiceClient(g.conn)
	ls, err := func() ([]*gdpi.GdpiWanLinkDetails, error) {
		s, err := c.GdpiWanLinkDump(ctx, &gdpi.GdpiWanLinkDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if isUnknownMsg(err) {
		st.NoWAN = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_wan_link_dump: %w", err)
	}
	for _, d := range ls {
		l := d.Link
		st.WAN.Links[l.TableID] = WANLink{Interface: g.names[l.SwIfIndex], Weight: l.Weight, Tier: l.Tier, Up: l.Up, Up6: l.Up6}
	}
	r, err := c.GdpiWanRouteGet(ctx, &gdpi.GdpiWanRouteGet{})
	if err != nil {
		return fmt.Errorf("gdpi_wan_route_get: %w", err)
	}
	if r.ACLIndex != ^uint32(0) {
		st.WAN.RouteACL = g.aclTagOf(r.ACLIndex)
		for _, e := range r.Routes {
			st.WAN.Routes = append(st.WAN.Routes, WANRoute{Table: e.TableID, NoFallback: e.NoFallback})
		}
	}
	return nil
}

// aclTagOf is the tag of an ACL index, or a foreign name.
func (g *GoVPP) aclTagOf(i uint32) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for t, x := range g.acls {
		if x == i {
			return t
		}
	}
	return fmt.Sprintf("%s%d)", foreignACL, i)
}

// wanExec programs gdpi's links or policy routes.
func (g *GoVPP) wanExec(ctx context.Context, op Op) error {
	c := gdpi.NewServiceClient(g.conn)
	if op.Kind == OpSetWANLinks {
		req := &gdpi.GdpiWanLinksSet{}
		for _, t := range slices.Sorted(maps.Keys(op.WAN.Links)) {
			l := op.WAN.Links[t]
			sw := interface_types.InterfaceIndex(^uint32(0)) // no interface (the TLS proxy's link)
			if l.Interface != "" {
				var err error
				if sw, err = g.idx(l.Interface); err != nil {
					return err
				}
			}
			req.Links = append(req.Links, gdpi.GdpiWanLink{TableID: t, SwIfIndex: sw, Weight: l.Weight, Tier: l.Tier, Up: l.Up, Up6: l.Up6})
		}
		req.NLinks = uint8(len(req.Links))
		if _, err := c.GdpiWanLinksSet(ctx, req); err != nil {
			return fmt.Errorf("gdpi wan links: %w", err)
		}
		return nil
	}
	req := &gdpi.GdpiWanRouteSet{ACLIndex: ^uint32(0)}
	if op.WAN.RouteACL != "" {
		idx, ok := g.aclIndex(op.WAN.RouteACL)
		if !ok {
			return fmt.Errorf("wan routes: acl %s not in VPP", op.WAN.RouteACL)
		}
		req.ACLIndex = idx
		for _, r := range op.WAN.Routes {
			req.Routes = append(req.Routes, gdpi.GdpiWanRoute{TableID: r.Table, NoFallback: r.NoFallback})
		}
		req.NEntries = uint32(len(req.Routes))
	}
	if _, err := c.GdpiWanRouteSet(ctx, req); err != nil {
		return fmt.Errorf("gdpi wan routes: %w", err)
	}
	return nil
}

// foreignACL names an ACL index the agent has no tag for (read back from gdpi).
const foreignACL = "(foreign acl "

// dumpQoS reads gdpi's QoS classes, maps, points and user map back (ADR-0057). A gdpi without
// QoS sets NoQoS.
func (g *GoVPP) dumpQoS(ctx context.Context, st *State) error {
	c := gdpi.NewServiceClient(g.conn)
	cs, err := func() ([]*gdpi.GdpiQosClassDetails, error) {
		s, err := c.GdpiQosClassDump(ctx, &gdpi.GdpiQosClassDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if isUnknownMsg(err) {
		st.NoQoS = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_qos_class_dump: %w", err)
	}
	for _, d := range cs {
		st.QoS.Classes[uint16(d.Index)] = QoSClass{Name: d.Name, Per: d.Per, DSCP: d.Dscp, UpKbps: d.UploadKbps, DownKbps: d.DownloadKbps, Priority: d.Priority, Capture: d.Capture}
	}
	g.mu.Lock()
	tagOf := make(map[uint32]string, len(g.acls))
	for t, i := range g.acls {
		tagOf[i] = t
	}
	g.mu.Unlock()
	tag := func(i uint32) string {
		if t := tagOf[i]; t != "" {
			return t
		}
		return fmt.Sprintf("%s%d)", foreignACL, i)
	}
	ms, err := func() ([]*gdpi.GdpiQosACLDetails, error) {
		s, err := c.GdpiQosACLDump(ctx, &gdpi.GdpiQosACLDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gdpi_qos_acl_dump: %w", err)
	}
	for _, m := range ms {
		st.QoS.ACLs[tag(m.ACLIndex)] = slices.Clone(m.Classes)
	}
	ps, err := func() ([]*gdpi.GdpiQosPointDetails, error) {
		s, err := c.GdpiQosPointDump(ctx, &gdpi.GdpiQosPointDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gdpi_qos_point_dump: %w", err)
	}
	for _, p := range ps {
		if n := g.Name(uint32(p.SwIfIndex)); n != "" {
			st.QoS.Points[AppPolicyKey{Interface: n, Output: p.IsOutput}] = tag(p.ACLIndex)
		}
	}
	us, err := func() ([]*gdpi.GdpiQosUsersDetails, error) {
		s, err := c.GdpiQosUsersDump(ctx, &gdpi.GdpiQosUsersDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gdpi_qos_users_dump: %w", err)
	}
	for _, u := range us {
		st.QoS.Users[netip.AddrFrom4(u.Addr)] = u.User
	}
	qs, err := func() ([]*gdpi.GdpiQueueDetails, error) {
		s, err := c.GdpiQueueDump(ctx, &gdpi.GdpiQueueDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if isUnknownMsg(err) {
		st.NoQueues = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_queue_dump: %w", err)
	}
	for _, q := range qs {
		k := macKey(q.Entry.Mac)
		if !q.Entry.IsMac {
			k = prefixKey(netip.PrefixFrom(fromAddress(q.Entry.Prefix), int(q.Entry.Len)))
		}
		st.QoS.Queues[k] = QueueEntry{Class: q.Entry.ClassIndex, Rank: q.Entry.Rank}
	}
	return nil
}

// QoSCounters are one QoS class's counters since it was set (ADR-0057): [0] upload (from the
// initiator), [1] download.
type QoSCounters struct {
	Index          uint16
	Name           string
	Budgets        uint32
	PassedPackets  [2]uint64
	PassedBytes    [2]uint64
	DroppedPackets [2]uint64
	DroppedBytes   [2]uint64
}

// QoSStats reads the QoS classes' counters; available is false when VPP has no gdpi or one
// without QoS.
func (g *GoVPP) QoSStats(ctx context.Context) (stats []QoSCounters, available bool, err error) {
	cs, err := func() ([]*gdpi.GdpiQosClassDetails, error) {
		s, err := gdpi.NewServiceClient(g.conn).GdpiQosClassDump(ctx, &gdpi.GdpiQosClassDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if isUnknownMsg(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := make([]QoSCounters, 0, len(cs))
	for _, d := range cs {
		q := QoSCounters{Index: uint16(d.Index), Name: d.Name, Budgets: d.Budgets}
		for k := 0; k < 2; k++ {
			if k < len(d.PassedPackets) {
				q.PassedPackets[k], q.PassedBytes[k] = d.PassedPackets[k], d.PassedBytes[k]
				q.DroppedPackets[k], q.DroppedBytes[k] = d.DroppedPackets[k], d.DroppedBytes[k]
			}
		}
		out = append(out, q)
	}
	return out, true, nil
}

// dumpApps reads the application rules and policies back (ADR-0034). A gdpi plugin without
// application control reads as none.
// AppBlocked returns the flows each application rule blocked since VPP started, by policy rule
// id (ADR-0034). Without the gdpi plugin it is empty.
func (g *GoVPP) AppBlocked(ctx context.Context) (map[string]uint64, error) {
	rules, err := dumpOptional(func() ([]*gdpi.GdpiAppRuleDetails, error) {
		s, err := gdpi.NewServiceClient(g.conn).GdpiAppRuleDump(ctx, &gdpi.GdpiAppRuleDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("gdpi_app_rule_dump: %w", err)
	}
	out := make(map[string]uint64, len(rules))
	for _, r := range rules {
		out[r.RuleID] += r.Blocked
	}
	return out, nil
}

func (g *GoVPP) dumpApps(ctx context.Context, st *State) error {
	c := gdpi.NewServiceClient(g.conn)
	rules, err := dumpOptional(func() ([]*gdpi.GdpiAppRuleDetails, error) {
		s, err := c.GdpiAppRuleDump(ctx, &gdpi.GdpiAppRuleDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("gdpi_app_rule_dump: %w", err)
	}
	for _, r := range rules {
		st.AppRules[r.RuleIndex] = AppRule{Deny: r.Deny, RuleID: r.RuleID, Apps: r.Apps}
	}
	pols, err := dumpOptional(func() ([]*gdpi.GdpiAppPolicyDetails, error) {
		s, err := c.GdpiAppPolicyDump(ctx, &gdpi.GdpiAppPolicyDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("gdpi_app_policy_dump: %w", err)
	}
	g.mu.Lock()
	tagOf := make(map[uint32]string, len(g.acls))
	for t, i := range g.acls {
		tagOf[i] = t
	}
	g.mu.Unlock()
	for _, p := range pols {
		n := g.Name(uint32(p.SwIfIndex))
		if n == "" {
			continue
		}
		segs := make([]AppSegment, 0, len(p.Segments))
		for _, sg := range p.Segments {
			tag := tagOf[sg.ACLIndex]
			if tag == "" {
				tag = fmt.Sprintf("(foreign acl %d)", sg.ACLIndex) // differs from any wanted list
			}
			segs = append(segs, AppSegment{ACL: tag, Rule: sg.RuleIndex})
		}
		st.AppPolicy[AppPolicyKey{Interface: n, Output: p.IsOutput}] = segs
	}
	return nil
}

// dropMirrorTap deletes a mirror TAP and the SPAN entries into it, so that none is left
// pointing at a deleted interface.
func (g *GoVPP) dropMirrorTap(ctx context.Context, idx interface_types.InterfaceIndex) error {
	sc := span.NewServiceClient(g.conn)
	s, err := sc.SwInterfaceSpanDump(ctx, &span.SwInterfaceSpanDump{})
	if err != nil {
		return err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return fmt.Errorf("sw_interface_span_dump: %w", err)
	}
	for _, d := range ds {
		if d.SwIfIndexTo == idx && d.State != span.SPAN_STATE_API_DISABLED {
			if _, err := sc.SwInterfaceSpanEnableDisable(ctx, &span.SwInterfaceSpanEnableDisable{SwIfIndexFrom: d.SwIfIndexFrom, SwIfIndexTo: idx, State: span.SPAN_STATE_API_DISABLED, IsL2: d.IsL2}); err != nil {
				return err
			}
		}
	}
	_, err = tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: idx})
	return err
}

// addIDS creates the IDS mirror TAP: no address, no table, admin up; its host end (gc-ids) in
// the dataplane netns is what Suricata captures (ADR-0033). It is a GSO TAP (IDS-11): VPP drops
// TCP super-frames (from virtio, veth or LRO on virtual appliances) on a TAP without GSO, so
// Suricata would miss them; with GSO they reach af-packet whole. A TAP made by an earlier
// agent without GSO is replaced.
func (g *GoVPP) addIDS(ctx context.Context) error {
	if g.hasIDS {
		if g.idsGSO {
			return nil
		}
		if err := g.dropMirrorTap(ctx, g.idsIdx); err != nil {
			return fmt.Errorf("ids tap without gso: %w", err)
		}
		g.hasIDS = false
	}
	r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: idsTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 1024, RxRingSz: 256, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: IDSHostIf, Tag: IDSTag,
		TapFlags: tapv2.TAP_API_FLAG_GSO})
	if err != nil {
		return fmt.Errorf("ids tap: %w", err)
	}
	g.idsIdx, g.hasIDS, g.idsGSO = r.SwIfIndex, true, true
	_, err = interfaces.NewServiceClient(g.conn).SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP})
	return err
}

// addZeek creates the Zeek sensor's mirror TAP (ADR-0126): no address, no table, admin up; its
// host end (gc-zeek) in the dataplane netns is what Zeek captures with af-packet.
func (g *GoVPP) addZeek(ctx context.Context) error {
	if g.hasZeek {
		if g.zeekGSO {
			return nil
		}
		if err := g.dropMirrorTap(ctx, g.zeekIdx); err != nil {
			return fmt.Errorf("zeek tap without gso: %w", err)
		}
		g.hasZeek = false
	}
	r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: zeekTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 1024, RxRingSz: 256, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: ZeekHostIf, Tag: ZeekTag,
		TapFlags: tapv2.TAP_API_FLAG_GSO})
	if err != nil {
		return fmt.Errorf("zeek tap: %w", err)
	}
	g.zeekIdx, g.hasZeek, g.zeekGSO = r.SwIfIndex, true, true
	_, err = interfaces.NewServiceClient(g.conn).SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP})
	return err
}

// addIPS creates the gsteer TAP pair (no address, no table, admin up; host ends gc-ips0 and
// gc-ips1 in the dataplane netns, where Suricata runs af-packet in copy-mode ips) and points
// gsteer's transport at it (ADR-0035). Either TAP left from an earlier attempt is reused.
func (g *GoVPP) addIPS(ctx context.Context, fail ipsFail) error {
	if g.ipsMemif[0] || g.ipsMemif[1] {
		if err := g.delIPS(ctx); err != nil { // the memif transport's interface
			return err
		}
	}
	tc := tapv2.NewServiceClient(g.conn)
	for k, spec := range []struct {
		id   uint32
		host string
		tag  string
	}{{ipsTxTapID, IPSTxHostIf, IPSTxTag}, {ipsRxTapID, IPSRxHostIf, IPSRxTag}} {
		if g.hasIPS[k] {
			continue
		}
		r, err := tc.TapCreateV3(ctx, &tapv2.TapCreateV3{ID: spec.id, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
			TxRingSz: 1024, RxRingSz: 1024, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: spec.host, Tag: spec.tag})
		if err != nil {
			return fmt.Errorf("ips tap %s: %w", spec.host, err)
		}
		g.ipsIdx[k], g.hasIPS[k] = r.SwIfIndex, true
		if _, err := interfaces.NewServiceClient(g.conn).SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}); err != nil {
			return err
		}
	}
	if _, err := gsteer.NewServiceClient(g.conn).GsteerTransportSet(ctx, &gsteer.GsteerTransportSet{TxSwIfIndex: g.ipsIdx[0], RxSwIfIndex: g.ipsIdx[1], FailClosed: fail.closed, BusyFailOpen: fail.busyOpen}); err != nil {
		return fmt.Errorf("gsteer transport: %w", err)
	}
	return nil
}

// addIPSMemif creates one memif on GsteerSocket (VPP is the server; Suricata's DPDK net_memif0
// connects as the client and echoes what it passes on the same interface, ADR-0099), tags it as
// the TAP pair's sending end and points both of gsteer's directions at it. Suricata's threads
// decide the number of queues: a memif server takes the client's rings. A TAP pair or the
// memif pair of an agent before ADR-0099 is deleted first.
func (g *GoVPP) addIPSMemif(ctx context.Context, fail ipsFail) error {
	if g.hasIPS[1] || (g.hasIPS[0] && !g.ipsMemif[0]) {
		if err := g.delIPS(ctx); err != nil {
			return err
		}
	}
	mc := memif.NewServiceClient(g.conn)
	socks, err := mc.MemifSocketFilenameDump(ctx, &memif.MemifSocketFilenameDump{})
	if err != nil {
		return fmt.Errorf("memif_socket_filename_dump: %w", err)
	}
	ss, err := collect(socks.Recv)
	if err != nil {
		return fmt.Errorf("memif_socket_filename_dump: %w", err)
	}
	if !slices.ContainsFunc(ss, func(d *memif.MemifSocketFilenameDetails) bool { return d.SocketID == ipsMemifSock }) {
		if _, err := mc.MemifSocketFilenameAddDelV2(ctx, &memif.MemifSocketFilenameAddDelV2{IsAdd: true, SocketID: ipsMemifSock, SocketFilename: GsteerSocket}); err != nil {
			return fmt.Errorf("memif socket %s: %w", GsteerSocket, err)
		}
	}
	if !g.hasIPS[0] {
		r, err := mc.MemifCreateV2(ctx, &memif.MemifCreateV2{Role: memif.MEMIF_ROLE_API_MASTER, Mode: memif.MEMIF_MODE_API_ETHERNET,
			RxQueues: 1, TxQueues: 1, ID: 0, SocketID: ipsMemifSock, RingSize: 1024, BufferSize: 2048})
		if err != nil {
			return fmt.Errorf("ips memif: %w", err)
		}
		g.ipsIdx[0], g.hasIPS[0], g.ipsMemif[0] = r.SwIfIndex, true, true
		ic := interfaces.NewServiceClient(g.conn)
		if _, err := ic.SwInterfaceTagAddDel(ctx, &interfaces.SwInterfaceTagAddDel{IsAdd: true, SwIfIndex: r.SwIfIndex, Tag: IPSTxTag}); err != nil {
			return err
		}
		if _, err := ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}); err != nil {
			return err
		}
	}
	if _, err := gsteer.NewServiceClient(g.conn).GsteerTransportSet(ctx, &gsteer.GsteerTransportSet{TxSwIfIndex: g.ipsIdx[0], RxSwIfIndex: g.ipsIdx[0], FailClosed: fail.closed, BusyFailOpen: fail.busyOpen}); err != nil {
		return fmt.Errorf("gsteer transport: %w", err)
	}
	return nil
}

// delIPS clears gsteer's transport and deletes its interfaces (TAP pair, memif, or the memif
// pair of an agent before ADR-0099).
func (g *GoVPP) delIPS(ctx context.Context) error {
	if _, err := gsteer.NewServiceClient(g.conn).GsteerTransportSet(ctx, &gsteer.GsteerTransportSet{TxSwIfIndex: ^interface_types.InterfaceIndex(0), RxSwIfIndex: ^interface_types.InterfaceIndex(0)}); err != nil {
		return fmt.Errorf("gsteer transport: %w", err)
	}
	memifs := false
	for k := range g.ipsIdx {
		if !g.hasIPS[k] {
			continue
		}
		var err error
		if g.ipsMemif[k] {
			memifs = true
			_, err = memif.NewServiceClient(g.conn).MemifDelete(ctx, &memif.MemifDelete{SwIfIndex: g.ipsIdx[k]})
		} else {
			_, err = tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.ipsIdx[k]})
		}
		if err != nil {
			return fmt.Errorf("ips interface: %w", err)
		}
		g.hasIPS[k], g.ipsMemif[k] = false, false
	}
	if memifs {
		if _, err := memif.NewServiceClient(g.conn).MemifSocketFilenameAddDelV2(ctx, &memif.MemifSocketFilenameAddDelV2{SocketID: ipsMemifSock}); err != nil {
			return fmt.Errorf("memif socket: %w", err)
		}
	}
	return nil
}

// SteerStatus is gsteer's live state (ADR-0035).
type SteerStatus struct {
	// Transport is the agent's TAP pair, set as gsteer's transport.
	Transport  bool
	Healthy    bool
	FailClosed bool
	TimeoutMs  uint32
	// Interfaces maps steered interfaces to their mode.
	Interfaces map[string]SteerMode
	Counters   SteerCounters
}

// SteerCounters are gsteer's counters since VPP started (gsteer.h foreach_gsteer_counter).
type SteerCounters struct {
	Sent              uint64 `json:"sent" jsonschema:"description=Copies sent to Suricata"`
	Parked            uint64 `json:"parked" jsonschema:"description=Originals held for Suricata's verdict (inline)"`
	Released          uint64 `json:"released" jsonschema:"description=Originals forwarded when Suricata passed their copy"`
	Dropped           uint64 `json:"dropped" jsonschema:"description=Originals dropped: Suricata did not pass the copy (its verdict)"`
	ReleasedUnhealthy uint64 `json:"released_unhealthy" jsonschema:"description=Originals forwarded on timeout while Suricata was down (fail-open)"`
	DroppedUnhealthy  uint64 `json:"dropped_unhealthy" jsonschema:"description=Packets dropped while Suricata was down (fail-closed)"`
	BypassUnhealthy   uint64 `json:"bypass_unhealthy" jsonschema:"description=Packets forwarded uninspected while Suricata was down (fail-open)"`
	Overflow          uint64 `json:"overflow" jsonschema:"description=Packets not parked because parking was full"`
	Duplicate         uint64 `json:"duplicate" jsonschema:"description=Identical packets already parked, forwarded"`
	GSO               uint64 `json:"gso" jsonschema:"description=GSO super-frames forwarded uninspected"`
	CopyFail          uint64 `json:"copy_fail" jsonschema:"description=No buffer for the copy"`
	EchoUnmatched     uint64 `json:"echo_unmatched" jsonschema:"description=Echoes without a parked original (copy mode)"`
	Heartbeats        uint64 `json:"heartbeats" jsonschema:"description=Heartbeats returned by Suricata"`
}

// SteerStatus reads gsteer's state; nil without the plugin.
func (g *GoVPP) SteerStatus(ctx context.Context) (*SteerStatus, error) {
	c := gsteer.NewServiceClient(g.conn)
	r, err := c.GsteerStateGet(ctx, &gsteer.GsteerStateGet{})
	if isUnknownMsg(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("gsteer_state_get: %w", err)
	}
	st := NewState()
	if err := g.dumpSteer(ctx, st); err != nil {
		return nil, err
	}
	return &SteerStatus{Transport: st.IPS.Enabled, Healthy: r.Healthy, FailClosed: r.FailClosed, TimeoutMs: r.TimeoutMs, Interfaces: st.IPS.Steer,
		Counters: SteerCounters{Sent: r.Sent, Parked: r.Parked, Released: r.Released, Dropped: r.Dropped, ReleasedUnhealthy: r.ReleasedUnhealthy,
			DroppedUnhealthy: r.DroppedUnhealthy, BypassUnhealthy: r.BypassUnhealthy, Overflow: r.Overflow, Duplicate: r.Duplicate, GSO: r.Gso,
			CopyFail: r.CopyFail, EchoUnmatched: r.EchoUnmatched, Heartbeats: r.Heartbeats}}, nil
}

// ipsFail is gsteer's failure behaviour: Suricata down, and gsteer overloaded.
type ipsFail struct{ closed, busyOpen bool }

// dumpIPSPolicy reads gdpi's per-rule inspection policies (ADR-0038).
func (g *GoVPP) dumpIPSPolicy(ctx context.Context, st *State) error {
	ps, err := dumpOptional(func() ([]*gdpi.GdpiIpsPolicyV2Details, error) {
		s, err := gdpi.NewServiceClient(g.conn).GdpiIpsPolicyV2Dump(ctx, &gdpi.GdpiIpsPolicyV2Dump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("gdpi_ips_policy_v2_dump: %w", err)
	}
	g.mu.Lock()
	tagOf := make(map[uint32]string, len(g.acls))
	for t, i := range g.acls {
		tagOf[i] = t
	}
	g.mu.Unlock()
	for _, p := range ps {
		n := g.Name(uint32(p.SwIfIndex))
		if n == "" {
			continue
		}
		tag := tagOf[p.ACLIndex]
		if tag == "" {
			tag = fmt.Sprintf("(foreign acl %d)", p.ACLIndex)
		}
		pol := IPSPolicy{ACL: tag}
		for _, e := range p.Entries {
			pol.Modes = append(pol.Modes, e.Mode)
			pol.Profiles = append(pol.Profiles, e.Profile)
		}
		st.IPSPolicy[AppPolicyKey{Interface: n, Output: p.IsOutput}] = pol
	}
	return nil
}

// dumpSteer reads gsteer's transport and steered interfaces; without the plugin it sets NoSteer.
func (g *GoVPP) dumpSteer(ctx context.Context, st *State) error {
	c := gsteer.NewServiceClient(g.conn)
	s, err := c.GsteerStateGet(ctx, &gsteer.GsteerStateGet{})
	if isUnknownMsg(err) {
		st.NoSteer = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gsteer_state_get: %w", err)
	}
	// The TAP pair (send on one, echoes on the other), or one memif for both (ADR-0099). The
	// memif pair of an agent before ADR-0099 is neither: it is replaced.
	tapPair := g.hasIPS[0] && g.hasIPS[1] && !g.ipsMemif[0] && !g.ipsMemif[1] && s.TxSwIfIndex == g.ipsIdx[0] && s.RxSwIfIndex == g.ipsIdx[1]
	oneMemif := g.hasIPS[0] && g.ipsMemif[0] && !g.hasIPS[1] && s.TxSwIfIndex == g.ipsIdx[0] && s.RxSwIfIndex == g.ipsIdx[0]
	st.IPS.Enabled = tapPair || oneMemif
	st.IPS.Memif = oneMemif
	st.IPS.FailClosed = st.IPS.Enabled && s.FailClosed
	st.IPS.BusyFailOpen = st.IPS.Enabled && s.BusyFailOpen
	is, err := c.GsteerInterfaceDump(ctx, &gsteer.GsteerInterfaceDump{})
	if err != nil {
		return fmt.Errorf("gsteer_interface_dump: %w", err)
	}
	ds, err := collect(is.Recv)
	if err != nil {
		return fmt.Errorf("gsteer_interface_dump: %w", err)
	}
	for _, d := range ds {
		if n := g.Name(uint32(d.SwIfIndex)); n != "" && d.Mode != gsteer.GSTEER_API_MODE_OFF {
			st.IPS.Steer[n] = SteerMode(d.Mode)
		}
	}
	return nil
}

// dumpIDS reads the IDS TAP and the interfaces mirrored into it.
func (g *GoVPP) dumpIDS(ctx context.Context, st *State) error {
	st.IDS.Enabled, st.IDS.NoGSO = g.hasIDS, g.hasIDS && !g.idsGSO
	if !g.hasIDS {
		return nil
	}
	s, err := span.NewServiceClient(g.conn).SwInterfaceSpanDump(ctx, &span.SwInterfaceSpanDump{})
	if err != nil {
		return err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return fmt.Errorf("sw_interface_span_dump: %w", err)
	}
	for _, d := range ds {
		if n := g.Name(uint32(d.SwIfIndexFrom)); n != "" && d.SwIfIndexTo == g.idsIdx && d.State != span.SPAN_STATE_API_DISABLED {
			st.IDS.Mirror[n] = true
		}
	}
	return nil
}

// dumpZeek reads the Zeek TAP and the interfaces mirrored into it.
func (g *GoVPP) dumpZeek(ctx context.Context, st *State) error {
	st.Zeek.Enabled, st.Zeek.NoGSO = g.hasZeek, g.hasZeek && !g.zeekGSO
	if !g.hasZeek {
		return nil
	}
	s, err := span.NewServiceClient(g.conn).SwInterfaceSpanDump(ctx, &span.SwInterfaceSpanDump{})
	if err != nil {
		return err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return fmt.Errorf("sw_interface_span_dump: %w", err)
	}
	for _, d := range ds {
		if n := g.Name(uint32(d.SwIfIndexFrom)); n != "" && d.SwIfIndexTo == g.zeekIdx && d.State != span.SPAN_STATE_API_DISABLED {
			st.Zeek.Mirror[n] = true
		}
	}
	return nil
}

// isUnknownMsg reports whether VPP does not know a message, i.e. its plugin is not loaded.
func isUnknownMsg(err error) bool {
	var u *adapter.UnknownMsgError
	return errors.As(err, &u)
}

// dumpWireGuard reads WireGuard interfaces (by sw_if_index) and the peers of owned ones into
// st.WGPeers. A VPP without the wireguard plugin has none.
func (g *GoVPP) dumpWireGuard(ctx context.Context, st *State) (map[interface_types.InterfaceIndex]*wg.WireguardInterface, error) {
	out := map[interface_types.InterfaceIndex]*wg.WireguardInterface{}
	wc := wg.NewServiceClient(g.conn)
	ifs, err := dumpOptional(func() ([]*wg.WireguardInterfaceDetails, error) {
		s, err := wc.WireguardInterfaceDump(ctx, &wg.WireguardInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("wireguard_interface_dump: %w", err)
	}
	for _, d := range ifs {
		w := d.Interface
		out[w.SwIfIndex] = &w
	}
	if len(out) == 0 {
		g.wgPeers = map[string]uint32{}
		return out, nil
	}
	peers, err := dumpOptional(func() ([]*wg.WireguardPeersV2Details, error) {
		s, err := wc.WireguardPeersV2Dump(ctx, &wg.WireguardPeersV2Dump{PeerIndex: noInterface})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("wireguard_peers_dump: %w", err)
	}
	idx := map[string]uint32{}
	for _, d := range peers {
		p := d.Peer
		name, owned := g.names[p.SwIfIndex]
		if !owned {
			continue
		}
		peer := WGPeer{Interface: name, PublicKey: base64.StdEncoding.EncodeToString(p.PublicKey), Keepalive: p.PersistentKeepalive}
		if ep := fromAddress(p.Endpoint); ep.IsValid() && !ep.IsUnspecified() {
			peer.Endpoint = netip.AddrPortFrom(ep, p.Port)
		}
		for _, a := range p.AllowedIps {
			peer.Allowed = append(peer.Allowed, fromPrefix(a).Masked())
		}
		sortPrefixes(peer.Allowed)
		if p.PresharedKeySet {
			peer.PSKID = pskFingerprint(p.PresharedKey)
		}
		st.WGPeers[peer.Key()] = peer
		idx[peer.Key()] = p.PeerIndex
	}
	g.wgPeers = idx
	return out, nil
}

func (g *GoVPP) addWGPeer(ctx context.Context, p WGPeer) error {
	sw, err := g.idx(p.Interface)
	if err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(p.PublicKey)
	if err != nil || len(pub) != 32 {
		return fmt.Errorf("wireguard peer %s: bad public key", p.PublicKey)
	}
	peer := wg.WireguardPeerV2{PublicKey: pub, PersistentKeepalive: p.Keepalive, SwIfIndex: sw, Endpoint: toAddress(netip.IPv4Unspecified())}
	if p.Endpoint.IsValid() {
		peer.Endpoint, peer.Port = toAddress(p.Endpoint.Addr()), p.Endpoint.Port()
	}
	if len(p.PSK) == 32 {
		peer.PresharedKey, peer.PresharedKeySet = p.PSK, true
	} else {
		peer.PresharedKey = make([]byte, 32)
	}
	for _, a := range p.Allowed {
		peer.AllowedIps = append(peer.AllowedIps, toPrefix(a))
	}
	r, err := wg.NewServiceClient(g.conn).WireguardPeerAddV2(ctx, &wg.WireguardPeerAddV2{Peer: peer})
	if err != nil {
		return fmt.Errorf("wireguard peer %s on %s: %w", p.PublicKey, p.Interface, err)
	}
	if g.wgPeers == nil {
		g.wgPeers = map[string]uint32{}
	}
	g.wgPeers[p.Key()] = r.PeerIndex
	return nil
}

var urpfModes = map[string]urpf.UrpfMode{"": urpf.URPF_API_MODE_OFF, "loose": urpf.URPF_API_MODE_LOOSE, "strict": urpf.URPF_API_MODE_STRICT}

// setURPF sets reverse-path filtering on an interface's input for IPv4 and IPv6 (FW-06).
func (g *GoVPP) setURPF(ctx context.Context, name, mode string) error {
	sw, err := g.idx(name)
	if err != nil {
		return err
	}
	m, ok := urpfModes[mode]
	if !ok {
		return fmt.Errorf("urpf: unknown mode %q", mode)
	}
	for _, af := range []ip_types.AddressFamily{ip_types.ADDRESS_IP4, ip_types.ADDRESS_IP6} {
		_, err := urpf.NewServiceClient(g.conn).UrpfUpdateV2(ctx, &urpf.UrpfUpdateV2{IsInput: true, Mode: m, Af: af, SwIfIndex: sw, TableID: noInterface})
		if isUnknownMsg(err) {
			return fmt.Errorf("urpf on %s: VPP has no urpf plugin (startup.conf plugins)", name)
		}
		if err != nil {
			return fmt.Errorf("urpf %s on %s: %w", mode, name, err)
		}
	}
	return nil
}

// dumpURPF reads the IPv4 input mode of owned interfaces (both families are set together).
func (g *GoVPP) dumpURPF(ctx context.Context, st *State) error {
	ds, err := dumpOptional(func() ([]*urpf.UrpfInterfaceDetails, error) {
		s, err := urpf.NewServiceClient(g.conn).UrpfInterfaceDump(ctx, &urpf.UrpfInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("urpf_interface_dump: %w", err)
	}
	for _, d := range ds {
		name, owned := g.names[d.SwIfIndex]
		if !owned || !d.IsInput || d.Af != ip_types.ADDRESS_IP4 {
			continue
		}
		for mode, m := range urpfModes {
			if m == d.Mode && mode != "" {
				st.URPF[name] = mode
			}
		}
	}
	return nil
}

// coppPolicer names the control-plane policer (FW-06, ADR-0041).
const coppPolicer = TagPrefix + "copp"

// setCoPP replaces the punt policer: traffic the data plane hands to the host stack (linux-cp)
// is limited to rate packets per second, burst of one second; 0 removes the limit.
func (g *GoVPP) setCoPP(ctx context.Context, rate uint32) error {
	pc := policer.NewServiceClient(g.conn)
	// Unbinding resets the punt policer whatever index is given.
	for _, v6 := range []bool{false, true} {
		if _, err := pc.IPPuntPolice(ctx, &policer.IPPuntPolice{IsAdd: false, IsIP6: v6}); isUnknownMsg(err) {
			return fmt.Errorf("control-plane policing: VPP has no policer plugin (startup.conf plugins)")
		}
	}
	_, _ = pc.PolicerAddDel(ctx, &policer.PolicerAddDel{IsAdd: false, Name: coppPolicer})
	if rate == 0 {
		return nil
	}
	r, err := pc.PolicerAddDel(ctx, &policer.PolicerAddDel{IsAdd: true, Name: coppPolicer, Cir: rate, Cb: uint64(rate),
		RateType: policer_types.SSE2_QOS_RATE_API_PPS, Type: policer_types.SSE2_QOS_POLICER_TYPE_API_1R2C,
		ConformAction: policer_types.Sse2QosAction{Type: policer_types.SSE2_QOS_ACTION_API_TRANSMIT},
		ExceedAction:  policer_types.Sse2QosAction{Type: policer_types.SSE2_QOS_ACTION_API_DROP},
		ViolateAction: policer_types.Sse2QosAction{Type: policer_types.SSE2_QOS_ACTION_API_DROP}})
	if err != nil {
		return fmt.Errorf("control-plane policer: %w", err)
	}
	for _, v6 := range []bool{false, true} {
		if _, err := pc.IPPuntPolice(ctx, &policer.IPPuntPolice{PolicerIndex: r.PolicerIndex, IsAdd: true, IsIP6: v6}); err != nil {
			return fmt.Errorf("control-plane policer binding: %w", err)
		}
	}
	return nil
}

// dumpCoPP reads the control-plane policer's rate (it is bound whenever it exists).
func (g *GoVPP) dumpCoPP(ctx context.Context, st *State) error {
	ds, err := dumpOptional(func() ([]*policer.PolicerDetails, error) {
		s, err := policer.NewServiceClient(g.conn).PolicerDump(ctx, &policer.PolicerDump{MatchNameValid: true, MatchName: coppPolicer})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return fmt.Errorf("policer_dump: %w", err)
	}
	for _, d := range ds {
		if d.Name == coppPolicer {
			st.CoPP = d.Cir
		}
	}
	return nil
}

func hasKey[K comparable, V any](m map[K]V, k K) bool { _, ok := m[k]; return ok }

// ipsecTunnels is what dumpIPsec reads: ipsec interfaces (point-to-multipoint or not) and
// ipip tunnels left by agents before ADR-0077.
type ipsecTunnels struct {
	itfs map[interface_types.InterfaceIndex]bool // sw_if_index → point-to-multipoint
	ipip map[interface_types.InterfaceIndex]*ipip.IpipTunnel
}

// dumpIPsec reads ipsec interfaces, legacy ipip tunnels and legacy IKEv2 profiles (ADR-0077:
// the diff deletes the last two).
func (g *GoVPP) dumpIPsec(ctx context.Context, st *State) (ipsecTunnels, error) {
	out := ipsecTunnels{itfs: map[interface_types.InterfaceIndex]bool{}, ipip: map[interface_types.InterfaceIndex]*ipip.IpipTunnel{}}
	itfs, err := dumpOptional(func() ([]*ipsec.IpsecItfDetails, error) {
		s, err := ipsec.NewServiceClient(g.conn).IpsecItfDump(ctx, &ipsec.IpsecItfDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return out, fmt.Errorf("ipsec_itf_dump: %w", err)
	}
	for _, d := range itfs {
		out.itfs[d.Itf.SwIfIndex] = d.Itf.Mode == tunnel_types.TUNNEL_API_MODE_MP
	}
	tuns, err := dumpOptional(func() ([]*ipip.IpipTunnelDetails, error) {
		s, err := ipip.NewServiceClient(g.conn).IpipTunnelDump(ctx, &ipip.IpipTunnelDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return out, fmt.Errorf("ipip_tunnel_dump: %w", err)
	}
	for _, d := range tuns {
		t := d.Tunnel
		out.ipip[t.SwIfIndex] = &t
	}
	profiles, err := dumpOptional(func() ([]*ikev2.Ikev2ProfileDetails, error) {
		s, err := ikev2.NewServiceClient(g.conn).Ikev2ProfileDump(ctx, &ikev2.Ikev2ProfileDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return out, fmt.Errorf("ikev2_profile_dump: %w", err)
	}
	for _, d := range profiles {
		if conn, ok := ikeConnOf(d.Profile.Name); ok {
			st.IKE[conn] = IKEProfile{Conn: conn, Name: d.Profile.Name}
		}
	}
	return out, nil
}

// VPNStatus is the live state of the WireGuard peers (ADR-0040). IPsec state comes from
// strongSwan (ADR-0077).
type VPNStatus struct {
	WireGuard []WGPeerStatus
}

// WGPeerStatus is one WireGuard peer: Established while its last handshake is recent;
// Endpoint as VPP knows it.
type WGPeerStatus struct {
	Interface, PublicKey string
	Established          bool
	Endpoint             netip.AddrPort
	// HandshakeAge is the time since the last handshake; -1 never or unknown (a VPP without
	// patch 0006).
	HandshakeAge time.Duration
}

// wgSessionLifetime is WireGuard's REJECT_AFTER_TIME: a session older than this is unusable,
// and a live peer re-handshakes before it (every 2 minutes while it sends).
const wgSessionLifetime = 180 * time.Second

// VPNStatus reads the WireGuard peers of the owned tunnels.
func (g *GoVPP) VPNStatus(ctx context.Context) (*VPNStatus, error) {
	out := &VPNStatus{}
	g.mu.Lock()
	names := maps.Clone(g.names)
	g.mu.Unlock()
	peers, err := dumpOptional(func() ([]*wg.WireguardPeersV2Details, error) {
		s, err := wg.NewServiceClient(g.conn).WireguardPeersV2Dump(ctx, &wg.WireguardPeersV2Dump{PeerIndex: noInterface})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("wireguard_peers_dump: %w", err)
	}
	// VPP sets the established flag at the first handshake and never clears it (WireGuard has
	// no disconnect), so a peer gone for hours still has it. Patch 0006 reports the handshake
	// age: established means a handshake within the session lifetime, as wg(8) users read it.
	activity, err := dumpOptional(func() ([]*wg.WireguardPeersActivityDetails, error) {
		s, err := wg.NewServiceClient(g.conn).WireguardPeersActivityDump(ctx, &wg.WireguardPeersActivityDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	})
	if err != nil {
		return nil, fmt.Errorf("wireguard_peers_activity_dump: %w", err)
	}
	age := map[uint32]float64{}
	for _, a := range activity {
		age[a.PeerIndex] = a.HandshakeAge
	}
	for _, d := range peers {
		p := d.Peer
		name, owned := names[p.SwIfIndex]
		if !owned {
			continue
		}
		s := WGPeerStatus{Interface: name, PublicKey: base64.StdEncoding.EncodeToString(p.PublicKey),
			Established: p.Flags&wg.WIREGUARD_PEER_ESTABLISHED != 0, HandshakeAge: -1}
		if a, ok := age[p.PeerIndex]; ok {
			if a >= 0 {
				s.HandshakeAge = time.Duration(a * float64(time.Second))
			}
			s.Established = s.Established && a >= 0 && s.HandshakeAge < wgSessionLifetime
		}
		if ep := fromAddress(p.Endpoint); ep.IsValid() && !ep.IsUnspecified() {
			s.Endpoint = netip.AddrPortFrom(ep, p.Port)
		}
		out.WireGuard = append(out.WireGuard, s)
	}
	return out, nil
}

// dumpMSS reads TCP MSS clamping per interface (IPv4 MSS where both directions are clamped).
func (g *GoVPP) dumpMSS(ctx context.Context) (map[interface_types.InterfaceIndex]uint16, error) {
	out := map[interface_types.InterfaceIndex]uint16{}
	err := paged(func(c uint32) (func() (*mss_clamp.MssClampDetails, *mss_clamp.MssClampGetReply, error), error) {
		s, err := mss_clamp.NewServiceClient(g.conn).MssClampGet(ctx, &mss_clamp.MssClampGet{Cursor: c, SwIfIndex: interface_types.InterfaceIndex(noInterface)})
		if err != nil {
			return nil, err
		}
		return s.Recv, nil
	}, func(r *mss_clamp.MssClampGetReply) uint32 { return r.Cursor }, func(d *mss_clamp.MssClampDetails) {
		if d.IPv4Direction == mss_clamp.MSS_CLAMP_DIR_RX|mss_clamp.MSS_CLAMP_DIR_TX {
			out[d.SwIfIndex] = d.IPv4Mss
		}
	})
	if isUnknownMsg(err) {
		return map[interface_types.InterfaceIndex]uint16{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("mss_clamp_get: %w", err)
	}
	return out, nil
}

// captureMu serialises packet captures: VPP has one pcap trace.
var captureMu sync.Mutex

// ErrCaptureBusy is returned while another capture runs.
var ErrCaptureBusy = errors.New("another capture is running")

// cli runs a VPP debug CLI command and returns its output; output that reports an error fails.
func (g *GoVPP) cli(ctx context.Context, cmd string) (string, error) {
	r, err := vlib.NewServiceClient(g.conn).CliInband(ctx, &vlib.CliInband{Cmd: cmd})
	if err != nil {
		return "", fmt.Errorf("%s: %w", cmd, err)
	}
	if out := strings.ToLower(r.Reply); strings.Contains(out, "unknown input") || strings.Contains(out, "parse error") {
		return r.Reply, fmt.Errorf("%s: %s", cmd, strings.TrimSpace(r.Reply))
	}
	return r.Reply, nil
}

// Capture records packets received and sent on an owned interface into a pcap file under /tmp,
// optionally only those from or to host, for up to dur or max packets (DIAG-01). It returns the
// file's contents and removes it.
func (g *GoVPP) Capture(ctx context.Context, iface string, host netip.Addr, maxPackets int, dur time.Duration) ([]byte, error) {
	if !captureMu.TryLock() {
		return nil, ErrCaptureBusy
	}
	defer captureMu.Unlock()
	sw, err := g.idx(iface)
	if err != nil {
		return nil, fmt.Errorf("unknown data-plane interface %q", iface)
	}
	ds, err := interfaces.NewServiceClient(g.conn).SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: sw})
	if err != nil {
		return nil, err
	}
	all, err := collect(ds.Recv)
	if err != nil || len(all) == 0 {
		return nil, fmt.Errorf("interface %s: %v", iface, err)
	}
	vppName := all[0].InterfaceName
	file := fmt.Sprintf("gencore-capture-%d.pcap", time.Now().UnixNano())
	path := filepath.Join("/tmp", file)
	defer os.Remove(path)
	filter := ""
	if host.IsValid() {
		fam := "ip4"
		if host.Is6() {
			fam = "ip6"
		}
		for _, side := range []string{"src", "dst"} {
			if _, err := g.cli(ctx, fmt.Sprintf("classify filter pcap mask l3 %s %s match l3 %s %s %s", fam, side, fam, side, host)); err != nil {
				_, _ = g.cli(context.Background(), "classify filter pcap del")
				return nil, err
			}
		}
		defer func() { _, _ = g.cli(context.Background(), "classify filter pcap del") }()
		filter = " filter"
	}
	if _, err := g.cli(ctx, fmt.Sprintf("pcap trace rx tx max %d intfc %s file %s%s", maxPackets, vppName, file, filter)); err != nil {
		return nil, err
	}
	select {
	case <-time.After(dur):
	case <-ctx.Done():
	}
	if _, err := g.cli(context.Background(), "pcap trace off"); err != nil {
		// With no packet captured VPP stops the capture and then reports "No packets
		// captured..." as an error (VNET_API_ERROR_NO_SUCH_ENTRY, which the API reply turns into
		// -1 without the text), and writes no file. A quiet interface is an empty capture, not a
		// failure (lab, 2026-12-25: a 3 s capture on an idle WAN answered 400).
		st, serr := g.cli(context.Background(), "pcap trace status")
		if _, ferr := os.Stat(path); serr == nil && strings.Contains(st, "disabled") && errors.Is(ferr, fs.ErrNotExist) {
			return emptyPcap(), nil
		}
		return nil, err
	}
	return os.ReadFile(path)
}

// emptyPcap is a pcap file without packets: the global header VPP writes (microsecond
// timestamps, snap length 65536, Ethernet: as vppinfra's pcap_write).
func emptyPcap() []byte {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 1<<16)
	binary.LittleEndian.PutUint32(h[20:], 1)
	return h
}

// Alert-driven blocking (ADR-0054). Each call stops VPP's workers briefly (the gdpi handlers
// are not mp-safe): the caller rate-limits.

// FlowBlock blocks the flow with this 5-tuple (either direction) in gdpi if its IPS profile is
// in mask. It returns whether gdpi tracks the flow, whether it is now blocked and its profile
// (NoProfile for none).
func (g *GoVPP) FlowBlock(ctx context.Context, proto uint8, src, dst netip.Addr, sport, dport uint16, mask uint64) (found, blocked bool, profile uint8, err error) {
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return false, false, NoProfile, fmt.Errorf("flow block: %s and %s are of different families", src, dst)
	}
	r, err := gdpi.NewServiceClient(g.conn).GdpiFlowBlock(ctx, &gdpi.GdpiFlowBlock{Src: toAddress(src), Dst: toAddress(dst), SrcPort: sport, DstPort: dport, Proto: proto, ProfileMask: mask})
	if err != nil {
		return false, false, NoProfile, fmt.Errorf("gdpi_flow_block: %w", err)
	}
	return r.Found, r.Blocked, r.Profile, nil
}

// AddrBlock adds or removes a blocked address (IPv4 or IPv6, ADR-0098) in gdpi.
func (g *GoVPP) AddrBlock(ctx context.Context, a netip.Addr, add bool) error {
	a = a.Unmap()
	if _, err := gdpi.NewServiceClient(g.conn).GdpiAddrBlock(ctx, &gdpi.GdpiAddrBlock{Addr: toAddress(a), IsAdd: add}); err != nil {
		return fmt.Errorf("gdpi_addr_block %s: %w", a, err)
	}
	return nil
}

// AddrBlocks lists the addresses gdpi blocks.
func (g *GoVPP) AddrBlocks(ctx context.Context) ([]netip.Addr, error) {
	s, err := gdpi.NewServiceClient(g.conn).GdpiAddrBlockDump(ctx, &gdpi.GdpiAddrBlockDump{})
	if err != nil {
		return nil, fmt.Errorf("gdpi_addr_block_dump: %w", err)
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, fmt.Errorf("gdpi_addr_block_dump: %w", err)
	}
	out := make([]netip.Addr, 0, len(ds))
	for _, d := range ds {
		out = append(out, fromAddress(d.Addr))
	}
	return out, nil
}

// OwnAddresses are the IPv4 addresses of VPP's interfaces, configured or learned by DHCP or
// PPPoE: alert-driven blocking never blocks them.
func (g *GoVPP) OwnAddresses(ctx context.Context) ([]netip.Addr, error) {
	g.mu.RLock()
	idx := slices.Collect(maps.Keys(g.names))
	g.mu.RUnlock()
	ipc := ip.NewServiceClient(g.conn)
	var out []netip.Addr
	for _, sw := range idx {
		as, err := ipc.IPAddressDump(ctx, &ip.IPAddressDump{SwIfIndex: sw})
		if err != nil {
			return nil, err
		}
		addrs, err := collect(as.Recv)
		if err != nil {
			return nil, fmt.Errorf("ip_address_dump: %w", err)
		}
		for _, a := range addrs {
			out = append(out, fromPrefix(ip_types.Prefix(a.Prefix)).Addr())
		}
	}
	return out, nil
}

// dumpDenyLog reads gfw's deny logging back (ADR-0056); without the gfw plugin it sets NoGFW.
func (g *GoVPP) dumpDenyLog(ctx context.Context, st *State) error {
	c := gfw.NewServiceClient(g.conn)
	s, err := c.GfwDenyLogGet(ctx, &gfw.GfwDenyLogGet{})
	if isUnknownMsg(err) {
		st.NoGFW = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gfw_deny_log_get: %w", err)
	}
	st.DenyLog.Enabled = s.Enable
	ps, err := func() ([]*gfw.GfwDenyLogInterfaceDetails, error) {
		s, err := c.GfwDenyLogInterfaceDump(ctx, &gfw.GfwDenyLogInterfaceDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gfw_deny_log_interface_dump: %w", err)
	}
	g.mu.Lock()
	tagOf := make(map[uint32]string, len(g.acls))
	for t, i := range g.acls {
		tagOf[i] = t
	}
	g.mu.Unlock()
	for _, p := range ps {
		n := g.Name(uint32(p.SwIfIndex))
		if n == "" {
			continue
		}
		tag := tagOf[p.ACLIndex]
		if tag == "" {
			tag = fmt.Sprintf("(foreign acl %d)", p.ACLIndex)
		}
		st.DenyLog.Points[AppPolicyKey{Interface: n, Output: p.IsOutput}] = DenyLogPoint{ACL: tag, Entries: slices.Clone(p.Entries)}
	}
	return nil
}

// dumpGfwV2 reads gfw v2 back (ADR-0130); a gfw without v2 messages sets NoGfwV2.
func (g *GoVPP) dumpGfwV2(ctx context.Context, st *State) error {
	c := gfw.NewServiceClient(g.conn)
	r, err := c.GfwV2Get(ctx, &gfw.GfwV2Get{})
	if isUnknownMsg(err) {
		st.NoGfwV2 = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gfw_v2_get: %w", err)
	}
	if !r.SfdpReady {
		st.NoGfwV2 = true // gfw has v2, but sfdp_services_plugin.so is not loaded
	}
	st.GfwV2.Mode, st.GfwV2.Timeouts, st.GfwV2.ALGOff = r.Mode, [3]uint32{r.Established, r.TCPEstablished, r.Security}, r.AlgOff
	zs, err := func() ([]*gfw.GfwV2InterfaceDetails, error) {
		s, err := c.GfwV2InterfaceDump(ctx, &gfw.GfwV2InterfaceDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gfw_v2_interface_dump: %w", err)
	}
	for _, z := range zs {
		n := g.Name(uint32(z.SwIfIndex))
		if g.hasTLS && z.SwIfIndex == g.tlsIdx {
			n = TLSHostIf // the TLS proxy's TAP (ADR-0181 addendum 2026-12-31)
		}
		if n != "" {
			st.GfwV2.Zones[n] = z.Zone
			if z.AfterNat {
				st.GfwV2.AfterNAT[n] = true
			}
		}
	}
	ps, err := func() ([]*gfw.GfwV2PairDetails, error) {
		s, err := c.GfwV2PairDump(ctx, &gfw.GfwV2PairDump{})
		if err != nil {
			return nil, err
		}
		return collect(s.Recv)
	}()
	if err != nil {
		return fmt.Errorf("gfw_v2_pair_dump: %w", err)
	}
	g.mu.Lock()
	tagOf := make(map[uint32]string, len(g.acls))
	for t, i := range g.acls {
		tagOf[i] = t
	}
	g.mu.Unlock()
	for _, p := range ps {
		pair := GfwV2Pair{DefaultAllow: p.DefaultAllow, LogDefault: p.LogDefault}
		if len(p.Logged) > 0 {
			pair.Logged = slices.Clone(p.Logged)
		}
		if p.ACLIndex != ^uint32(0) {
			if pair.ACL = tagOf[p.ACLIndex]; pair.ACL == "" {
				pair.ACL = fmt.Sprintf("(foreign acl %d)", p.ACLIndex)
			}
		}
		st.GfwV2.Pairs[GfwV2PairKey{p.SrcZone, p.DstZone}] = pair
	}
	fs, err := g.GfwV2Flood(ctx)
	if err != nil {
		return err
	}
	for _, f := range fs {
		st.GfwV2.Flood[f.Zone] = f.GfwV2Flood
	}
	return nil
}

// GfwV2FloodState is a zone's flood protection and its state (ADR-0134); [0] SYN, [1] UDP,
// [2] ICMP.
type GfwV2FloodState struct {
	Zone uint8
	GfwV2Flood
	Rate               [3]uint32 // new connections per second now
	Alarming           [3]bool   // the rate passed the alarm threshold in the last 10 s
	RedDrops, MaxDrops [3]uint64
	SourceDrops        uint64
}

// GfwV2Flood reads the zones with flood protection.
func (g *GoVPP) GfwV2Flood(ctx context.Context) ([]GfwV2FloodState, error) {
	s, err := gfw.NewServiceClient(g.conn).GfwV2FloodDump(ctx, &gfw.GfwV2FloodDump{})
	if err != nil {
		return nil, fmt.Errorf("gfw_v2_flood_dump: %w", err)
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, fmt.Errorf("gfw_v2_flood_dump: %w", err)
	}
	out := make([]GfwV2FloodState, 0, len(ds))
	for _, d := range ds {
		f := GfwV2FloodState{Zone: d.Zone, SourceDrops: d.SourceDrops}
		f.MaxPerSource = d.MaxSessionsPerSource
		copy(f.Alarm[:], d.AlarmRate)
		copy(f.Activate[:], d.Activate)
		copy(f.Maximum[:], d.Maximum)
		copy(f.Rate[:], d.Rate)
		copy(f.Alarming[:], d.Alarm)
		copy(f.RedDrops[:], d.RedDrops)
		copy(f.MaxDrops[:], d.MaxDrops)
		out = append(out, f)
	}
	return out, nil
}

// GfwV2Stats is gfw v2's mode and counters (ADR-0130), summed over the workers.
type GfwV2Stats struct {
	Available                                 bool   // gfw has v2 and SFDP is loaded
	MaxSessions                               uint32 // SFDP session table size
	Mode                                      uint8
	Judged, AllowRule, AllowDefault, DenyRule uint64
	DenyDefault, ToSelf, NoDstZone, Rejudged  uint64
	// Passed to stage 1 unjudged (SFDP's slow paths): ICMP errors, fragments, other protocols
	// (ICMPv6 neighbour discovery among them), and a full session table.
	UnjudgedICMPError, UnjudgedFragment, UnjudgedOther, UnjudgedOverflow uint64
	// ALGs (ADR-0138): data connections announced, allowed as announced, and announcements
	// refused (another address than the control connection's).
	ALGExpected, ALGAllowed, ALGRefused uint64
	// Enforcing (ADR-0139): TCP connections refused for not starting with a SYN, and packets
	// without a session judged one by one, and of those denied.
	DenyState, SPJudged, SPDenied uint64
	// Session sync (AGT-11): imported, imported again, refused, imported over a session this
	// node had denied as out of state (the export came after the connection's packets), and
	// taken over by traffic.
	Imported, ImportRefreshed, ImportFailed, ImportTookOver, Adopted uint64
}

// GfwV2Denied is a connection gfw v2 denied, or in shadow mode would have denied.
type GfwV2Denied struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
	SrcZone, DstZone uint8
	ByRule           bool // a rule's entry, else the zone default
	ACLIndex, Entry  uint32
	At               time.Time
}

// GfwV2Session is a live connection gfw v2 judged (ADR-0130).
type GfwV2Session struct {
	Index            uint32
	SessionID        uint64 // SFDP's; with Index, names the session for GfwV2SessionClose
	State            uint8  // SFDP: 0 embryonic, 1 established, 2 time-wait
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
	SrcZone, DstZone uint8
	Verdict          uint8 // 1 allow (rule), 2 allow (default), 3 deny (rule), 4 deny (default)
	ACLIndex, Entry  uint32
	JudgedAt         time.Time
}

// GfwV2Sessions lists up to max live sessions gfw v2 judged, in pages of 1000.
func (g *GoVPP) GfwV2Sessions(ctx context.Context, max int) ([]GfwV2Session, error) {
	var out []GfwV2Session
	for start := uint32(0); len(out) < max; {
		page, next, err := g.GfwV2SessionPage(ctx, start, min(1000, max-len(out)), time.Time{})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if next == 0 {
			break
		}
		start = next
	}
	return out, nil
}

// GfwV2SessionPage lists up to max (at most 1000) live sessions gfw v2 judged, from SFDP's
// session index start on, judged at or after since (zero: any). next is the index to continue
// from, 0 once the table's end is reached (AGT-11, ADR-0180: the HA sync's paced refresh and its
// new connections).
func (g *GoVPP) GfwV2SessionPage(ctx context.Context, start uint32, max int, since time.Time) (out []GfwV2Session, next uint32, err error) {
	max = min(max, 1000)
	req := &gfw.GfwV2SessionDump{Start: start, Max: uint32(max)}
	if !since.IsZero() {
		req.Since = float64(since.UnixNano()) / 1e9
	}
	s, err := gfw.NewServiceClient(g.conn).GfwV2SessionDump(ctx, req)
	if err != nil {
		return nil, 0, fmt.Errorf("gfw_v2_session_dump: %w", err)
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, 0, fmt.Errorf("gfw_v2_session_dump: %w", err)
	}
	for _, d := range ds {
		sec, frac := math.Modf(d.JudgedAt)
		out = append(out, GfwV2Session{Index: d.Index, SessionID: d.SessionID, State: d.State, Src: fromAddress(d.Src), Dst: fromAddress(d.Dst), SrcPort: d.Sport, DstPort: d.Dport,
			Proto: d.Proto, SrcZone: d.SrcZone, DstZone: d.DstZone, Verdict: d.Verdict, ACLIndex: d.ACLIndex, Entry: d.RuleIndex,
			JudgedAt: time.Unix(int64(sec), int64(frac*1e9))})
	}
	if len(ds) == max && max > 0 {
		next = ds[len(ds)-1].Index + 1
	}
	return out, next, nil
}

// ErrSessionGone: the session to close has ended (or its index names another one now).
var ErrSessionGone = errors.New("the connection has ended")

// GfwV2SessionClose ends one live connection gfw v2 tracks (FW-05): the session at index, if it
// still has sessionID.
func (g *GoVPP) GfwV2SessionClose(ctx context.Context, index uint32, sessionID uint64) error {
	_, err := gfw.NewServiceClient(g.conn).GfwV2SessionClose(ctx, &gfw.GfwV2SessionClose{Index: index, SessionID: sessionID})
	if errors.Is(err, api.VPPApiError(api.NO_SUCH_ENTRY)) {
		return ErrSessionGone
	}
	if err != nil {
		return fmt.Errorf("gfw_v2_session_close: %w", err)
	}
	return nil
}

// GfwV2Import is a connection to import into gfw v2 (AGT-11): its opener's zone index.
type GfwV2Import struct {
	Zone     uint8
	Proto    uint8
	Src, Dst netip.Addr
	SrcPort  uint16
	DstPort  uint16
}

// GfwV2Import imports connections the HA peer exported, in batches; it returns how many were
// new, already there (refreshed), and refused.
func (g *GoVPP) GfwV2Import(ctx context.Context, in []GfwV2Import) (imported, refreshed, refused int, err error) {
	c := gfw.NewServiceClient(g.conn)
	for start := 0; start < len(in); start += 1000 {
		batch := in[start:min(start+1000, len(in))]
		req := &gfw.GfwV2Import{Count: uint32(len(batch)), Entries: make([]gfw.GfwV2ImportEntry, len(batch))}
		for k, x := range batch {
			req.Entries[k] = gfw.GfwV2ImportEntry{Zone: x.Zone, Proto: x.Proto, Src: toAddress(x.Src), Dst: toAddress(x.Dst), Sport: x.SrcPort, Dport: x.DstPort}
		}
		r, err := c.GfwV2Import(ctx, req)
		if err != nil {
			return imported, refreshed, refused, fmt.Errorf("gfw_v2_import: %w", err)
		}
		imported, refreshed, refused = imported+int(r.Imported), refreshed+int(r.Refreshed), refused+int(r.Refused)
	}
	return imported, refreshed, refused, nil
}

// GfwV2Stats reads gfw v2's counters; Available is false without v2.
func (g *GoVPP) GfwV2Stats(ctx context.Context) (GfwV2Stats, error) {
	r, err := gfw.NewServiceClient(g.conn).GfwV2Get(ctx, &gfw.GfwV2Get{})
	if isUnknownMsg(err) {
		return GfwV2Stats{}, nil
	}
	if err != nil {
		return GfwV2Stats{}, fmt.Errorf("gfw_v2_get: %w", err)
	}
	return GfwV2Stats{Available: r.SfdpReady, MaxSessions: r.MaxSessions, Mode: r.Mode, Judged: r.Judged, AllowRule: r.AllowRule, AllowDefault: r.AllowDefault, DenyRule: r.DenyRule,
		DenyDefault: r.DenyDefault, ToSelf: r.ToSelf, NoDstZone: r.NoDstZone, Rejudged: r.Rejudged,
		UnjudgedICMPError: r.UnjudgedICMPError, UnjudgedFragment: r.UnjudgedFragment, UnjudgedOther: r.UnjudgedOther, UnjudgedOverflow: r.UnjudgedOverflow,
		ALGExpected: r.AlgExpected, ALGAllowed: r.AlgAllowed, ALGRefused: r.AlgRefused,
		DenyState: r.DenyState, SPJudged: r.SpJudged, SPDenied: r.SpDenied,
		Imported: r.Imported, ImportRefreshed: r.ImportRefreshed, ImportFailed: r.ImportFailed, ImportTookOver: r.ImportTookOver, Adopted: r.Adopted}, nil
}

// GfwCounters reads gfw v2's counters as the Prometheus exporter labels them (TEL-01).
func (g *GoVPP) GfwCounters(ctx context.Context) (vppmetrics.GfwCounters, error) {
	s, err := g.GfwV2Stats(ctx)
	if err != nil {
		return vppmetrics.GfwCounters{}, err
	}
	mode := "off"
	switch s.Mode {
	case GfwV2Shadow:
		mode = "shadow"
	case GfwV2Enforce:
		mode = "enforce"
	}
	return vppmetrics.GfwCounters{Available: s.Available, Mode: mode, MaxSessions: s.MaxSessions,
		Judged: s.Judged, Rejudged: s.Rejudged, SingleJudged: s.SPJudged, SingleDenied: s.SPDenied,
		Verdicts: map[string]uint64{"allow_rule": s.AllowRule, "allow_default": s.AllowDefault, "deny_rule": s.DenyRule,
			"deny_default": s.DenyDefault, "deny_state": s.DenyState, "to_self": s.ToSelf, "no_dst_zone": s.NoDstZone},
		Unjudged: map[string]uint64{"icmp_error": s.UnjudgedICMPError, "fragment": s.UnjudgedFragment, "other": s.UnjudgedOther,
			"overflow": s.UnjudgedOverflow},
		ALG:  map[string]uint64{"expected": s.ALGExpected, "allowed": s.ALGAllowed, "refused": s.ALGRefused},
		Sync: map[string]uint64{"imported": s.Imported, "refreshed": s.ImportRefreshed, "failed": s.ImportFailed, "took_over": s.ImportTookOver, "adopted": s.Adopted},
	}, nil
}

// GfwV2Denied lists the latest denied (or would-be denied) connections, oldest first per
// worker.
func (g *GoVPP) GfwV2Denied(ctx context.Context) ([]GfwV2Denied, error) {
	s, err := gfw.NewServiceClient(g.conn).GfwV2DeniedDump(ctx, &gfw.GfwV2DeniedDump{})
	if err != nil {
		return nil, fmt.Errorf("gfw_v2_denied_dump: %w", err)
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, fmt.Errorf("gfw_v2_denied_dump: %w", err)
	}
	out := make([]GfwV2Denied, 0, len(ds))
	for _, d := range ds {
		sec, frac := math.Modf(d.At)
		out = append(out, GfwV2Denied{Src: fromAddress(d.Src), Dst: fromAddress(d.Dst), SrcPort: d.Sport, DstPort: d.Dport, Proto: d.Proto,
			SrcZone: d.SrcZone, DstZone: d.DstZone, ByRule: d.Verdict == 3, ACLIndex: d.ACLIndex, Entry: d.RuleIndex,
			At: time.Unix(int64(sec), int64(frac*1e9))})
	}
	return out, nil
}

// DenyLogStats is gfw's deny-log state and counters (ADR-0056), summed over the workers.
type DenyLogStats struct {
	Available        bool   `json:"available" jsonschema:"description=VPP has the gfw plugin"`
	Enabled          bool   `json:"enabled"`
	ExportReady      bool   `json:"export_ready" jsonschema:"description=An IPFIX exporter is configured"`
	RecordsPerSecond uint32 `json:"records_per_second"`
	DedupeMs         uint32 `json:"dedupe_ms"`
	ACLDrops         uint64 `json:"acl_drops" jsonschema:"description=Packets dropped by an ACL deny"`
	Logged           uint64 `json:"logged" jsonschema:"description=Records sent"`
	Deduplicated     uint64 `json:"deduplicated" jsonschema:"description=Drops of an attempt already recorded"`
	RateLimited      uint64 `json:"rate_limited" jsonschema:"description=Records over the record budget"`
	NotLogged        uint64 `json:"not_logged" jsonschema:"description=Drops by entries not marked for logging, or on interfaces that log nothing"`
	InspectSkipped   uint64 `json:"inspect_skipped" jsonschema:"description=Drops over the inspection budget"`
	Unexported       uint64 `json:"unexported" jsonschema:"description=Records not sent: no IPFIX exporter"`
}

// DenyLogStats reads gfw's counters; Available is false without the plugin.
func (g *GoVPP) DenyLogStats(ctx context.Context) (DenyLogStats, error) {
	r, err := gfw.NewServiceClient(g.conn).GfwDenyLogGet(ctx, &gfw.GfwDenyLogGet{})
	if isUnknownMsg(err) {
		return DenyLogStats{}, nil
	}
	if err != nil {
		return DenyLogStats{}, fmt.Errorf("gfw_deny_log_get: %w", err)
	}
	return DenyLogStats{Available: true, Enabled: r.Enable, ExportReady: r.ExportReady, RecordsPerSecond: r.RecordsPerSecond, DedupeMs: r.DedupeMs,
		ACLDrops: r.ACLDrops, Logged: r.Logged, Deduplicated: r.Deduplicated, RateLimited: r.RateLimited, NotLogged: r.NotLogged + r.NoPolicy,
		InspectSkipped: r.InspectSkipped, Unexported: r.Unexported}, nil
}

// ErrNoCut: VPP's gdpi has no gdpi_addr_cut (older than ADR-0169).
var ErrNoCut = errors.New("gdpi cannot cut a device's flows (older than ADR-0169)")

// cutAddr ends the flows of a device whose access ended, except those with keep, or removes
// its cut (ADR-0169).
func (g *GoVPP) cutAddr(ctx context.Context, a netip.Addr, on bool, keep []netip.Addr) error {
	if len(keep) > 255 {
		keep = keep[:255]
	}
	m := &gdpi.GdpiAddrCut{Addr: toAddress(a.Unmap()), IsAdd: on}
	for _, k := range keep {
		m.Keep = append(m.Keep, toAddress(k.Unmap()))
	}
	m.NKeep = uint8(len(m.Keep))
	_, err := gdpi.NewServiceClient(g.conn).GdpiAddrCut(ctx, m)
	if isUnknownMsg(err) {
		return ErrNoCut
	}
	return err
}

// dumpACLTimeouts reads the ACL plugin's session timeouts (ADR-0177); a plugin without the
// timeout API (VPP without patch 0020) sets NoACLTimeouts.
func (g *GoVPP) dumpACLTimeouts(ctx context.Context, st *State) error {
	r, err := acl.NewServiceClient(g.conn).ACLPluginSessionTimeoutsGet(ctx, &acl.ACLPluginSessionTimeoutsGet{})
	if isUnknownMsg(err) {
		st.NoACLTimeouts = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("acl_plugin_session_timeouts_get: %w", err)
	}
	st.ACLTimeouts = [3]uint32{r.UDPIdle, r.TCPIdle, r.TCPTransient}
	return nil
}

// addTLSTap creates the TLS inspection proxy's TAP (ADR-0181 §3): its host end gc-tls, with the
// proxy's address, in the dataplane netns; VPP's end in the main table, so replies reach the
// clients by the main table's routes.
func (g *GoVPP) addTLSTap(ctx context.Context) error {
	if g.hasTLS {
		return nil
	}
	h, h6 := TLSHostAddr, TLSHostAddr6
	r, err := tapv2.NewServiceClient(g.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: tlsTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 1024, RxRingSz: 1024, HostNamespaceSet: true, HostNamespace: g.Netns, HostIfNameSet: true, HostIfName: TLSHostIf,
		HostIP4PrefixSet: true, HostIP4Prefix: ip_types.IP4AddressWithPrefix{Address: h.Addr().As4(), Len: uint8(h.Bits())},
		HostIP6PrefixSet: true, HostIP6Prefix: ip_types.IP6AddressWithPrefix{Address: h6.Addr().As16(), Len: uint8(h6.Bits())}, Tag: TLSTag})
	if err != nil {
		return fmt.Errorf("tls tap: %w", err)
	}
	g.tlsIdx, g.hasTLS = r.SwIfIndex, true
	ic := interfaces.NewServiceClient(g.conn)
	for _, a := range []netip.Prefix{TLSVPPAddr, TLSVPPAddr6} {
		if _, err := ic.SwInterfaceAddDelAddress(ctx, &interfaces.SwInterfaceAddDelAddress{SwIfIndex: r.SwIfIndex, IsAdd: true,
			Prefix: ip_types.AddressWithPrefix(toPrefix(a))}); err != nil {
			return err
		}
	}
	// No router advertisements into the namespace: its kernel would take VPP's end of the TAP
	// as a default router, and the proxy's own connections would follow it back into VPP.
	if _, err := ip6_nd.NewServiceClient(g.conn).SwInterfaceIP6ndRaConfig(ctx, &ip6_nd.SwInterfaceIP6ndRaConfig{SwIfIndex: r.SwIfIndex, Suppress: 1}); err != nil {
		return fmt.Errorf("tls tap: router advertisements: %w", err)
	}
	_, err = ic.SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: r.SwIfIndex, Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP})
	return err
}

func (g *GoVPP) delTLSTap(ctx context.Context) error {
	if !g.hasTLS {
		return nil
	}
	if _, err := tapv2.NewServiceClient(g.conn).TapDeleteV2(ctx, &tapv2.TapDeleteV2{SwIfIndex: g.tlsIdx}); err != nil {
		return err
	}
	g.hasTLS = false
	return nil
}
