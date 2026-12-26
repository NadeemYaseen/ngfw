package vpprender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/vrrp"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// VRRPKey identifies a virtual router: VPP keys it by interface, VR ID and address family.
type VRRPKey struct {
	Interface string
	VRID      uint8
	IPv6      bool
}

// VRRPTrack is a tracked interface and the priority taken off while it is down.
type VRRPTrack struct {
	Interface string
	Decrement uint8
}

// VRRP is one virtual router (DP-09, ADR-0122). Accept mode is always on: the master owns its
// virtual addresses as interface addresses.
type VRRP struct {
	VRRPKey
	Priority uint8
	// IntervalCS is the advertisement interval in centiseconds (VPP's unit).
	IntervalCS uint16
	Preempt    bool
	// Addrs are the virtual addresses (sorted); Peers the unicast peers (sorted; none:
	// multicast); Track the tracked interfaces (by name).
	Addrs []netip.Addr
	Peers []netip.Addr
	Track []VRRPTrack
	// Readback only: the state and the priority after tracking.
	State    string
	Adjusted uint8
}

func (v VRRP) equal(o VRRP) bool {
	return v.VRRPKey == o.VRRPKey && v.Priority == o.Priority && v.IntervalCS == o.IntervalCS && v.Preempt == o.Preempt &&
		slices.Equal(v.Addrs, o.Addrs) && slices.Equal(v.Peers, o.Peers) && slices.Equal(v.Track, o.Track)
}

// running reports whether the running VR c may stay as it is for the wanted v. A master keeps
// running when only preempt differs: preempt is a backup's setting, and VPP can change it only
// by restarting the VR (vrrp_vr_update stops it too), which would hand its addresses away. That
// is how the preempt hold (ADR-0147) begins and ends on an active node without a blip.
func (v VRRP) running(c VRRP) bool {
	if v.equal(c) {
		return true
	}
	c.Preempt = v.Preempt
	return c.State == VRRPMaster && v.equal(c)
}

func (v VRRP) clone() VRRP {
	v.Addrs, v.Peers, v.Track = slices.Clone(v.Addrs), slices.Clone(v.Peers), slices.Clone(v.Track)
	return v
}

// VRRP states as reported.
const (
	VRRPInit     = "init"
	VRRPBackup   = "backup"
	VRRPMaster   = "master"
	VRRPIntfDown = "interface-down"
)

// compileVRRP turns ha.vrrp into virtual routers at this node's priority (ADR-0122 §1).
//
// hold is the preempt hold (ADR-0147): a node that has just started does not take its groups
// back from a peer until it has the peer's connections, so the VRs run without preempt.
func compileVRRP(cfg *appconfig.Config, st *State, hold bool) {
	h := cfg.HA
	if h.Mode != "active-passive" {
		return
	}
	for _, g := range h.VRRP {
		if _, ok := st.Interfaces[g.Interface]; !ok || g.VRID < 1 || g.VRID > 255 {
			continue
		}
		v := VRRP{VRRPKey: VRRPKey{Interface: g.Interface, VRID: uint8(g.VRID)},
			Priority: uint8(g.RunPriority(h.Role)), Preempt: g.PreemptOn() && !hold}
		ms := g.AdvertisementMS
		if ms == 0 {
			ms = appconfig.VRRPDefaultAdvertMS
		}
		v.IntervalCS = uint16(ms / 10)
		for _, s := range g.VIPs {
			if p, err := netip.ParsePrefix(s); err == nil {
				v.Addrs = append(v.Addrs, p.Addr())
				v.IPv6 = p.Addr().Is6()
			}
		}
		for _, s := range g.Peers {
			if a, err := netip.ParseAddr(s); err == nil {
				v.Peers = append(v.Peers, a)
			}
		}
		for _, t := range g.Track {
			if _, ok := st.Interfaces[t.Interface]; !ok {
				continue
			}
			d := t.Decrement
			if d == 0 {
				d = appconfig.VRRPDefaultDecrement
			}
			v.Track = append(v.Track, VRRPTrack{Interface: t.Interface, Decrement: uint8(d)})
		}
		if len(v.Addrs) == 0 {
			continue
		}
		slices.SortFunc(v.Addrs, netip.Addr.Compare)
		slices.SortFunc(v.Peers, netip.Addr.Compare)
		slices.SortFunc(v.Track, func(a, b VRRPTrack) int { return strings.Compare(a.Interface, b.Interface) })
		if st.VRRP == nil {
			st.VRRP = map[VRRPKey]VRRP{}
		}
		st.VRRP[v.VRRPKey] = v
	}
}

// lowerVRRP drops the virtual routers when VPP has no vrrp plugin; it reports whether it did.
func lowerVRRP(want *State, noVRRP bool) bool {
	if !noVRRP || len(want.VRRP) == 0 {
		return false
	}
	want.VRRP = nil
	return true
}

// vrrpVIP4 is the first IPv4 virtual address of the groups on iface (lowest VR ID).
func vrrpVIP4(st *State, iface string) (netip.Addr, bool) {
	for _, k := range vrrpKeys(st.VRRP) {
		if k.Interface == iface && !k.IPv6 && len(st.VRRP[k].Addrs) > 0 {
			return st.VRRP[k].Addrs[0], true
		}
	}
	return netip.Addr{}, false
}

// vrrpKeys are m's keys by interface, VR ID, then family.
func vrrpKeys(m map[VRRPKey]VRRP) []VRRPKey {
	out := make([]VRRPKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b VRRPKey) int {
		if c := strings.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}
		if a.VRID != b.VRID {
			return int(a.VRID) - int(b.VRID)
		}
		if a.IPv6 == b.IPv6 {
			return 0
		}
		if a.IPv6 {
			return 1
		}
		return -1
	})
	return out
}

func vrrpTracks(v VRRP) []string {
	var out []string
	for _, t := range v.Track {
		out = append(out, t.Interface)
	}
	return out
}

// diffVRRPDel removes virtual routers that go, change, or sit on (or track) an interface that
// goes or is recreated: before addresses and interfaces are removed. VPP's update stops and
// restarts a VR anyway, and peers can only be set on a stopped one, so a change is a delete
// and an add.
func diffVRRPDel(cur, want *State, gone func(string) bool, recreate map[string]bool, add func(Op)) {
	for _, k := range vrrpKeys(cur.VRRP) {
		c := cur.VRRP[k]
		w, ok := want.VRRP[k]
		touched := gone(k.Interface) || recreate[k.Interface]
		for _, t := range vrrpTracks(c) {
			touched = touched || gone(t) || recreate[t]
		}
		if !ok || !w.running(c) || touched {
			add(Op{Kind: OpDelVRRP, VRRP: c})
		}
	}
}

// diffVRRPAdd adds the virtual routers that are missing, once interfaces have their addresses.
func diffVRRPAdd(cur, want *State, recreate map[string]bool, add func(Op)) {
	for _, k := range vrrpKeys(want.VRRP) {
		w := want.VRRP[k]
		c, ok := cur.VRRP[k]
		touched := recreate[k.Interface]
		for _, t := range vrrpTracks(w) {
			touched = touched || recreate[t]
		}
		if !ok || !w.running(c) || touched {
			add(Op{Kind: OpAddVRRP, VRRP: w})
		}
	}
}

func vrrpAddr(a netip.Addr) ip_types.Address {
	if a.Is4() {
		return ip_types.Address{Af: ip_types.ADDRESS_IP4, Un: ip_types.AddressUnionIP4(ip_types.IP4Address(a.As4()))}
	}
	return ip_types.Address{Af: ip_types.ADDRESS_IP6, Un: ip_types.AddressUnionIP6(ip_types.IP6Address(a.As16()))}
}

func fromVRRPAddr(a ip_types.Address) netip.Addr {
	if a.Af == ip_types.ADDRESS_IP6 {
		return netip.AddrFrom16(a.Un.GetIP6())
	}
	return netip.AddrFrom4(a.Un.GetIP4())
}

func (g *GoVPP) vrrpKey(v VRRP) (vrrp.VrrpVrKey, error) {
	sw, err := g.idx(v.Interface)
	if err != nil {
		return vrrp.VrrpVrKey{}, err
	}
	k := vrrp.VrrpVrKey{SwIfIndex: sw, VrID: v.VRID}
	if v.IPv6 {
		k.IsIPv6 = 1
	}
	return k, nil
}

// addVRRP creates a VR, sets its unicast peers and tracked interfaces, and starts it.
func (g *GoVPP) addVRRP(ctx context.Context, v VRRP) error {
	key, err := g.vrrpKey(v)
	if err != nil {
		return err
	}
	c := vrrp.NewServiceClient(g.conn)
	flags := vrrp.VRRP_API_VR_ACCEPT
	if v.Preempt {
		flags |= vrrp.VRRP_API_VR_PREEMPT
	}
	if len(v.Peers) > 0 {
		flags |= vrrp.VRRP_API_VR_UNICAST
	}
	if v.IPv6 {
		flags |= vrrp.VRRP_API_VR_IPV6
	}
	req := &vrrp.VrrpVrAddDel{IsAdd: 1, SwIfIndex: key.SwIfIndex, VrID: v.VRID, Priority: v.Priority, Interval: v.IntervalCS, Flags: flags}
	for _, a := range v.Addrs {
		req.Addrs = append(req.Addrs, vrrpAddr(a))
	}
	req.NAddrs = uint8(len(req.Addrs))
	if _, err := c.VrrpVrAddDel(ctx, req); err != nil {
		if isUnknownMsg(err) {
			return errors.New("HA: VPP has no vrrp plugin (startup.conf plugins)")
		}
		return fmt.Errorf("vrrp_vr_add_del %s vr %d: %w", v.Interface, v.VRID, err)
	}
	if len(v.Peers) > 0 {
		pr := &vrrp.VrrpVrSetPeers{SwIfIndex: key.SwIfIndex, VrID: v.VRID, IsIPv6: key.IsIPv6}
		for _, a := range v.Peers {
			pr.Addrs = append(pr.Addrs, vrrpAddr(a))
		}
		pr.NAddrs = uint8(len(pr.Addrs))
		if _, err := c.VrrpVrSetPeers(ctx, pr); err != nil {
			return fmt.Errorf("vrrp_vr_set_peers %s vr %d: %w", v.Interface, v.VRID, err)
		}
	}
	if len(v.Track) > 0 {
		tr := &vrrp.VrrpVrTrackIfAddDel{SwIfIndex: key.SwIfIndex, IsIPv6: key.IsIPv6, VrID: v.VRID, IsAdd: 1}
		for _, t := range v.Track {
			sw, err := g.idx(t.Interface)
			if err != nil {
				return err
			}
			tr.Ifs = append(tr.Ifs, vrrp.VrrpVrTrackIf{SwIfIndex: sw, Priority: t.Decrement})
		}
		tr.NIfs = uint8(len(tr.Ifs))
		if _, err := c.VrrpVrTrackIfAddDel(ctx, tr); err != nil {
			return fmt.Errorf("vrrp_vr_track_if_add_del %s vr %d: %w", v.Interface, v.VRID, err)
		}
	}
	if _, err := c.VrrpVrStartStop(ctx, &vrrp.VrrpVrStartStop{SwIfIndex: key.SwIfIndex, VrID: v.VRID, IsIPv6: key.IsIPv6, IsStart: 1}); err != nil {
		return fmt.Errorf("vrrp_vr_start_stop %s vr %d: %w", v.Interface, v.VRID, err)
	}
	return nil
}

// delVRRP stops and deletes a VR; a master gives its virtual addresses back as it stops.
func (g *GoVPP) delVRRP(ctx context.Context, v VRRP) error {
	key, err := g.vrrpKey(v)
	if err != nil {
		return err
	}
	c := vrrp.NewServiceClient(g.conn)
	if _, err := c.VrrpVrStartStop(ctx, &vrrp.VrrpVrStartStop{SwIfIndex: key.SwIfIndex, VrID: v.VRID, IsIPv6: key.IsIPv6}); err != nil {
		return fmt.Errorf("vrrp_vr_start_stop %s vr %d: %w", v.Interface, v.VRID, err)
	}
	flags := vrrp.VrrpVrFlags(0)
	if v.IPv6 {
		flags = vrrp.VRRP_API_VR_IPV6
	}
	// VPP checks priority and interval on a delete too: send the VR as it is.
	req := &vrrp.VrrpVrAddDel{SwIfIndex: key.SwIfIndex, VrID: v.VRID, Priority: max(v.Priority, 1), Interval: max(v.IntervalCS, 1), Flags: flags}
	for _, a := range v.Addrs {
		req.Addrs = append(req.Addrs, vrrpAddr(a))
	}
	req.NAddrs = uint8(len(req.Addrs))
	if _, err := c.VrrpVrAddDel(ctx, req); err != nil {
		return fmt.Errorf("vrrp_vr_add_del %s vr %d: %w", v.Interface, v.VRID, err)
	}
	return nil
}

var vrrpStates = map[vrrp.VrrpVrState]string{
	vrrp.VRRP_API_VR_STATE_INIT: VRRPInit, vrrp.VRRP_API_VR_STATE_BACKUP: VRRPBackup,
	vrrp.VRRP_API_VR_STATE_MASTER: VRRPMaster, vrrp.VRRP_API_VR_STATE_INTF_DOWN: VRRPIntfDown,
}

// dumpVRRP reads the virtual routers into st (NoVRRP without the plugin) and takes their
// virtual addresses out of the interfaces' addresses: the master holds them, VRRP owns them.
func (g *GoVPP) dumpVRRP(ctx context.Context, st *State) error {
	c := vrrp.NewServiceClient(g.conn)
	s, err := c.VrrpVrDump(ctx, &vrrp.VrrpVrDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	var ds []*vrrp.VrrpVrDetails
	for err == nil {
		var d *vrrp.VrrpVrDetails
		if d, err = s.Recv(); d != nil {
			ds = append(ds, d)
		}
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if isUnknownMsg(err) {
		st.NoVRRP = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("vrrp_vr_dump: %w", err)
	}
	for _, d := range ds {
		name := g.Name(uint32(d.Config.SwIfIndex))
		if name == "" {
			continue // not ours
		}
		v := VRRP{VRRPKey: VRRPKey{Interface: name, VRID: d.Config.VrID, IPv6: d.Config.Flags&vrrp.VRRP_API_VR_IPV6 != 0},
			Priority: d.Config.Priority, IntervalCS: d.Config.Interval, Preempt: d.Config.Flags&vrrp.VRRP_API_VR_PREEMPT != 0,
			State: vrrpStates[d.Runtime.State], Adjusted: d.Runtime.Tracking.Priority}
		for _, a := range d.Addrs {
			v.Addrs = append(v.Addrs, fromVRRPAddr(a))
		}
		key := vrrp.VrrpVrKey{SwIfIndex: d.Config.SwIfIndex, VrID: v.VRID}
		if v.IPv6 {
			key.IsIPv6 = 1
		}
		if d.Config.Flags&vrrp.VRRP_API_VR_UNICAST != 0 {
			ps, err := c.VrrpVrPeerDump(ctx, &vrrp.VrrpVrPeerDump{SwIfIndex: key.SwIfIndex, IsIPv6: key.IsIPv6, VrID: v.VRID})
			for err == nil {
				var p *vrrp.VrrpVrPeerDetails
				if p, err = ps.Recv(); p != nil {
					for _, a := range p.PeerAddrs {
						v.Peers = append(v.Peers, fromVRRPAddr(a))
					}
				}
			}
			if !errors.Is(err, io.EOF) {
				return fmt.Errorf("vrrp_vr_peer_dump: %w", err)
			}
		}
		ts, err := c.VrrpVrTrackIfDump(ctx, &vrrp.VrrpVrTrackIfDump{SwIfIndex: key.SwIfIndex, IsIPv6: key.IsIPv6, VrID: v.VRID})
		for err == nil {
			var t *vrrp.VrrpVrTrackIfDetails
			if t, err = ts.Recv(); t != nil {
				for _, tr := range t.Ifs {
					v.Track = append(v.Track, VRRPTrack{Interface: g.Name(uint32(tr.SwIfIndex)), Decrement: tr.Priority})
				}
			}
		}
		if !errors.Is(err, io.EOF) {
			return fmt.Errorf("vrrp_vr_track_if_dump: %w", err)
		}
		slices.SortFunc(v.Addrs, netip.Addr.Compare)
		slices.SortFunc(v.Peers, netip.Addr.Compare)
		slices.SortFunc(v.Track, func(a, b VRRPTrack) int { return strings.Compare(a.Interface, b.Interface) })
		if st.VRRP == nil {
			st.VRRP = map[VRRPKey]VRRP{}
		}
		st.VRRP[v.VRRPKey] = v
		if i, ok := st.Interfaces[name]; ok {
			i.Addresses = slices.DeleteFunc(i.Addresses, func(p netip.Prefix) bool { return slices.Contains(v.Addrs, p.Addr()) })
			st.Interfaces[name] = i
		}
	}
	return nil
}

// VRRPStatus is a virtual router as it runs now (ADR-0122 §2).
type VRRPStatus struct {
	Interface string   `json:"interface"`
	VRID      int      `json:"vrid"`
	IPv6      bool     `json:"ipv6"`
	State     string   `json:"state" jsonschema:"enum=init,enum=backup,enum=master,enum=interface-down"`
	Priority  int      `json:"priority"`
	Adjusted  int      `json:"adjusted_priority" jsonschema:"description=After tracked interfaces"`
	Addresses []string `json:"addresses"`
	Peers     []string `json:"peers,omitempty"`
	Tracked   []string `json:"tracked,omitempty"`
}

// VRRPStatus reads the virtual routers.
func (g *GoVPP) VRRPStatus(ctx context.Context) ([]VRRPStatus, error) {
	st := NewState()
	if err := g.dumpVRRP(ctx, st); err != nil {
		return nil, err
	}
	out := []VRRPStatus{}
	for _, k := range vrrpKeys(st.VRRP) {
		v := st.VRRP[k]
		s := VRRPStatus{Interface: v.Interface, VRID: int(v.VRID), IPv6: v.IPv6, State: v.State, Priority: int(v.Priority), Adjusted: int(v.Adjusted)}
		for _, a := range v.Addrs {
			s.Addresses = append(s.Addresses, a.String())
		}
		for _, a := range v.Peers {
			s.Peers = append(s.Peers, a.String())
		}
		s.Tracked = vrrpTracks(v)
		out = append(out, s)
	}
	return out, nil
}
