package vpprender

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// OpKind is one kind of data-plane change.
type OpKind string

// Operation kinds, listed in the order Diff emits them (ADR-0026 §1).
const (
	OpDelRoute          OpKind = "del-route"
	OpDelFlowprobe      OpKind = "del-flowprobe"
	OpDelAppPolicy      OpKind = "del-app-policy"
	OpDelAppRule        OpKind = "del-app-rule"
	OpDelDPI            OpKind = "del-dpi"
	OpDelMirror         OpKind = "del-mirror"
	OpDelIDS            OpKind = "del-ids"
	OpDelZeekMirror     OpKind = "del-zeek-mirror"
	OpDelZeek           OpKind = "del-zeek"
	OpDelIPS            OpKind = "del-ips"
	OpDelExport         OpKind = "del-export"
	OpDelTLSTap         OpKind = "del-tls-tap"
	OpDelNAT            OpKind = "del-nat"
	OpDelDHCPRelay      OpKind = "del-dhcp-relay"
	OpDelDHCPRelayItf   OpKind = "del-dhcp-relay-interface"
	OpDelLCP            OpKind = "del-lcp"
	OpDelAddress        OpKind = "del-address"
	OpDelInterface      OpKind = "del-interface"
	OpAddTable          OpKind = "add-table"
	OpSetACL            OpKind = "set-acl"
	OpAddInterface      OpKind = "add-interface"
	OpBindACL           OpKind = "bind-acl"
	OpSetInterface      OpKind = "set-interface"
	OpAddLCP            OpKind = "add-lcp"
	OpAddAddress        OpKind = "add-address"
	OpEnableNAT         OpKind = "enable-nat"
	OpNATLogging        OpKind = "nat-logging"
	OpNATForward        OpKind = "nat-forwarding"
	OpNATTimeouts       OpKind = "nat-timeouts"
	OpNATSessionLimit   OpKind = "nat-session-limit"
	OpEnableDet44       OpKind = "enable-det44"
	OpDet44Timeouts     OpKind = "det44-timeouts"
	OpEnableNAT64       OpKind = "enable-nat64"
	OpSetURPF           OpKind = "set-urpf"
	OpSetCoPP           OpKind = "set-copp"
	OpSetACLTimeouts    OpKind = "set-acl-timeouts"
	OpSetLLDP           OpKind = "set-lldp"
	OpSetLLDPPort       OpKind = "set-lldp-port"
	OpAddVRRP           OpKind = "add-vrrp"
	OpDelVRRP           OpKind = "del-vrrp"
	OpUnnumbered        OpKind = "set-unnumbered"
	OpClearUnnumbered   OpKind = "clear-unnumbered"
	OpSetIPv6           OpKind = "set-ipv6-client"
	OpSetMSS            OpKind = "set-mss-clamp"
	OpDelIKE            OpKind = "del-ike-profile"
	OpAddWGPeer         OpKind = "add-wg-peer"
	OpDelWGPeer         OpKind = "del-wg-peer"
	OpAddNAT            OpKind = "add-nat"
	OpAddDHCPRelay      OpKind = "add-dhcp-relay"
	OpAddDHCPRelayItf   OpKind = "add-dhcp-relay-interface"
	OpAddExport         OpKind = "add-export"
	OpAddTLSTap         OpKind = "add-tls-tap"
	OpFlowParams        OpKind = "flow-params"
	OpAddFlowprobe      OpKind = "add-flowprobe"
	OpAddDPI            OpKind = "add-dpi"
	OpSetAppRule        OpKind = "set-app-rule"
	OpSetAppPolicy      OpKind = "set-app-policy"
	OpAddIDS            OpKind = "add-ids"
	OpAddMirror         OpKind = "add-mirror"
	OpAddZeek           OpKind = "add-zeek"
	OpAddZeekMirror     OpKind = "add-zeek-mirror"
	OpAddIPS            OpKind = "add-ips"
	OpSetSteer          OpKind = "set-steer"
	OpSetIPSFail        OpKind = "set-ips-fail"
	OpSetIPSPolicy      OpKind = "set-ips-policy"
	OpDelIPSPolicy      OpKind = "del-ips-policy"
	OpSetQoSClass       OpKind = "set-qos-class"
	OpDelQoSClass       OpKind = "del-qos-class"
	OpSetQoSACL         OpKind = "set-qos-acl"
	OpDelQoSACL         OpKind = "del-qos-acl"
	OpSetQoSPoint       OpKind = "set-qos-point"
	OpDelQoSPoint       OpKind = "del-qos-point"
	OpSetQoSUsers       OpKind = "set-qos-users"
	OpSetQueues         OpKind = "set-queues"
	OpSetWANLinks       OpKind = "set-wan-links"
	OpSetWANRoutes      OpKind = "set-wan-routes"
	OpSetNPT            OpKind = "set-npt66"
	OpDelNPT            OpKind = "del-npt66"
	OpSetShaper         OpKind = "set-shaper"
	OpCaptureOn         OpKind = "capture-enable"
	OpLoadURLDB         OpKind = "load-url-db"
	OpLoadCustomApps    OpKind = "load-custom-apps"
	OpSetIPSBypass      OpKind = "set-ips-bypass"
	OpSetCaptureProfile OpKind = "set-capture-profile"
	OpDelCaptureProfile OpKind = "del-capture-profile"
	OpDelShaper         OpKind = "del-shaper"
	OpSetDenyLog        OpKind = "set-deny-log"
	OpDelDenyLog        OpKind = "del-deny-log"
	OpDenyLogOn         OpKind = "deny-log-enable"
	OpSetGfwV2          OpKind = "set-gfw-v2"
	OpSetV2Zone         OpKind = "set-gfw-v2-zone"
	OpSetV2Pair         OpKind = "set-gfw-v2-pair"
	OpDelV2Pair         OpKind = "del-gfw-v2-pair"
	OpSetV2Flood        OpKind = "set-gfw-v2-flood"
	OpAddRoute          OpKind = "add-route"
	OpDelACL            OpKind = "del-acl"
	OpDelTable          OpKind = "del-table"
	OpAddPPPoECP        OpKind = "add-pppoe-control"
	OpDelPPPoECP        OpKind = "del-pppoe-control"
	OpAddPPPoESrvCP     OpKind = "add-pppoe-server-control"
	OpDelPPPoESrvCP     OpKind = "del-pppoe-server-control"
	OpSetPPPoESrvCP     OpKind = "set-pppoe-server-interfaces"
	OpSetPunt           OpKind = "set-punt-redirect"
	// OpCutAddr ends the live flows of a device whose network access ended (ADR-0169), and
	// OpUncutAddr lets them pass again once it is allowed (an invalid Cut: every device). The
	// renderer issues them after a reconcile, not Diff: it does not read cuts back from VPP.
	OpCutAddr   OpKind = "cut-address"
	OpUncutAddr OpKind = "uncut-address"
)

// Op is one change. Interface holds the full desired (or, for deletes, observed) interface.
type Op struct {
	Kind OpKind
	// NATTimeouts is the target of OpNATTimeouts.
	NATTimeouts NATTimeouts
	Table       uint32
	Interface   Interface
	Address     netip.Prefix
	Route       Route
	// ACL is the tag of OpSetACL/OpDelACL; Rules the content of OpSetACL.
	ACL   string
	Rules []ACLRule
	// NAT is the object of OpAddNAT/OpDelNAT.
	NAT NATObject
	// DHCPRelay is the relay server of OpAddDHCPRelay/OpDelDHCPRelay (ADR-0133).
	DHCPRelay DHCPRelay
	// DHCPRelayItf is the relay interface of OpAddDHCPRelayItf/OpDelDHCPRelayItf (ADR-0166).
	DHCPRelayItf DHCPRelayItf
	// Flows carries the timers of OpFlowParams.
	Flows FlowExport
	// AppIndex and AppRule are the rule of OpSetAppRule/OpDelAppRule; AppKey and Segments the
	// policy of OpSetAppPolicy/OpDelAppPolicy (ADR-0034).
	AppIndex uint32
	AppRule  AppRule
	AppKey   AppPolicyKey
	Segments []AppSegment
	// Steer is the mode of OpSetSteer on Interface (SteerOff disables); Memif the transport of
	// OpAddIPS; FailClosed the failure mode of OpAddIPS and OpSetIPSFail.
	Steer        SteerMode
	Memif        bool
	FailClosed   bool
	BusyFailOpen bool
	// IPSPolicy is the content of OpSetIPSPolicy on AppKey (ADR-0038).
	IPSPolicy IPSPolicy
	// QoSIndex and QoSClass are the class of OpSetQoSClass and OpDelQoSClass; QoSClasses the
	// map of OpSetQoSACL (on ACL); OpSetQoSPoint sets ACL at AppKey; QoSUsers is the user map
	// (ADR-0057).
	QoSIndex   uint16
	QoSClass   QoSClass
	QoSClasses []uint16
	QoSUsers   map[netip.Addr]uint32
	// Queues is the queue table of OpSetQueues (ADR-0066 §1, ADR-0170 §2).
	Queues map[QueueKey]QueueEntry
	// WAN is gdpi's multi-WAN state: the links of OpSetWANLinks, the routes of OpSetWANRoutes
	// (ADR-0073).
	WAN WAN
	// NPT is the binding of OpSetNPT on Interface (OpDelNPT: the one it holds, ADR-0171).
	NPT NPTBinding
	// DenyLog is the content of OpSetDenyLog on AppKey (ADR-0056); OpDenyLogOn uses On.
	DenyLog DenyLogPoint
	// GfwV2 carries the mode and timeouts of OpSetGfwV2; V2Zone the zone of OpSetV2Zone on
	// Interface (On: judged after NAT, ADR-0139); V2Key and V2Pair the pair of
	// OpSetV2Pair/OpDelV2Pair (ADR-0130).
	GfwV2  GfwV2
	V2Zone uint8
	V2Key  GfwV2PairKey
	V2Pair GfwV2Pair
	// V2Flood is the flood protection of OpSetV2Flood for zone V2Zone (zero: off; ADR-0134).
	V2Flood GfwV2Flood
	// On is the target state of OpNATLogging.
	On bool
	// WGPeer is the peer of OpAddWGPeer/OpDelWGPeer.
	WGPeer WGPeer
	// URPF is the mode of OpSetURPF on Interface ("" = off).
	URPF string
	// Rate is OpSetCoPP's packets per second (0 = off) and OpNATSessionLimit's sessions.
	Rate uint32
	// ACLTimeouts are OpSetACLTimeouts' timeouts (State.ACLTimeouts).
	ACLTimeouts [3]uint32
	// LLDPName is OpSetLLDP's system name; LLDPPort OpSetLLDPPort's announcement (with On).
	LLDPName string
	LLDPPort LLDPPort
	// VRRP is the virtual router of OpAddVRRP and OpDelVRRP (ADR-0122).
	VRRP VRRP
	// IKE is the legacy profile of OpDelIKE.
	IKE IKEProfile
	// PPPoEServer is the server control plane of OpAddPPPoESrvCP, OpSetPPPoESrvCP (its new
	// interfaces) and OpDelPPPoESrvCP.
	PPPoEServer PPPoEServerControl
	// PPPoE is the control plane of OpAddPPPoECP and OpDelPPPoECP.
	PPPoE PPPoEControl
	// ShaperKey and Shaper are the direction and rate of OpSetShaper and OpDelShaper (ADR-0059).
	ShaperKey ShaperKey
	Shaper    Shaper
	// Capture holds the sizes of OpCaptureOn (with On); CaptureIndex and CaptureProfile the
	// profile of OpSetCaptureProfile and OpDelCaptureProfile (ADR-0060).
	Capture        Capture
	URLDB          URLDB      // OpLoadURLDB: Path "" unloads (ADR-0089)
	CustomApps     CustomApps // OpLoadCustomApps: ID 0 unloads (ADR-0120)
	Profile        uint8      // OpSetIPSBypass: the IPS profile index (ADR-0090)
	Bypass         IPSBypass  // OpSetIPSBypass: zero clears
	CaptureIndex   uint8
	CaptureProfile CaptureProfile
	// Cut is the device of OpCutAddr and OpUncutAddr; Keep, for OpCutAddr, the appliance's
	// addresses its flows with continue.
	Cut  netip.Addr
	Keep []netip.Addr
}

// NATKind is one kind of nat44-ed object.
type NATKind string

// nat44-ed object kinds, in the order they are added (ADR-0028 §6).
const (
	NATOutput NATKind = "output"  // output feature on Interface
	NATInside NATKind = "inside"  // inside feature on Interface (hairpinning)
	NATIfAddr NATKind = "if-addr" // Interface's address in the pool
	NATPool   NATKind = "pool"    // Address in the pool
	NATStatic NATKind = "static"  // static mapping Tag
	// det44 (CGNAT, ADR-0140): interface features, then the mappings.
	NATDetInside  NATKind = "det44-inside"  // det44 inside feature on Interface
	NATDetOutside NATKind = "det44-outside" // det44 outside feature on Interface
	NATDetMap     NATKind = "det44-map"     // mapping Prefix → Pool
	NATDetLimit   NATKind = "det44-limit"   // Limit sessions per subscriber of mapping Prefix
	// nat64 (FW-03, patch 0014): prefix and pool, then the interface features.
	NAT64Prefix  NATKind = "nat64-prefix"  // NAT64 Prefix of the default table
	NAT64Pool    NATKind = "nat64-pool"    // Address in the NAT64 pool
	NAT64Inside  NATKind = "nat64-inside"  // nat64 inside feature on Interface
	NAT64Outside NATKind = "nat64-outside" // nat64 outside feature on Interface
)

// NATObject identifies one nat44-ed object.
type NATObject struct {
	Kind      NATKind
	Interface string
	Address   netip.Addr
	Tag       string
	Static    StaticMapping
	// Prefix and Pool are a det44 mapping's subscriber prefix and outside pool.
	Prefix, Pool netip.Prefix
	// Limit is a det44 mapping's sessions per subscriber.
	Limit uint16
}

func (n NATObject) String() string {
	switch n.Kind {
	case NATPool:
		return fmt.Sprintf("pool %s", n.Address)
	case NATStatic:
		m := n.Static
		if m.AddrOnly {
			return fmt.Sprintf("static %s 1:1 %s -> %s", n.Tag, m.External, m.Local)
		}
		return fmt.Sprintf("static %s proto %d %s:%d -> %s:%d", n.Tag, m.Proto, m.External, m.ExternalPort, m.Local, m.LocalPort)
	case NATDetMap:
		return fmt.Sprintf("det44-map %s -> %s", n.Prefix, n.Pool)
	case NATDetLimit:
		return fmt.Sprintf("det44-limit %s %d sessions", n.Prefix, n.Limit)
	case NAT64Prefix:
		return fmt.Sprintf("nat64-prefix %s", n.Prefix)
	case NAT64Pool:
		return fmt.Sprintf("nat64-pool %s", n.Address)
	}
	return fmt.Sprintf("%s %s", n.Kind, n.Interface)
}

// natObjects lists a NAT config's objects in add order.
func natObjects(n NAT) []NATObject {
	var out []NATObject
	for _, i := range sortedKeys(n.Outputs) {
		out = append(out, NATObject{Kind: NATOutput, Interface: i})
	}
	for _, i := range sortedKeys(n.Inside) {
		out = append(out, NATObject{Kind: NATInside, Interface: i})
	}
	for _, i := range sortedKeys(n.IfAddrs) {
		out = append(out, NATObject{Kind: NATIfAddr, Interface: i})
	}
	addrs := make([]netip.Addr, 0, len(n.Pool))
	for a := range n.Pool {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	for _, a := range addrs {
		out = append(out, NATObject{Kind: NATPool, Address: a})
	}
	tags := make([]string, 0, len(n.Statics))
	for t := range n.Statics {
		tags = append(tags, t)
	}
	slices.Sort(tags)
	for _, t := range tags {
		out = append(out, NATObject{Kind: NATStatic, Tag: t, Static: n.Statics[t]})
	}
	for _, i := range sortedKeys(n.Det.Inside) {
		out = append(out, NATObject{Kind: NATDetInside, Interface: i})
	}
	for _, i := range sortedKeys(n.Det.Outside) {
		out = append(out, NATObject{Kind: NATDetOutside, Interface: i})
	}
	prefixes := slices.Collect(maps.Keys(n.Det.Maps))
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	for _, p := range prefixes {
		out = append(out, NATObject{Kind: NATDetMap, Prefix: p, Pool: n.Det.Maps[p]})
	}
	// After their mappings: a limit is set on a mapping that exists, and removed before it.
	for _, p := range prefixes {
		if l, ok := n.Det.Limits[p]; ok {
			out = append(out, NATObject{Kind: NATDetLimit, Prefix: p, Limit: l})
		}
	}
	for _, p := range slices.SortedFunc(maps.Keys(n.N64.Prefixes), netip.Prefix.Compare) {
		out = append(out, NATObject{Kind: NAT64Prefix, Prefix: p})
	}
	for _, a := range slices.SortedFunc(maps.Keys(n.N64.Pool), netip.Addr.Compare) {
		out = append(out, NATObject{Kind: NAT64Pool, Address: a})
	}
	for _, i := range sortedKeys(n.N64.Inside) {
		out = append(out, NATObject{Kind: NAT64Inside, Interface: i})
	}
	for _, i := range sortedKeys(n.N64.Outside) {
		out = append(out, NATObject{Kind: NAT64Outside, Interface: i})
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (o Op) String() string {
	switch o.Kind {
	case OpAddTable, OpDelTable:
		return fmt.Sprintf("%s %d", o.Kind, o.Table)
	case OpAddAddress, OpDelAddress:
		return fmt.Sprintf("%s %s %s", o.Kind, o.Interface.Name, o.Address)
	case OpAddRoute, OpDelRoute:
		r := o.Route
		via := r.NextHop.String()
		if r.Blackhole {
			via = "blackhole"
		} else if !r.NextHop.IsValid() {
			via = "-"
		}
		return fmt.Sprintf("%s table %d %s via %s dev %s", o.Kind, r.Table, r.Prefix, via, r.Interface)
	case OpSetACL:
		return fmt.Sprintf("%s %s (%d rules)", o.Kind, o.ACL, len(o.Rules))
	case OpDelACL:
		return fmt.Sprintf("%s %s", o.Kind, o.ACL)
	case OpAddNAT, OpDelNAT:
		return fmt.Sprintf("%s %s", o.Kind, o.NAT)
	case OpAddDHCPRelay, OpDelDHCPRelay:
		return fmt.Sprintf("%s %s", o.Kind, o.DHCPRelay)
	case OpAddDHCPRelayItf, OpDelDHCPRelayItf:
		return fmt.Sprintf("%s %s", o.Kind, o.DHCPRelayItf)
	case OpEnableNAT, OpEnableDet44, OpEnableNAT64, OpAddExport, OpDelExport, OpAddTLSTap, OpDelTLSTap:
		return string(o.Kind)
	case OpAddPPPoESrvCP, OpSetPPPoESrvCP, OpDelPPPoESrvCP:
		return fmt.Sprintf("%s on %s", o.Kind, strings.Join(o.PPPoEServer.Interfaces, ","))
	case OpSetPunt:
		return fmt.Sprintf("%s %s via %q", o.Kind, o.Interface.Name, o.Interface.Punt)
	case OpCutAddr:
		return fmt.Sprintf("%s %s (keeping %d)", o.Kind, o.Cut, len(o.Keep))
	case OpUncutAddr:
		if !o.Cut.IsValid() {
			return fmt.Sprintf("%s all", o.Kind)
		}
		return fmt.Sprintf("%s %s", o.Kind, o.Cut)
	case OpAddPPPoECP, OpDelPPPoECP:
		return fmt.Sprintf("%s uplink %s", o.Kind, o.PPPoE.Source)
	case OpNATLogging, OpNATForward:
		return fmt.Sprintf("%s %v", o.Kind, o.On)
	case OpNATTimeouts, OpDet44Timeouts:
		t := o.NATTimeouts
		return fmt.Sprintf("%s tcp %d/%d udp %d icmp %d", o.Kind, t.TCPEstablished, t.TCPTransitory, t.UDP, t.ICMP)
	case OpNATSessionLimit:
		return fmt.Sprintf("%s %d", o.Kind, o.Rate)
	case OpDelIKE:
		return fmt.Sprintf("%s %s (%s)", o.Kind, o.IKE.Conn, o.IKE.Name)
	case OpSetCoPP:
		return fmt.Sprintf("%s %d pps", o.Kind, o.Rate)
	case OpSetACLTimeouts:
		return fmt.Sprintf("%s udp %d tcp %d transient %d", o.Kind, o.ACLTimeouts[0], o.ACLTimeouts[1], o.ACLTimeouts[2])
	case OpSetLLDP:
		return fmt.Sprintf("%s %q", o.Kind, o.LLDPName)
	case OpSetLLDPPort:
		return fmt.Sprintf("%s %s %v %q", o.Kind, o.Interface.Name, o.On, o.LLDPPort.Desc)
	case OpAddVRRP, OpDelVRRP:
		return fmt.Sprintf("%s %s vr %d prio %d %v", o.Kind, o.VRRP.Interface, o.VRRP.VRID, o.VRRP.Priority, o.VRRP.Addrs)
	case OpSetMSS:
		return fmt.Sprintf("%s %s %d", o.Kind, o.Interface.Name, o.Interface.MSS)
	case OpSetShaper, OpDelShaper:
		return fmt.Sprintf("%s %s %d kbit/s overhead %d", o.Kind, o.ShaperKey, o.Shaper.Kbps, o.Shaper.Overhead)
	case OpLoadURLDB:
		return fmt.Sprintf("%s %q id %x", o.Kind, o.URLDB.Path, o.URLDB.ID)
	case OpLoadCustomApps:
		return fmt.Sprintf("%s %d apps id %x", o.Kind, o.CustomApps.N, o.CustomApps.ID)
	case OpSetIPSBypass:
		return fmt.Sprintf("%s profile %d bytes %d apps %q", o.Kind, o.Profile, o.Bypass.Bytes, o.Bypass.Apps)
	case OpCaptureOn:
		return fmt.Sprintf("%s %t ring %d MB window %d MB", o.Kind, o.On, o.Capture.RingMB, o.Capture.WindowMB)
	case OpSetCaptureProfile, OpDelCaptureProfile:
		return fmt.Sprintf("%s %d snaplen %d on-alert %t", o.Kind, o.CaptureIndex, o.CaptureProfile.Snaplen, o.CaptureProfile.OnAlert)
	case OpSetIPv6:
		i := o.Interface
		return fmt.Sprintf("%s %s auto %t address %t pd %t from %q %s", o.Kind, i.Name, i.V6Auto, i.V6Address, i.V6PD, i.V6From, i.V6Suffix)
	case OpUnnumbered, OpClearUnnumbered:
		return fmt.Sprintf("%s %s from %q", o.Kind, o.Interface.Name, o.Interface.Unnumbered)
	case OpSetURPF:
		mode := o.URPF
		if mode == "" {
			mode = "off"
		}
		return fmt.Sprintf("%s %s %s", o.Kind, o.Interface.Name, mode)
	case OpAddWGPeer, OpDelWGPeer:
		return fmt.Sprintf("%s %s %s endpoint %s allowed %v", o.Kind, o.WGPeer.Interface, o.WGPeer.PublicKey, endpointString(o.WGPeer.Endpoint), o.WGPeer.Allowed)
	case OpFlowParams:
		return fmt.Sprintf("%s active %d passive %d", o.Kind, o.Flows.Active, o.Flows.Passive)
	case OpSetAppRule, OpDelAppRule:
		return fmt.Sprintf("%s %d %s", o.Kind, o.AppIndex, o.AppRule.Apps)
	case OpSetAppPolicy, OpDelAppPolicy:
		dir := "input"
		if o.AppKey.Output {
			dir = "output"
		}
		return fmt.Sprintf("%s %s %s (%d segments)", o.Kind, o.AppKey.Interface, dir, len(o.Segments))
	case OpSetSteer:
		return fmt.Sprintf("%s %s %s", o.Kind, o.Interface.Name, o.Steer)
	case OpAddIPS:
		if o.Memif {
			return string(o.Kind) + " memif"
		}
		return string(o.Kind) + " tap"
	case OpDelIPS:
		return string(o.Kind)
	case OpSetIPSPolicy, OpDelIPSPolicy:
		dir := "input"
		if o.AppKey.Output {
			dir = "output"
		}
		return fmt.Sprintf("%s %s %s (%d entries)", o.Kind, o.AppKey.Interface, dir, len(o.IPSPolicy.Modes))
	case OpSetDenyLog, OpDelDenyLog:
		dir := "input"
		if o.AppKey.Output {
			dir = "output"
		}
		return fmt.Sprintf("%s %s %s (%d entries)", o.Kind, o.AppKey.Interface, dir, len(o.DenyLog.Entries))
	case OpSetQoSClass, OpDelQoSClass:
		c := o.QoSClass
		return fmt.Sprintf("%s %d %q up %d down %d kbit/s per %d dscp %d", o.Kind, o.QoSIndex, c.Name, c.UpKbps, c.DownKbps, c.Per, c.DSCP)
	case OpSetQoSACL, OpDelQoSACL:
		return fmt.Sprintf("%s %s (%d entries)", o.Kind, o.ACL, len(o.QoSClasses))
	case OpSetQoSPoint, OpDelQoSPoint:
		dir := "input"
		if o.AppKey.Output {
			dir = "output"
		}
		return fmt.Sprintf("%s %s %s %s", o.Kind, o.AppKey.Interface, dir, o.ACL)
	case OpSetQoSUsers:
		return fmt.Sprintf("%s (%d addresses)", o.Kind, len(o.QoSUsers))
	case OpSetQueues:
		return fmt.Sprintf("%s (%d entries)", o.Kind, len(o.Queues))
	case OpSetWANLinks:
		return fmt.Sprintf("%s (%d links)", o.Kind, len(o.WAN.Links))
	case OpSetWANRoutes:
		return fmt.Sprintf("%s %q (%d entries)", o.Kind, o.WAN.RouteACL, len(o.WAN.Routes))
	case OpSetNPT, OpDelNPT:
		return fmt.Sprintf("%s %s %s -> %s", o.Kind, o.Interface.Name, o.NPT.Internal, o.NPT.External)
	case OpDenyLogOn:
		return fmt.Sprintf("%s %t", o.Kind, o.On)
	case OpSetGfwV2:
		return fmt.Sprintf("%s mode %d timeouts %v alg-off %d", o.Kind, o.GfwV2.Mode, o.GfwV2.Timeouts, o.GfwV2.ALGOff)
	case OpSetV2Zone:
		return fmt.Sprintf("%s %s %d after-nat %t", o.Kind, o.Interface.Name, o.V2Zone, o.On)
	case OpSetV2Pair, OpDelV2Pair:
		s := fmt.Sprintf("%s %d>%d %q default-allow %t", o.Kind, o.V2Key.Src, o.V2Key.Dst, o.V2Pair.ACL, o.V2Pair.DefaultAllow)
		if o.Kind == OpSetV2Pair && (len(o.V2Pair.Logged) > 0 || o.V2Pair.LogDefault) {
			s += fmt.Sprintf(" log %v default %t", o.V2Pair.Logged, o.V2Pair.LogDefault)
		}
		return s
	case OpSetV2Flood:
		return fmt.Sprintf("%s zone %d %+v", o.Kind, o.V2Zone, o.V2Flood)
	case OpSetIPSFail:
		if o.FailClosed {
			return string(o.Kind) + " closed"
		}
		return string(o.Kind) + " open"
	case OpBindACL:
		return fmt.Sprintf("%s %s in %q out %q", o.Kind, o.Interface.Name, o.Interface.InACL, o.Interface.OutACL)
	case OpSetInterface:
		i := o.Interface
		s := fmt.Sprintf("%s %s mtu %d up %t table %d mac %q dhcp %t", o.Kind, i.Name, i.MTU, i.Up, i.Table, i.MAC, i.DHCP)
		if i.Bridge != "" {
			s += " bridge " + i.Bridge
		}
		return s
	}
	return fmt.Sprintf("%s %s", o.Kind, o.Interface.Name)
}

// v6Differs reports whether SetIPv6 is needed: the clients or the delegated address differ, or
// VPP's router discovery is in an unknown state on an interface that may use it.
func v6Differs(cur, want Interface) bool {
	if cur.V6AutoUnknown {
		return true
	}
	return cur.V6Auto != want.V6Auto || cur.V6Address != want.V6Address || cur.V6PD != want.V6PD ||
		cur.V6From != want.V6From || cur.V6Suffix != want.V6Suffix
}

// attrsDiffer reports whether SetInterface is needed.
// A site-to-site tunnel's admin state belongs to the SA copier: it is up only while SAs protect
// it (ADR-0042 §4, ADR-0077).
func attrsDiffer(cur, want Interface) bool {
	if want.Kind == KindIPsec && !want.P2MP {
		want.Up = cur.Up
	}
	return cur.MTU != want.MTU || cur.Up != want.Up || cur.Table != want.Table || cur.DHCP != want.DHCP || (want.MAC != "" && cur.MAC != want.MAC) ||
		cur.Bridge != want.Bridge
}

// Diff returns the operations that turn cur into want. Only owned objects appear in either
// state, so anything else in VPP is never touched (ADR-0026 §3).
func Diff(cur, want *State) []Op {
	var ops []Op
	add := func(o Op) { ops = append(ops, o) }

	// An interface is re-created when what identifies it changed.
	recreate := map[string]bool{}
	for n, c := range cur.Interfaces {
		if w, ok := want.Interfaces[n]; ok && w.identity() != c.identity() {
			recreate[n] = true
		}
	}
	// Children of a re-created or removed interface go with it.
	for changed := true; changed; {
		changed = false
		for n, c := range cur.Interfaces {
			if (c.Kind != KindVLAN && c.Kind != KindPPPoE) || c.Parent == "" || recreate[n] {
				continue
			}
			if _, keep := want.Interfaces[c.Parent]; !keep || recreate[c.Parent] {
				if _, ok := want.Interfaces[n]; ok {
					recreate[n], changed = true, true
				}
			}
		}
	}
	gone := func(n string) bool { _, ok := want.Interfaces[n]; return !ok || recreate[n] }

	// 1. Routes that are no longer wanted, or whose egress interface goes away.
	for _, r := range cur.orderedRoutes() {
		w, ok := want.Routes[r.RouteKey]
		if !ok || w.Preference != r.Preference || w.weight() != r.weight() || (r.Interface != "" && gone(r.Interface)) {
			add(Op{Kind: OpDelRoute, Route: r})
		}
	}
	// 1b. NAT objects no longer wanted, or bound to an interface that goes away, newest first.
	wantNAT := map[NATObject]bool{}
	for _, o := range natObjects(want.NAT) {
		wantNAT[o] = true
	}
	natGone := func(o NATObject) bool {
		return !wantNAT[o] || (o.Interface != "" && gone(o.Interface))
	}
	curNAT := natObjects(cur.NAT)
	for k := len(curNAT) - 1; k >= 0; k-- {
		if o := curNAT[k]; natGone(o) {
			add(Op{Kind: OpDelNAT, NAT: o})
		}
	}
	// 1b'. DHCP relay servers no longer wanted (ADR-0133).
	dhcpRelayDiff(cur, want, true, gone, recreate, add)
	// 1c. Flow export (ADR-0029): flowprobe timers cannot change while any interface has the
	// feature, so a timer change removes every feature first.
	retime := want.Flows.Enabled && cur.Flows.Enabled && (cur.Flows.Active != want.Flows.Active || cur.Flows.Passive != want.Flows.Passive)
	for _, n := range sortedKeys(cur.Flows.Observe) {
		if retime || !want.Flows.Observe[n] || gone(n) {
			add(Op{Kind: OpDelFlowprobe, Interface: cur.Interfaces[n]})
		}
	}
	if cur.Flows.Enabled && !want.Flows.Enabled {
		add(Op{Kind: OpDelExport})
	}
	// 1c'. The TLS proxy's TAP (ADR-0181), once the route through it is gone (step 1).
	if cur.TLS.Tap && !want.TLS.Tap {
		add(Op{Kind: OpDelTLSTap})
	}
	// 1d. Application control (ADR-0034): policies of interfaces that lose gdpi or go away, and
	// rules no longer wanted. Changed ones are replaced in place in 9d.
	if !cur.NoDPI {
		for _, k := range sortedAppKeys(cur.AppPolicy) {
			if _, ok := want.AppPolicy[k]; !ok || gone(k.Interface) || !want.DPI[k.Interface] {
				add(Op{Kind: OpDelAppPolicy, AppKey: k, Interface: cur.Interfaces[k.Interface]})
			}
		}
		for _, i := range sortedAppRules(cur.AppRules) {
			if _, ok := want.AppRules[i]; !ok {
				add(Op{Kind: OpDelAppRule, AppIndex: i, AppRule: cur.AppRules[i]})
			}
		}
	}
	// 1d. Deny logging (ADR-0056) of interfaces that go away or no longer log, before their
	// ACLs are deleted: the ACL plugin refuses to delete an ACL a lookup context uses.
	if !cur.NoGFW {
		for _, k := range sortedAppKeys(cur.DenyLog.Points) {
			if _, ok := want.DenyLog.Points[k]; !ok || gone(k.Interface) {
				add(Op{Kind: OpDelDenyLog, AppKey: k, Interface: cur.Interfaces[k.Interface]})
			}
		}
		if cur.DenyLog.Enabled && !want.DenyLog.Enabled {
			add(Op{Kind: OpDenyLogOn, On: false})
		}
	}
	// 1d. gfw v2 (ADR-0130): pairs that go or change ACL, before ACLs are deleted (a lookup
	// context holds them); interfaces that leave their zone or go away, before they are deleted.
	if !cur.NoGfwV2 {
		for _, k := range sortedPairKeys(cur.GfwV2.Pairs) {
			if w, ok := want.GfwV2.Pairs[k]; !ok || w.ACL != cur.GfwV2.Pairs[k].ACL {
				add(Op{Kind: OpDelV2Pair, V2Key: k, V2Pair: cur.GfwV2.Pairs[k]})
			}
		}
		for _, n := range slices.Sorted(maps.Keys(cur.GfwV2.Zones)) {
			// The TLS proxy's TAP is no configured interface: gone when no longer wanted.
			g := gone(n)
			if n == TLSHostIf {
				g = !want.TLS.Tap
			}
			if z, ok := want.GfwV2.Zones[n]; !ok || z != cur.GfwV2.Zones[n] || g {
				add(Op{Kind: OpSetV2Zone, Interface: v2Interface(cur, n), V2Zone: GfwV2ZoneNone})
			}
		}
		for _, z := range slices.Sorted(maps.Keys(cur.GfwV2.Flood)) {
			if _, ok := want.GfwV2.Flood[z]; !ok {
				add(Op{Kind: OpSetV2Flood, V2Zone: z})
			}
		}
		if cur.GfwV2.Mode != GfwV2Off && want.GfwV2.Mode == GfwV2Off {
			add(Op{Kind: OpSetGfwV2, GfwV2: GfwV2{Mode: GfwV2Off, Timeouts: cur.GfwV2.Timeouts}})
		}
	}
	// 1d. Shapers (ADR-0059) no longer wanted or on interfaces that go away (queued packets are
	// dropped).
	if !cur.NoShape {
		for _, k := range sortedShaperKeys(cur.Shapers) {
			if _, ok := want.Shapers[k]; !ok || gone(k.Interface) {
				add(Op{Kind: OpDelShaper, ShaperKey: k, Shaper: cur.Shapers[k], Interface: cur.Interfaces[k.Interface]})
			}
		}
	}
	// 1d. Capture off when no rule captures any more (ADR-0060); the rings go with it.
	if !cur.NoDPI && !cur.NoCapture && cur.Capture.Enabled && !want.Capture.Enabled {
		add(Op{Kind: OpCaptureOn, On: false})
	}
	// 1d. QoS (ADR-0057): points of interfaces that go away or change, and the class maps of
	// ACLs no longer wanted, before the ACLs are deleted (11): a lookup context holds its ACL,
	// and a map left behind would apply to a new ACL that reuses the index.
	if !cur.NoDPI && !cur.NoQoS {
		for _, k := range sortedAppKeys(cur.QoS.Points) {
			if w, ok := want.QoS.Points[k]; !ok || w != cur.QoS.Points[k] || gone(k.Interface) || !want.DPI[k.Interface] {
				add(Op{Kind: OpDelQoSPoint, AppKey: k, ACL: cur.QoS.Points[k], Interface: cur.Interfaces[k.Interface]})
			}
		}
		for _, tag := range sortedKeys(cur.QoS.ACLs) {
			if _, ok := want.QoS.ACLs[tag]; !ok {
				add(Op{Kind: OpDelQoSACL, ACL: tag})
			}
		}
	}
	// 1d. Multi-WAN (ADR-0073): policy routes whose ACL goes, and links whose table or
	// interface goes, before those are deleted (gdpi holds the tables).
	wanCleared := false // the late step (10b) sets again what this one took away
	if !cur.NoDPI && !cur.NoWAN {
		if cur.WAN.RouteACL != "" && cur.WAN.RouteACL != want.WAN.RouteACL {
			add(Op{Kind: OpSetWANRoutes, WAN: WAN{}})
		}
		keep := map[uint32]WANLink{}
		for t, l := range cur.WAN.Links {
			if w, ok := want.WAN.Links[t]; ok && w.Interface == l.Interface && (l.Interface == "" || !gone(l.Interface)) {
				keep[t] = l
			}
		}
		if len(keep) < len(cur.WAN.Links) {
			add(Op{Kind: OpSetWANLinks, WAN: WAN{Links: keep}})
			wanCleared = true
		}
	}
	// 1d. NPTv6 bindings no longer wanted or on interfaces that go (ADR-0171).
	if !cur.NoNPT {
		for _, n := range sortedKeys(cur.NPT) {
			if _, ok := want.NPT[n]; !ok || gone(n) {
				add(Op{Kind: OpDelNPT, Interface: cur.Interfaces[n], NPT: cur.NPT[n]})
			}
		}
	}
	// 1d. gdpi on interfaces that no longer want it or go away (nothing when VPP has no gdpi).
	if !cur.NoDPI {
		for _, k := range sortedAppKeys(cur.IPSPolicy) {
			if _, ok := want.IPSPolicy[k]; !ok || gone(k.Interface) {
				add(Op{Kind: OpDelIPSPolicy, AppKey: k, Interface: cur.Interfaces[k.Interface]})
			}
		}
		for _, n := range sortedKeys(cur.DPI) {
			if !want.DPI[n] || gone(n) {
				add(Op{Kind: OpDelDPI, Interface: cur.Interfaces[n]})
			}
		}
	}
	// 1e. IDS mirror: SPAN off interfaces no longer inspected, then the TAP when IDS goes.
	for _, n := range sortedKeys(cur.IDS.Mirror) {
		if !want.IDS.Mirror[n] || gone(n) || !want.IDS.Enabled {
			add(Op{Kind: OpDelMirror, Interface: cur.Interfaces[n]})
		}
	}
	if cur.IDS.Enabled && !want.IDS.Enabled {
		add(Op{Kind: OpDelIDS})
	}
	// 1e'. Zeek mirror (ADR-0126), the same way.
	for _, n := range sortedKeys(cur.Zeek.Mirror) {
		if !want.Zeek.Mirror[n] || gone(n) || !want.Zeek.Enabled {
			add(Op{Kind: OpDelZeekMirror, Interface: cur.Interfaces[n]})
		}
	}
	if cur.Zeek.Enabled && !want.Zeek.Enabled {
		add(Op{Kind: OpDelZeek})
	}
	// 1f. gsteer: interfaces no longer inspected, then the transport and its interface pair (also
	// when the transport changes between TAP and memif).
	newTransport := cur.IPS.Enabled && want.IPS.Enabled && cur.IPS.Memif != want.IPS.Memif
	if !cur.NoSteer {
		for _, n := range sortedKeys(cur.IPS.Steer) {
			if want.IPS.Steer[n] == SteerOff || gone(n) || !want.IPS.Enabled || newTransport {
				add(Op{Kind: OpSetSteer, Interface: cur.Interfaces[n], Steer: SteerOff})
			}
		}
		if cur.IPS.Enabled && (!want.IPS.Enabled || newTransport) {
			add(Op{Kind: OpDelIPS})
		}
	}
	// 1f'. Reverse-path filtering off where no longer wanted (before an interface goes away).
	for _, n := range sortedKeys(cur.URPF) {
		if want.URPF[n] == "" || gone(n) {
			add(Op{Kind: OpSetURPF, Interface: cur.Interfaces[n]})
		}
	}
	// 1g-ike. VPP IKEv2 profiles left by an agent before ADR-0077 (strongSwan negotiates now).
	for _, k := range sortedKeys(cur.IKE) {
		add(Op{Kind: OpDelIKE, IKE: cur.IKE[k]})
	}
	// 1g. WireGuard peers no longer wanted, changed, or on an interface that goes away.
	for _, k := range sortedKeys(cur.WGPeers) {
		c := cur.WGPeers[k]
		if w, ok := want.WGPeers[k]; !ok || !w.equal(c) || gone(c.Interface) {
			add(Op{Kind: OpDelWGPeer, WGPeer: c})
		}
	}
	// 1h. Virtual routers that go or change (ADR-0122), before addresses and interfaces.
	diffVRRPDel(cur, want, gone, recreate, add)
	curOrder := cur.ordered()
	// 2. linux-cp pairs of interfaces that go away or no longer want one.
	for _, n := range curOrder {
		c := cur.Interfaces[n]
		if c.LCP && (gone(n) || !want.Interfaces[n].LCP) {
			add(Op{Kind: OpDelLCP, Interface: c})
		}
	}
	// 3. Addresses no longer wanted; all of them when the interface changes table or goes away.
	for _, n := range curOrder {
		c := cur.Interfaces[n]
		w, keep := want.Interfaces[n]
		if c.DHCP && keep && w.DHCP {
			continue
		}
		// IPv6 addresses VPP's own clients put there are theirs (ADR-0079 §3): turning a
		// client off removes them.
		learnsV6 := keep && w.Table == c.Table && (c.V6Auto || c.V6AutoUnknown || c.V6Address || c.V6PD || c.V6From != "" || w.V6Auto || w.V6From != "")
		for _, a := range c.Addresses {
			if learnsV6 && a.Addr().Is6() && !slices.Contains(w.Addresses, a) {
				continue
			}
			if gone(n) || w.Table != c.Table || w.DHCP || !slices.Contains(w.Addresses, a) {
				add(Op{Kind: OpDelAddress, Interface: c, Address: a})
			}
		}
		// Unnumbered is undone explicitly, before any interface goes: the pppoe plugin parks a
		// deleted session's interface for the next session without VPP's delete-time cleanup,
		// so the next session would borrow from whatever interface took the old source's index
		// (and its address would land in that interface's list).
		if c.Unnumbered != "" && (gone(n) || w.Unnumbered == "") {
			add(Op{Kind: OpClearUnnumbered, Interface: c})
		}
	}
	// 3b. The PPPoE control plane, before its uplink can go: the plugin would send to a stale
	// interface.
	cpChanged := cur.PPPoE != nil && (want.PPPoE == nil || *cur.PPPoE != *want.PPPoE || gone(cur.PPPoE.Source))
	if cpChanged {
		add(Op{Kind: OpDelPPPoECP, PPPoE: *cur.PPPoE})
	}
	// 3c. The PPPoE server's control plane when the server goes. An interface it serves may go
	// on its own: the plugin forgets its mapping, and 7c sets the list again.
	srvGone := cur.PPPoEServer != nil && want.PPPoEServer == nil
	if srvGone {
		add(Op{Kind: OpDelPPPoESrvCP, PPPoEServer: *cur.PPPoEServer})
	}
	// 4. Interfaces, children first; their ACLs are unbound first.
	for k := len(curOrder) - 1; k >= 0; k-- {
		if n := curOrder[k]; gone(n) {
			c := cur.Interfaces[n]
			if c.InACL != "" || c.OutACL != "" {
				unbound := c
				unbound.InACL, unbound.OutACL = "", ""
				add(Op{Kind: OpBindACL, Interface: unbound})
			}
			add(Op{Kind: OpDelInterface, Interface: c})
		}
	}
	// 5. New tables.
	for _, id := range sortedTables(want) {
		if _, ok := cur.Tables[id]; !ok {
			add(Op{Kind: OpAddTable, Table: id})
		}
	}
	// 5a. The ACL plugin's session timeouts (ADR-0177), before sessions are made.
	if want.ACLTimeouts != ([3]uint32{}) && want.ACLTimeouts != cur.ACLTimeouts {
		add(Op{Kind: OpSetACLTimeouts, ACLTimeouts: want.ACLTimeouts})
	}
	// 5b. New or changed ACLs, replaced in place (atomic), before anything binds them.
	for _, tag := range sortedACLs(want) {
		if c, ok := cur.ACLs[tag]; !ok || !slices.Equal(c, want.ACLs[tag]) {
			add(Op{Kind: OpSetACL, ACL: tag, Rules: want.ACLs[tag]})
		}
	}
	wantOrder := want.ordered()
	// 6. New interfaces, parents first, with their ACLs bound before they come up (ADR-0027 §7);
	// 7. attributes and changed bindings.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if !exists || recreate[n] {
			add(Op{Kind: OpAddInterface, Interface: w})
			if w.InACL != "" || w.OutACL != "" {
				add(Op{Kind: OpBindACL, Interface: w})
			}
			add(Op{Kind: OpSetInterface, Interface: w})
			continue
		}
		// An interface leaving a bridge returns to L3 before its ACLs are bound (the ACL plugin
		// hooks the path of the interface's mode); one joining has them unbound first.
		leaving := c.Bridge != "" && w.Bridge == ""
		if leaving {
			add(Op{Kind: OpSetInterface, Interface: w})
		}
		if c.InACL != w.InACL || c.OutACL != w.OutACL {
			add(Op{Kind: OpBindACL, Interface: w})
		}
		if !leaving && attrsDiffer(c, w) {
			add(Op{Kind: OpSetInterface, Interface: w})
		}
	}
	// 7b. The PPPoE control plane, once its uplink exists.
	if want.PPPoE != nil && (cur.PPPoE == nil || cpChanged) {
		add(Op{Kind: OpAddPPPoECP, PPPoE: *want.PPPoE})
	}
	// 7c. The PPPoE server's control plane once its interfaces exist; a changed list is set in
	// place, so sessions on the interfaces that stay keep running.
	if w := want.PPPoEServer; w != nil {
		switch {
		case cur.PPPoEServer == nil:
			add(Op{Kind: OpAddPPPoESrvCP, PPPoEServer: *w})
		case !slices.Equal(cur.PPPoEServer.Interfaces, w.Interfaces):
			add(Op{Kind: OpSetPPPoESrvCP, PPPoEServer: *w})
		}
	}
	// 8. linux-cp pairs, before addresses: linux-cp copies to the host only the addresses added
	// after the pair exists, and FRR, Kea and Unbound need them there.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if w.LCP && (!exists || recreate[n] || !c.LCP) {
			add(Op{Kind: OpAddLCP, Interface: w})
		}
	}
	// 9. Addresses.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		if w.DHCP {
			continue
		}
		c, exists := cur.Interfaces[n]
		fresh := !exists || recreate[n] || c.Table != w.Table || c.DHCP
		for _, a := range w.Addresses {
			if fresh || !slices.Contains(c.Addresses, a) {
				add(Op{Kind: OpAddAddress, Interface: w, Address: a})
			}
		}
	}
	// 9-unnumbered. Unnumbered tunnels borrow an address once it exists.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if w.Unnumbered != "" && (!exists || recreate[n] || c.Unnumbered != w.Unnumbered || recreate[w.Unnumbered]) {
			add(Op{Kind: OpUnnumbered, Interface: w})
		}
	}
	// 9-punt. Traffic for the appliance arriving on a PPPoE server session goes to the anchor's
	// host side, once the anchor's pair exists (ADR-0092 §4).
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if w.Punt != "" && (!exists || recreate[n] || c.Punt != w.Punt || recreate[w.Punt]) {
			add(Op{Kind: OpSetPunt, Interface: w})
		}
	}
	// 9-ipv6. IPv6 from the ISP and delegated prefixes (ADR-0079).
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if !exists || recreate[n] {
			c = Interface{}
		}
		if v6Differs(c, w) {
			add(Op{Kind: OpSetIPv6, Interface: w})
		}
	}
	// 9-mss. TCP MSS clamping on tunnels.
	for _, n := range wantOrder {
		w := want.Interfaces[n]
		c, exists := cur.Interfaces[n]
		if (exists && !recreate[n] && c.MSS == w.MSS) || (w.MSS == 0 && (!exists || recreate[n])) {
			continue
		}
		add(Op{Kind: OpSetMSS, Interface: w})
	}
	// 9a''. Control-plane policing.
	if want.CoPP != cur.CoPP {
		add(Op{Kind: OpSetCoPP, Rate: want.CoPP})
	}
	// 9a-lldp. LLDP on the ports (ENG-06).
	diffLLDP(cur, want, recreate, add)
	// 9a-vrrp. Virtual routers, once their interfaces have addresses (ADR-0122).
	diffVRRPAdd(cur, want, recreate, add)
	// 9a'. Reverse-path filtering, once addresses and routes exist.
	for _, n := range sortedKeys(want.URPF) {
		if cur.URPF[n] != want.URPF[n] || recreate[n] {
			add(Op{Kind: OpSetURPF, Interface: want.Interfaces[n], URPF: want.URPF[n]})
		}
	}
	// 9b. NAT: enable the plugin once, then outputs, interface addresses, pool, static mappings.
	if want.NAT.Enabled && !cur.NAT.Enabled {
		add(Op{Kind: OpEnableNAT})
	}
	if want.NAT.Enabled && want.NAT.Forwarding != cur.NAT.Forwarding {
		add(Op{Kind: OpNATForward, On: want.NAT.Forwarding})
	}
	if want.NAT.Enabled && want.NAT.Timeouts != cur.NAT.Timeouts {
		add(Op{Kind: OpNATTimeouts, NATTimeouts: want.NAT.Timeouts})
	}
	if want.NAT.Enabled && want.NAT.SessionLimit != cur.NAT.SessionLimit {
		add(Op{Kind: OpNATSessionLimit, Rate: want.NAT.SessionLimit})
	}
	// det44 (CGNAT, ADR-0140): enabled once, like nat44-ed, then its timeouts.
	if want.NAT.Det.Enabled && !cur.NAT.Det.Enabled {
		add(Op{Kind: OpEnableDet44})
	}
	if want.NAT.Det.Enabled && want.NAT.Det.Timeouts != cur.NAT.Det.Timeouts {
		add(Op{Kind: OpDet44Timeouts, NATTimeouts: want.NAT.Det.Timeouts})
	}
	// nat64 (FW-03): enabled once, like nat44-ed and det44.
	if want.NAT.N64.Enabled && !cur.NAT.N64.Enabled {
		add(Op{Kind: OpEnableNAT64})
	}
	have := map[NATObject]bool{}
	for _, o := range curNAT {
		if !natGone(o) {
			have[o] = true
		}
	}
	for _, o := range natObjects(want.NAT) {
		if !have[o] {
			add(Op{Kind: OpAddNAT, NAT: o})
		}
	}
	// 9b'. DHCP relay servers, once the relay interfaces have their addresses (ADR-0133).
	dhcpRelayDiff(cur, want, false, gone, recreate, add)
	// 9b''. The TLS proxy's TAP (ADR-0181), before the route of its table (10).
	if want.TLS.Tap && !cur.TLS.Tap {
		add(Op{Kind: OpAddTLSTap})
	}
	// 9c. Flow export, then flowprobe on the observed interfaces.
	if want.Flows.Enabled {
		if !cur.Flows.Enabled {
			add(Op{Kind: OpAddExport})
		}
		if !cur.Flows.Enabled || retime {
			add(Op{Kind: OpFlowParams, Flows: want.Flows})
		}
		for _, n := range sortedKeys(want.Flows.Observe) {
			if retime || !cur.Flows.Observe[n] || recreate[n] || !cur.Flows.Enabled {
				add(Op{Kind: OpAddFlowprobe, Interface: want.Interfaces[n]})
			}
		}
	}
	// 9c'. NAT event logging rides on the flow exporter (ADR-0039).
	if want.NAT.Logging != cur.NAT.Logging {
		add(Op{Kind: OpNATLogging, On: want.NAT.Logging})
	}
	// 9c-wg. WireGuard peers, once their interface exists and after NAT (handshakes start at once).
	for _, k := range sortedKeys(want.WGPeers) {
		w := want.WGPeers[k]
		if c, ok := cur.WGPeers[k]; !ok || !w.equal(c) || recreate[w.Interface] {
			add(Op{Kind: OpAddWGPeer, WGPeer: w})
		}
	}
	// 9d. gdpi inspection.
	if !cur.NoDPI {
		for _, n := range sortedKeys(want.DPI) {
			if !cur.DPI[n] || recreate[n] {
				add(Op{Kind: OpAddDPI, Interface: want.Interfaces[n]})
			}
		}
	}
	// 9d. Application rules, then the policies that refer to them and to the 5b ACLs. The URL
	// category database first: gdpi resolves the rules' categories against it (ADR-0089).
	// Custom applications before the rules that name them (ADR-0120).
	if !cur.NoDPI && !cur.NoCustomApps && cur.CustomApps.ID != want.CustomApps.ID {
		add(Op{Kind: OpLoadCustomApps, CustomApps: want.CustomApps})
	}
	if !cur.NoDPI && !cur.NoURLDB && cur.URLDB.ID != want.URLDB.ID {
		add(Op{Kind: OpLoadURLDB, URLDB: want.URLDB})
	}
	if !cur.NoDPI {
		for _, i := range sortedAppRules(want.AppRules) {
			if c, ok := cur.AppRules[i]; !ok || c != want.AppRules[i] {
				add(Op{Kind: OpSetAppRule, AppIndex: i, AppRule: want.AppRules[i]})
			}
		}
		for _, k := range sortedAppKeys(want.AppPolicy) {
			if c, ok := cur.AppPolicy[k]; !ok || recreate[k.Interface] || !slices.Equal(c, want.AppPolicy[k]) {
				add(Op{Kind: OpSetAppPolicy, AppKey: k, Segments: want.AppPolicy[k], Interface: want.Interfaces[k.Interface]})
			}
		}
	}
	// 9d'. IPS flow bypass by profile (ADR-0090), then the per-rule inspection policies, once
	// their ACLs and gdpi are there (ADR-0038).
	diffBypass(cur, want, add)
	for _, k := range sortedAppKeys(want.IPSPolicy) {
		if c, ok := cur.IPSPolicy[k]; !ok || recreate[k.Interface] || !ipsPolicyEqual(c, want.IPSPolicy[k]) {
			add(Op{Kind: OpSetIPSPolicy, AppKey: k, IPSPolicy: want.IPSPolicy[k], Interface: want.Interfaces[k.Interface]})
		}
	}
	// 9d'''. QoS (ADR-0057): classes, then the maps that refer to them and to the 5b ACLs, then
	// the points (gdpi on), the user map, and the classes no longer used.
	// Capture (ADR-0060): the rings once gdpi runs (9d), then the profiles the classes name.
	if !cur.NoDPI && !cur.NoCapture && want.Capture.Enabled {
		if !cur.Capture.Enabled || cur.Capture.RingMB != want.Capture.RingMB || cur.Capture.WindowMB != want.Capture.WindowMB {
			add(Op{Kind: OpCaptureOn, On: true, Capture: want.Capture})
		}
		for _, i := range sortedCaptureProfiles(want.Capture.Profiles) {
			if c, ok := cur.Capture.Profiles[i]; !ok || c != want.Capture.Profiles[i] {
				add(Op{Kind: OpSetCaptureProfile, CaptureIndex: i, CaptureProfile: want.Capture.Profiles[i]})
			}
		}
		for _, i := range sortedCaptureProfiles(cur.Capture.Profiles) {
			if _, ok := want.Capture.Profiles[i]; !ok {
				add(Op{Kind: OpDelCaptureProfile, CaptureIndex: i, CaptureProfile: cur.Capture.Profiles[i]})
			}
		}
	}
	if !cur.NoDPI && !cur.NoQoS {
		for _, i := range sortedQoSClasses(want.QoS.Classes) {
			if c, ok := cur.QoS.Classes[i]; !ok || c != want.QoS.Classes[i] {
				add(Op{Kind: OpSetQoSClass, QoSIndex: i, QoSClass: want.QoS.Classes[i]})
			}
		}
		for _, tag := range sortedKeys(want.QoS.ACLs) {
			if c, ok := cur.QoS.ACLs[tag]; !ok || !slices.Equal(c, want.QoS.ACLs[tag]) {
				add(Op{Kind: OpSetQoSACL, ACL: tag, QoSClasses: want.QoS.ACLs[tag]})
			}
		}
		for _, k := range sortedAppKeys(want.QoS.Points) {
			if c, ok := cur.QoS.Points[k]; !ok || c != want.QoS.Points[k] || recreate[k.Interface] {
				add(Op{Kind: OpSetQoSPoint, AppKey: k, ACL: want.QoS.Points[k], Interface: want.Interfaces[k.Interface]})
			}
		}
		if !maps.Equal(cur.QoS.Users, want.QoS.Users) {
			add(Op{Kind: OpSetQoSUsers, QoSUsers: want.QoS.Users})
		}
		// The queue table once its classes exist, and before classes it no longer uses go
		// (gdpi refuses to delete a class a queue points at).
		if !cur.NoQueues && !maps.Equal(cur.QoS.Queues, want.QoS.Queues) {
			add(Op{Kind: OpSetQueues, Queues: want.QoS.Queues})
		}
		for _, i := range sortedQoSClasses(cur.QoS.Classes) {
			if _, ok := want.QoS.Classes[i]; !ok {
				add(Op{Kind: OpDelQoSClass, QoSIndex: i, QoSClass: cur.QoS.Classes[i]})
			}
		}
	}
	// 9d''. Deny logging, once the ACLs are there (ADR-0056).
	if !cur.NoGFW {
		for _, k := range sortedAppKeys(want.DenyLog.Points) {
			if c, ok := cur.DenyLog.Points[k]; !ok || recreate[k.Interface] || !c.equal(want.DenyLog.Points[k]) {
				add(Op{Kind: OpSetDenyLog, AppKey: k, DenyLog: want.DenyLog.Points[k], Interface: want.Interfaces[k.Interface]})
			}
		}
		if want.DenyLog.Enabled && !cur.DenyLog.Enabled {
			add(Op{Kind: OpDenyLogOn, On: true})
		}
	}
	// 9d'''. gfw v2 (ADR-0130): mode and timeouts, the interfaces' zones, then the pairs, once
	// their ACLs are there. A pair whose ACL changed is set again, so gfw judges its live
	// sessions again.
	if !cur.NoGfwV2 && want.GfwV2.Mode != GfwV2Off {
		if cur.GfwV2.Mode != want.GfwV2.Mode || cur.GfwV2.Timeouts != want.GfwV2.Timeouts || cur.GfwV2.ALGOff != want.GfwV2.ALGOff {
			add(Op{Kind: OpSetGfwV2, GfwV2: GfwV2{Mode: want.GfwV2.Mode, Timeouts: want.GfwV2.Timeouts, ALGOff: want.GfwV2.ALGOff}})
		}
		for _, n := range slices.Sorted(maps.Keys(want.GfwV2.Zones)) {
			if z, ok := cur.GfwV2.Zones[n]; !ok || z != want.GfwV2.Zones[n] || cur.GfwV2.AfterNAT[n] != want.GfwV2.AfterNAT[n] || recreate[n] {
				add(Op{Kind: OpSetV2Zone, Interface: v2Interface(want, n), V2Zone: want.GfwV2.Zones[n], On: want.GfwV2.AfterNAT[n]})
			}
		}
		for _, k := range sortedPairKeys(want.GfwV2.Pairs) {
			w := want.GfwV2.Pairs[k]
			c, ok := cur.GfwV2.Pairs[k]
			if !ok || !c.equal(w) || w.ACL != "" && !slices.Equal(cur.ACLs[w.ACL], want.ACLs[w.ACL]) {
				add(Op{Kind: OpSetV2Pair, V2Key: k, V2Pair: w})
			}
		}
		for _, z := range slices.Sorted(maps.Keys(want.GfwV2.Flood)) {
			if c, ok := cur.GfwV2.Flood[z]; !ok || c != want.GfwV2.Flood[z] {
				add(Op{Kind: OpSetV2Flood, V2Zone: z, V2Flood: want.GfwV2.Flood[z]})
			}
		}
	}
	// 9e. IDS mirror TAP, then SPAN of the inspected interfaces into it.
	if want.IDS.Enabled {
		if !cur.IDS.Enabled || cur.IDS.NoGSO {
			add(Op{Kind: OpAddIDS})
		}
		for _, n := range sortedKeys(want.IDS.Mirror) {
			if !cur.IDS.Mirror[n] || recreate[n] || !cur.IDS.Enabled || cur.IDS.NoGSO {
				add(Op{Kind: OpAddMirror, Interface: want.Interfaces[n]})
			}
		}
	}
	// 9e'. Zeek mirror TAP, then SPAN of the monitored interfaces into it (ADR-0126).
	if want.Zeek.Enabled {
		if !cur.Zeek.Enabled || cur.Zeek.NoGSO {
			add(Op{Kind: OpAddZeek})
		}
		for _, n := range sortedKeys(want.Zeek.Mirror) {
			if !cur.Zeek.Mirror[n] || recreate[n] || !cur.Zeek.Enabled || cur.Zeek.NoGSO {
				add(Op{Kind: OpAddZeekMirror, Interface: want.Interfaces[n]})
			}
		}
	}
	// 9f. gsteer TAP pair and transport, then the inspected interfaces.
	if want.IPS.Enabled {
		if !cur.IPS.Enabled || newTransport {
			add(Op{Kind: OpAddIPS, Memif: want.IPS.Memif, FailClosed: want.IPS.FailClosed, BusyFailOpen: want.IPS.BusyFailOpen})
		} else if cur.IPS.FailClosed != want.IPS.FailClosed || cur.IPS.BusyFailOpen != want.IPS.BusyFailOpen {
			add(Op{Kind: OpSetIPSFail, FailClosed: want.IPS.FailClosed, BusyFailOpen: want.IPS.BusyFailOpen})
		}
		for _, n := range sortedKeys(want.IPS.Steer) {
			if m := want.IPS.Steer[n]; cur.IPS.Steer[n] != m || recreate[n] || !cur.IPS.Enabled || newTransport {
				add(Op{Kind: OpSetSteer, Interface: want.Interfaces[n], Steer: m})
			}
		}
	}
	// 9g. Shapers, new or changed in place (ADR-0059).
	if !cur.NoShape {
		for _, k := range sortedShaperKeys(want.Shapers) {
			if c, ok := cur.Shapers[k]; !ok || c != want.Shapers[k] || recreate[k.Interface] {
				add(Op{Kind: OpSetShaper, ShaperKey: k, Shaper: want.Shapers[k], Interface: want.Interfaces[k.Interface]})
			}
		}
	}
	// 10. Routes.
	for _, r := range want.orderedRoutes() {
		c, ok := cur.Routes[r.RouteKey]
		if !ok || c.Preference != r.Preference || c.weight() != r.weight() || (r.Interface != "" && recreate[r.Interface]) {
			add(Op{Kind: OpAddRoute, Route: r})
		}
	}
	// 10a. NPTv6 bindings (ADR-0171), before gdpi sends IPv6 by them: set in place when changed.
	if !cur.NoNPT {
		for _, n := range sortedKeys(want.NPT) {
			if c, ok := cur.NPT[n]; !ok || c != want.NPT[n] || recreate[n] {
				add(Op{Kind: OpSetNPT, Interface: want.Interfaces[n], NPT: want.NPT[n]})
			}
		}
	}
	// 10b. Multi-WAN (ADR-0073): gdpi's links once their tables have routes and their interfaces
	// exist, then the policy routes once their ACL exists (5b).
	if !cur.NoDPI && !cur.NoWAN {
		if wanCleared || !wanLinksEqual(cur.WAN.Links, want.WAN.Links) {
			add(Op{Kind: OpSetWANLinks, WAN: want.WAN})
		}
		if !wanRoutesEqual(cur.WAN, want.WAN) {
			add(Op{Kind: OpSetWANRoutes, WAN: want.WAN})
		}
	}
	// 11. ACLs no longer wanted, once nothing binds them.
	for _, tag := range sortedACLs(cur) {
		if _, ok := want.ACLs[tag]; !ok {
			add(Op{Kind: OpDelACL, ACL: tag})
		}
	}
	// 12. Tables no longer wanted, once nothing uses them.
	for _, id := range sortedTables(cur) {
		if _, ok := want.Tables[id]; !ok {
			add(Op{Kind: OpDelTable, Table: id})
		}
	}
	return ops
}

func sortedACLs(s *State) []string {
	tags := make([]string, 0, len(s.ACLs))
	for t := range s.ACLs {
		tags = append(tags, t)
	}
	slices.Sort(tags)
	return tags
}

func sortedAppKeys[V any](m map[AppPolicyKey]V) []AppPolicyKey {
	keys := make([]AppPolicyKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b AppPolicyKey) int {
		if c := strings.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}
		if a.Output == b.Output {
			return 0
		}
		if b.Output {
			return -1
		}
		return 1
	})
	return keys
}

func sortedAppRules(m map[uint32]AppRule) []uint32 {
	ids := make([]uint32, 0, len(m))
	for i := range m {
		ids = append(ids, i)
	}
	slices.Sort(ids)
	return ids
}

func sortedTables(s *State) []uint32 {
	ids := make([]uint32, 0, len(s.Tables))
	for id := range s.Tables {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
