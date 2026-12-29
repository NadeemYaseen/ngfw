// Package vpprender programs VPP from the appliance configuration (AGT-03, ADR-0026).
//
// The configuration and the device port map are compiled into a State. The State read back from
// VPP is limited to objects the agent owns. Diff turns the difference into ordered operations,
// and a Dataplane adapter carries them out. Everything except the adapter is plain Go and is
// tested against FakeDataplane.
package vpprender

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/agent/internal/radv"
)

// LLDPPort is one port's LLDP announcement: its description and the management addresses.
type LLDPPort struct {
	Desc             string
	MgmtIP4, MgmtIP6 netip.Addr
}

// TagPrefix marks VPP interfaces owned by the agent (ADR-0026 §3).
const TagPrefix = "gc:"

// Port binds a logical interface name to a NIC (agent.json dataplane.ports, ADR-0026 §2).
type Port struct {
	// Device is the VPP interface name of a DPDK or native device created by startup.conf
	// (default: the logical name, from `dev <pci> { name <logical> }`).
	Device string `json:"device,omitempty"`
	// Host makes the renderer create an af_packet interface on this kernel interface (VMs, lab).
	Host string `json:"host,omitempty"`
	// XDP takes Host with AF_XDP instead of af_packet (machines without an IOMMU, ADR-0172).
	XDP bool `json:"xdp,omitempty"`
}

// Kind is how an interface comes to exist in VPP.
type Kind string

const (
	// KindDevice is a device VPP already has (DPDK, native drivers); the renderer only tags it.
	KindDevice Kind = "device"
	// KindAFPacket is a host interface the renderer creates.
	KindAFPacket Kind = "af_packet"
	// KindAFXDP is a host interface the renderer creates with AF_XDP (ADR-0172): the data port
	// of a machine without an IOMMU (cloud instances), on the kernel's own driver.
	KindAFXDP Kind = "af_xdp"
	// KindVLAN is an 802.1Q sub-interface of another owned interface.
	KindVLAN Kind = "vlan"
	// KindWireGuard is a WireGuard tunnel interface (DP-07, ADR-0040).
	KindWireGuard Kind = "wireguard"
	// KindIPsec is a VPP ipsec interface (ipsecN): point-to-point for a site-to-site connection,
	// point-to-multipoint (P2MP) for remote access. The agent's SA copier protects it with the SAs
	// strongSwan negotiates (ADR-0077).
	KindIPsec Kind = "ipsec"
	// KindIPIP is an ipip tunnel that an agent before ADR-0077 made for IPsec. It is only read
	// back, so the diff deletes it and creates the ipsec interface of the same name.
	KindIPIP Kind = "ipip"
	// KindBond is a link aggregation over physical devices (DP-05, ADR-0046).
	KindBond Kind = "bond"
	// KindBridge is a bridge domain's routed interface (BVI loopback, DP-05, ADR-0047).
	KindBridge Kind = "bridge"
	// KindPPPoE is the session interface of a PPPoE client (DP-13, ADR-0051); Parent is the
	// interface the session runs over. It exists while pppd holds a session.
	KindPPPoE Kind = "pppoe"
	// KindLoopback is a loopback: the PPPoE server's anchor (ADR-0092 §4), which holds the
	// server's address and a linux-cp TUN pair; its sessions are unnumbered to it.
	KindLoopback Kind = "loopback"
	// KindTun is a TUN-mode tap whose host side (Port) is in the data-plane namespace: OpenVPN's
	// clients' interface (DP-20, ADR-0113 §3). No linux-cp pair.
	KindTun Kind = "tun"
)

// Interface is the desired or observed state of one owned VPP interface.
type Interface struct {
	Name string // logical name; also the linux-cp host interface name
	Kind Kind
	// Port is the VPP device name (KindDevice) or kernel interface (KindAFPacket).
	Port   string
	Parent string // KindVLAN
	VLAN   uint16 // KindVLAN
	MTU    uint32
	// MAC is the configured address; empty means "leave as is".
	MAC   string
	Up    bool
	Table uint32
	// Addresses are sorted. Ignored when DHCP is set (the DHCP client owns them).
	Addresses []netip.Prefix
	DHCP      bool
	// IPv6 from the ISP (ADR-0079): V6Auto is VPP's router-discovery control plane (SLAAC and
	// default routes), V6Address its DHCPv6 address client and V6PD its prefix-delegation
	// client into the prefix group named after the interface. VPP cannot report V6Auto: a new
	// connection reads it back as V6AutoUnknown, and the reconciler asserts it once.
	V6Auto, V6Address, V6PD bool
	V6AutoUnknown           bool
	// V6From is the prefix group the interface takes an address from (a WAN's delegated
	// prefix), V6Suffix the address within it (::<subnet>:0:0:0:1/64).
	V6From   string
	V6Suffix netip.Prefix
	// LCP pairs the interface with a tap of the same name in the dataplane netns.
	LCP bool
	// InACL and OutACL are the tags of the ACLs bound in each direction ("" = none, ADR-0027).
	InACL, OutACL string
	// WireGuard (KindWireGuard): listen port, tunnel source address and public key identify the
	// interface; the private key is only in the desired state (VPP is given it, never asked).
	WGPort    uint16
	WGSource  netip.Addr
	WGPublic  string
	WGPrivate []byte
	// IPsec (KindIPsec): point-to-multipoint (remote access) or not identifies it.
	P2MP bool
	// Legacy ipip tunnels (KindIPIP): their outer addresses, as read back.
	TunSrc, TunDst netip.Addr
	// Bond (KindBond): mode (appconfig.BondMode), LACP fast rate and the members' VPP device
	// names (sorted) identify it.
	BondMode string
	BondFast bool
	Members  []string
	// Bridge names the bridge this interface is a member of (L2 mode: no address, zone, ACL or
	// linux-cp pair; ADR-0047). Joining and leaving are attribute changes.
	Bridge string
	// MSS clamps TCP SYNs in both directions to this IPv4 MSS (IPv6: 20 less); tunnels only, so
	// TCP fits their smaller MTU without relying on path-MTU discovery. 0 = off.
	MSS uint16
	// Unnumbered names the interface whose address this one borrows (route-based tunnels: VPP
	// drops what arrives on an interface without IPv4 otherwise).
	Unnumbered string
	// PPPoE (KindPPPoE): the session ID, the access concentrator's MAC address (lower case) and
	// its IP address identify the session.
	PPPoEID uint16
	PeerMAC string
	Peer    netip.Addr
	// Punt sends IPv4 traffic for the appliance that arrives here to the linux-cp host side of
	// the named interface (PPPoE server sessions, which have no pair of their own, ADR-0092 §4).
	Punt string
}

// identity is what cannot change in place; a difference means delete and re-create.
func (i Interface) identity() string {
	id := fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s|%s|%s|%t", i.Kind, i.Port, i.Parent, i.VLAN, i.WGPort, i.WGSource, i.WGPublic, i.TunSrc, i.TunDst, i.P2MP)
	if i.Kind == KindPPPoE {
		id += fmt.Sprintf("|%d|%s|%s", i.PPPoEID, i.PeerMAC, i.Peer)
	}
	if i.Kind == KindBond {
		// The members' hardware MTU is set when they join, so the MTU is part of the identity.
		id += fmt.Sprintf("|%s|%t|%s|%d", i.BondMode, i.BondFast, strings.Join(i.Members, ","), i.MTU)
	}
	return id
}

// LearnedRoute is a route a routing daemon learned (BGP, OSPF) and installed in the data-plane
// namespace, from which linux-cp copies it into VPP. The renderer does not program it; the
// firewall uses it to place the prefix in the zone of Interface (ADR-0048).
type LearnedRoute struct {
	Prefix    netip.Prefix
	Interface string
}

// WGPeer is one WireGuard peer of an owned WireGuard interface (DP-07).
type WGPeer struct {
	Interface string
	PublicKey string // base64
	// Endpoint is the peer's address; invalid for a roaming peer (learned from its handshake).
	Endpoint  netip.AddrPort
	Allowed   []netip.Prefix // sorted
	Keepalive uint16
	// PSK is the pre-shared key (desired state only); PSKID fingerprints it for comparison
	// (VPP returns the key in its peer dump).
	PSK   []byte
	PSKID string
}

// Key identifies the peer in State.WGPeers.
func (p WGPeer) Key() string { return p.Interface + "|" + p.PublicKey }

// equal compares a desired peer p with an observed one. A roaming peer (no configured endpoint)
// matches whatever endpoint VPP learned from its handshake.
func (p WGPeer) equal(o WGPeer) bool {
	return p.Key() == o.Key() && (!p.Endpoint.IsValid() || p.Endpoint == o.Endpoint) && p.Keepalive == o.Keepalive && p.PSKID == o.PSKID && slices.Equal(p.Allowed, o.Allowed)
}

// RouteKey identifies one route path.
type RouteKey struct {
	Table     uint32
	Prefix    netip.Prefix
	NextHop   netip.Addr
	Interface string
	Blackhole bool
	// ViaMain resolves NextHop in the main table rather than in Table (a multi-WAN link's
	// table, ADR-0073 §1).
	ViaMain bool
}

// Route is a static route path owned by the agent (API route source).
type Route struct {
	RouteKey
	// Preference is the administrative distance (config metric, default 1).
	Preference uint8
	// Weight is the path's share among the paths of its prefix (multi-WAN links); 0 is 1.
	Weight uint8
}

// weight is the path weight VPP holds.
func (r Route) weight() uint8 { return max(r.Weight, 1) }

// ACLAction is what an ACL rule does with a matching packet.
type ACLAction uint8

// ACL actions (the plugin's acl_action values).
const (
	ACLDeny    ACLAction = 0
	ACLPermit  ACLAction = 1
	ACLReflect ACLAction = 2 // permit and create a session for the return traffic
)

// PortRange is an inclusive range of ports, or of ICMP types/codes.
type PortRange struct{ First, Last uint16 }

// AnyPort matches every port.
var AnyPort = PortRange{0, 65535}

// ACLRule is one ACL plugin rule.
type ACLRule struct {
	Action   ACLAction
	Src, Dst netip.Prefix
	// Proto is the IP protocol (0 = any). For ICMP, SrcPort holds the type and DstPort the code.
	Proto            uint8
	SrcPort, DstPort PortRange
	// TCPFlagsMask and TCPFlagsValue match TCP segments whose flags under the mask equal the
	// value (Proto TCP only); a zero mask matches every segment.
	TCPFlagsMask, TCPFlagsValue uint8
}

// TCP flag bits.
const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

// State is a set of owned VPP objects.
type State struct {
	// Tables are non-default VRF table ids (IPv4 and IPv6 use the same id).
	Tables     map[uint32]string
	Interfaces map[string]Interface
	Routes     map[RouteKey]Route
	// ACLs are keyed by tag (gc:in:<interface>, gc:out:<interface>).
	ACLs map[string][]ACLRule
	// ACLTimeouts are the ACL plugin's session timeouts in seconds: idle of non-TCP sessions,
	// idle of established TCP, TCP being opened or closed (policy.defaults.session_timeouts,
	// FW-07, ADR-0177). Zero: not set. NoACLTimeouts is read back: VPP's ACL plugin has no
	// timeout API (patch 0020).
	ACLTimeouts   [3]uint32
	NoACLTimeouts bool
	// URPF is the reverse-path filtering mode per interface (strict, loose; FW-06).
	URPF map[string]string
	// CoPP is the control-plane policing rate in packets per second (0 = off; FW-06).
	CoPP uint32
	// IKE are VPP IKEv2 profiles left by an agent before ADR-0077, by connection name. Read back
	// only: the diff deletes them.
	IKE map[string]IKEProfile
	// WGPeers are the peers of owned WireGuard interfaces, by WGPeer.Key.
	WGPeers map[string]WGPeer
	NAT     NAT
	Flows   FlowExport
	// DHCPRelay are VPP's DHCP relay servers (ADR-0133); DHCPRelayItfs the interfaces that
	// relay each family (VPP patch 0016, ADR-0166).
	DHCPRelay     map[DHCPRelay]bool
	DHCPRelayItfs map[DHCPRelayItf]bool
	// Zones maps interfaces to policy zones. It is compiled, never read back from VPP: flow
	// records use it (ADR-0029 §6).
	Zones map[string]string
	// ACLOrigins says, per ACL tag and entry, which policy rule (or built-in part) produced the
	// entry. Compile-only, for rule hit counters (ADR-0030 §1).
	ACLOrigins map[string][]string
	// DPI are interfaces with gdpi inspection (DPI-02, ADR-0032): the same set flowprobe
	// observes, so applications are classified on inside addresses.
	DPI map[string]bool
	// NoDPI is read back: VPP has no gdpi plugin, so DPI is not programmed.
	NoDPI bool
	// QoS is gdpi's bandwidth limits and marking (ADR-0057); NoQoS is read back: the gdpi
	// plugin predates them.
	QoS   QoS
	NoQoS bool
	// NoQueues is read back: the gdpi plugin predates queues (ADR-0066 §1).
	NoQueues bool
	// QueueTargets are the enabled queues' expanded targets, in policy order. Compile output,
	// not read back.
	QueueTargets []QueueTarget
	// SegmentOrigins is ACLOrigins for the app segment ACLs (ADR-0034), kept apart so rule hit
	// counting reads only the interface ACLs. Compile output, not read back.
	SegmentOrigins map[string][]string
	// IDS is the stage-1 intrusion-detection mirror (ADR-0033), used when VPP has no gsteer.
	IDS IDSMirror
	// IPS is inspection through gsteer (ADR-0035): copy (IDS) or inline (IPS) per interface.
	IPS IPSSteer
	// Zeek is the Zeek sensor's mirror (IDS-10, ADR-0126): its own TAP and SPAN of the
	// monitored interfaces into it, independent of the IDS mirror and gsteer.
	Zeek IDSMirror
	// IPSPolicy is, per DPI interface and direction, the IPS mode of each entry of the interface
	// ACL; gdpi marks flows with it for gsteer (per-rule inspection, ADR-0038).
	IPSPolicy map[AppPolicyKey]IPSPolicy
	// DenyLog is gfw's logging of denied connections (ADR-0056).
	DenyLog DenyLog
	// NoGFW is read back: VPP has no gfw plugin, so denied connections are not logged.
	NoGFW bool
	// GfwV2 is gfw v2, the session firewall on SFDP (FW-08, ADR-0130). NoGfwV2 is read back:
	// gfw has no v2 messages, or SFDP's services are not loaded.
	GfwV2   GfwV2
	NoGfwV2 bool
	// Shapers are gshape's shaped directions (ADR-0059); NoShape is read back: VPP has no gshape
	// plugin.
	Shapers map[ShaperKey]Shaper
	NoShape bool
	// Capture is gdpi's capture (ADR-0060); NoCapture is read back: gdpi has no capture
	// messages.
	Capture   Capture
	NoCapture bool
	// URLDB is gdpi's URL category database (ADR-0089); NoURLDB is read back: gdpi has no URL
	// category messages.
	URLDB   URLDB
	NoURLDB bool
	// CustomApps are gdpi's custom application signatures (ADR-0120); NoCustomApps is read
	// back: gdpi has no custom protocol messages (before 0.14.0).
	CustomApps   CustomApps
	NoCustomApps bool
	// Bypass is gdpi's IPS flow bypass by IPS profile index (ADR-0090); NoBypass is read back:
	// gdpi has no bypass messages.
	Bypass   map[uint8]IPSBypass
	NoBypass bool
	// NoSteer is read back: VPP has no gsteer plugin. Copy-mode interfaces then use the SPAN
	// mirror, and inline mode cannot be programmed.
	NoSteer bool
	// AppRules are the application rules gdpi re-verdicts flows with, by index (ADR-0034).
	AppRules map[uint32]AppRule
	// AppPolicy is, per gdpi interface and direction, the segment list gdpi walks (ADR-0034).
	AppPolicy map[AppPolicyKey][]AppSegment
	// PPPoE is the PPPoE control plane (ADR-0051); nil: none.
	PPPoE *PPPoEControl
	// Access is network access control as compiled (ADR-0112, ADR-0169). Compile-only: VPP
	// keeps no such state; the renderer compares it with the last applied one.
	Access AccessState
	// PPPoEServer is the PPPoE server's control plane (ADR-0092); nil: none.
	PPPoEServer *PPPoEServerControl
	// Down are configured interfaces that have no VPP interface now: a PPPoE interface without
	// a session. Compile-only: what refers to them is skipped rather than refused, since the
	// session can come at any time.
	Down map[string]bool
	// DHCPRouters is, per interface with a bound DHCP client lease, the lease's router: VPP's
	// DHCP client installs the default route through it. Readback only.
	DHCPRouters map[string]netip.Addr
	// DHCPDNS is, per interface with a bound DHCP client lease, the lease's DNS servers (option
	// 6): read back only, for the resolver's ISP forwarders (ADR-0151).
	DHCPDNS map[string][]netip.Addr
	// V6Dynamic are, per interface with IPv6 from the ISP or a delegated prefix, the IPv6
	// addresses VPP learned there (ADR-0079): compile input from the last readback, for the
	// zones' address sets, the appliance's own addresses and the router advertisements. Not
	// diffed.
	V6Dynamic map[string][]netip.Prefix
	// WAN is gdpi's multi-WAN link table and policy routes (ADR-0073); NoWAN is read back: the
	// gdpi plugin predates multi-WAN.
	WAN   WAN
	NoWAN bool
	// TLS is the TLS inspection proxy's steering (DPI-10, ADR-0181): its TAP (read back), its
	// table and gdpi link (in Tables, Routes and WAN).
	TLS TLSSteer
	// NPT are the NPTv6 bindings (ADR-0171) by interface: the LANs' prefix translated into a
	// multi-WAN link's. NoNPT is read back: VPP has no npt66 plugin (or one without patch 0017's
	// dump), and IPv6 uses only the links that need no translation.
	NPT   map[string]NPTBinding
	NoNPT bool
	// RARouters is, per interface, the default router its router advertisements gave (VPP's
	// router discovery, ADR-0079): readback only, the IPv6 gateway of a multi-WAN link with
	// none configured (ADR-0171). The lowest address when several routers advertise.
	RARouters map[string]netip.Addr
	// LLDP are the ports that run LLDP, by interface; LLDPName the system name announced
	// (ENG-06, ADR-0076). Read back from lldp_dump; NoLLDP: VPP has no lldp plugin.
	LLDP     map[string]LLDPPort
	LLDPName string
	NoLLDP   bool
	// VRRP are the virtual routers of an HA pair (DP-09, ADR-0122); NoVRRP is read back: VPP
	// has no vrrp plugin.
	VRRP   map[VRRPKey]VRRP
	NoVRRP bool
	// RA are the IPv6 router advertisements the agent sends (ADR-0074). Compile-only: they
	// leave from the linux-cp devices, not from VPP.
	RA []radv.Interface
	// IPsec is what strongSwan negotiates (ADR-0077). Compile-only: the ipsec service loads it
	// into charon, and its SA copier protects the KindIPsec interfaces.
	IPsec IPsecPlan
}

// Application control (stage 1, ADR-0034).

// AppRule is one policy rule with apps, as gdpi holds it.
type AppRule struct {
	Deny   bool
	RuleID string
	// Apps is the comma-separated list of nDPI names, categories prefixed "cat:".
	Apps string
}

// AppPolicyKey names the policy of one interface and direction.
type AppPolicyKey struct {
	Interface string
	Output    bool
}

// AppSegment is one ACL of an interface's policy, and the app rule it belongs to (PlainSegment
// for policy entries without apps).
type AppSegment struct {
	ACL  string
	Rule uint32
}

// PlainSegment marks a segment of rules without applications.
const PlainSegment = ^uint32(0)

// appTag is the ACL tag of segment n of an interface's app policy.
func appTag(name string, output bool, n int) string {
	dir := "in"
	if output {
		dir = "out"
	}
	return fmt.Sprintf("%sapp:%s:%s:%d", TagPrefix, name, dir, n)
}

// IDS mirror (stage 1, ADR-0033): a TAP whose host end sits in the dataplane netns, where
// Suricata captures it with af-packet, and SPAN (receive and transmit) of the inspected
// interfaces into it. A copy: detection only, nothing is dropped.
const (
	IDSTag    = TagPrefix + "ids"
	IDSHostIf = "gc-ids"
	idsTapID  = 4091
)

// Zeek sensor mirror (IDS-10, ADR-0126): like the IDS mirror, a TAP whose host end (gc-zeek)
// sits in the dataplane netns, where Zeek captures it with af-packet, and SPAN of the monitored
// interfaces into it.
const (
	ZeekTag    = TagPrefix + "zeek"
	ZeekHostIf = "gc-zeek"
	zeekTapID  = 4086
)

// IDSMirror is the desired (or read back) IDS mirror.
type IDSMirror struct {
	Enabled bool
	// Mirror are the interfaces copied into the IDS TAP.
	Mirror map[string]bool
	// NoGSO (read back only): the TAP was made without GSO by an agent before IDS-11, and VPP
	// drops TCP super-frames on it. The diff recreates it, and its mirrors, while it is wanted.
	NoGSO bool
}

// Inspection through gsteer (IDS-02 stage 1, ADR-0035): a TAP pair whose host ends sit in the
// dataplane netns. gsteer sends copies out of gc:ips:tx; Suricata (af-packet, copy-mode ips)
// passes them to gc-ips1, whose receive path gsteer takes to release parked originals.
const (
	IPSTxTag    = TagPrefix + "ips:tx"
	IPSRxTag    = TagPrefix + "ips:rx"
	IPSTxHostIf = "gc-ips0"
	IPSRxHostIf = "gc-ips1"
	ipsTxTapID  = 4092
	ipsRxTapID  = 4093
	// With the memif transport (IDS-03) the pair is memif ids 0 and 1 on this socket, and
	// Suricata's DPDK capture connects to it as the client (net_memif0/1).
	GsteerSocket = "/run/vpp/gsteer.sock"
	ipsMemifSock = 4092
)

// SteerMode is how gsteer inspects an interface (gsteer.api gsteer_mode).
type SteerMode uint8

// Steering modes.
const (
	SteerOff    SteerMode = 0
	SteerCopy   SteerMode = 1 // IDS: a copy to Suricata, the packet goes on at once
	SteerInline SteerMode = 2 // IPS: the packet goes on when Suricata passes its copy
	// Per rule (ADR-0038): gdpi's per-flow mark decides; unmarked packets use copy or inline.
	SteerFlowCopy   SteerMode = 3
	SteerFlowInline SteerMode = 4
)

// Base is the inspection mode without the per-rule selection: copy or inline (ADR-0038).
func (m SteerMode) Base() SteerMode { return zoneLevel(m) }

// PerRule reports whether gdpi's per-flow mark selects the traffic (ADR-0038).
func (m SteerMode) PerRule() bool { return m == SteerFlowCopy || m == SteerFlowInline }

func (m SteerMode) String() string {
	switch m {
	case SteerCopy:
		return "copy"
	case SteerInline:
		return "inline"
	case SteerFlowCopy:
		return "per-flow (fallback copy)"
	case SteerFlowInline:
		return "per-flow (fallback inline)"
	}
	return "off"
}

// IPSSteer is the desired (or read back) gsteer state.
type IPSSteer struct {
	// Enabled is the interface pair with gsteer's transport set to it.
	Enabled bool
	// Memif: the pair is memif (Suricata DPDK), not TAP (af-packet).
	Memif bool
	// FailClosed drops inline traffic while Suricata is down (security.ips_fail_closed);
	// BusyFailOpen forwards it uninspected when gsteer is overloaded (security.ips_fail_open_busy).
	FailClosed   bool
	BusyFailOpen bool
	Steer        map[string]SteerMode
}

// Flow export to the agent's IPFIX collector (TEL-03, design 06 §3, ADR-0029): an export TAP whose
// host end sits in the dataplane netns, the IPFIX exporter, flowprobe timers, and flowprobe on the
// observed interfaces.
const (
	ExportTag     = TagPrefix + "export"
	ExportHostIf  = "gc-ipfix"
	ExportTable   = uint32(0xfffffff0) // reserved VRF table for the export link
	ExportPort    = 4739
	exportTapID   = 4090
	exportPathMTU = 1450
	// NATLogDomain and NATLogSrcPort identify the NAT event stream (ADR-0039): its own
	// observation domain, so its template ids never collide with flowprobe's (domain 1) or
	// gdpi's (domain 2, port 4740: VPP refuses a second source port for one domain, which broke
	// gdpi's export while NAT logging used domain 2; lab, 2026-11-27).
	NATLogDomain  = 3
	NATLogSrcPort = 4741
)

var (
	// ExportSrc is VPP's end of the export link; ExportCollector the collector's (in netns).
	ExportSrc       = netip.MustParsePrefix("169.254.255.1/30")
	ExportCollector = netip.MustParsePrefix("169.254.255.2/30")
)

// FlowExport is the desired flow-export configuration.
type FlowExport struct {
	Enabled bool
	// Active and Passive are the flowprobe timers in seconds (design 06 §6).
	Active, Passive uint32
	// Observe are interfaces with flowprobe on receive and transmit.
	Observe map[string]bool
}

func (f FlowExport) clone() FlowExport {
	c := f
	c.Observe = map[string]bool{}
	for k := range f.Observe {
		c.Observe[k] = true
	}
	return c
}

// NATTimeouts are nat44-ed's session timeouts in seconds (ADR-0065).
type NATTimeouts struct {
	UDP, TCPEstablished, TCPTransitory, ICMP uint32
}

// NAT is the nat44-ed configuration (ADR-0028). The agent owns all of it except static mappings,
// which are owned by tag.
type NAT struct {
	Enabled bool
	// Timeouts are the session idle timeouts (ADR-0065); set whenever NAT is enabled.
	Timeouts NATTimeouts
	// Logging exports NAT session create/delete events over IPFIX (RFC 8158, ADR-0039). It is
	// on whenever NAT and flow export both are.
	Logging bool
	// Forwarding passes outside packets that match no translation instead of dropping them, so
	// the appliance answers on its NAT addresses (ping, VPN): the ACLs filter, not NAT
	// (ADR-0027, ADR-0041). On whenever NAT is.
	Forwarding bool
	// Outputs are interfaces with the nat44-ed output feature; IfAddrs are interfaces whose
	// address is in the pool (masquerade).
	Outputs map[string]bool
	// Inside are interfaces with the nat44-ed inside feature, for hairpinning: a host reaching a
	// port forward by its public address (ADR-0028 addendum 2026-12-05, VPP patch 0004: the
	// inside path translates hairpin connections only).
	Inside  map[string]bool
	IfAddrs map[string]bool
	Pool    map[netip.Addr]bool
	// Statics are keyed by tag (gc:nat:<rule>:<n>).
	Statics map[string]StaticMapping
	// SessionLimit is the most sessions per thread in the default VRF (FW-03); set whenever NAT
	// is enabled (natSessions by default).
	SessionLimit uint32
	// Det is CGNAT on det44, VPP's deterministic NAT44 (FW-11, ADR-0140).
	Det DetNAT
	// N64 is NAT64 (FW-03, VPP patch 0014).
	N64 NAT64
}

// NAT64 is the nat64 configuration (FW-03; ADR-0028 addendum 2026-12-26): the agent owns all
// of it. IPv6 clients on the inside interfaces reach IPv4 hosts at addresses in the prefix
// (RFC 6052); their connections leave the outside interfaces from the pool. With VPP patch 0014
// nat64 translates only that prefix and pool and passes everything else on.
type NAT64 struct {
	Enabled bool
	Inside  map[string]bool
	Outside map[string]bool
	// Prefixes are the default table's NAT64 prefix when it is not the well-known
	// 64:ff9b::/96, which nat64 uses when none is set (at most one).
	Prefixes map[netip.Prefix]bool
	Pool     map[netip.Addr]bool
}

func (n NAT64) used() bool { return len(n.Inside)+len(n.Outside)+len(n.Prefixes)+len(n.Pool) > 0 }

// DetNAT is the det44 configuration (ADR-0140): the agent owns all of it. Inside interfaces
// translate their subscribers' traffic on input (in2out), the outside interface translates the
// replies back (out2in); VPP patch 0010 passes everything else untranslated.
type DetNAT struct {
	Enabled  bool
	Timeouts NATTimeouts
	Inside   map[string]bool
	Outside  map[string]bool
	// Maps are subscriber prefix → outside pool prefix (RFC 7422).
	Maps map[netip.Prefix]netip.Prefix
	// Limits are the sessions each subscriber of a mapping may hold, below det44's own 1000
	// (VPP patch 0012, ADR-0144); a mapping without one has 1000.
	Limits map[netip.Prefix]uint16
}

func (d DetNAT) used() bool { return len(d.Inside)+len(d.Outside)+len(d.Maps) > 0 }

// StaticMapping is one port forward.
type StaticMapping struct {
	Local, External         netip.Addr
	Proto                   uint8
	LocalPort, ExternalPort uint16
	// Identity is an identity mapping: External:ExternalPort stays the appliance's own (a VPN
	// listener on a NAT outside address), so nat44-ed does not drop it as untranslated.
	Identity bool
	// AddrOnly is a 1:1 mapping (policy type static): every protocol and port of External is
	// Local's, both ways, and Local's own connections leave with External (FW-03).
	AddrOnly bool
}

func newNAT() NAT {
	return NAT{Outputs: map[string]bool{}, Inside: map[string]bool{}, IfAddrs: map[string]bool{}, Pool: map[netip.Addr]bool{}, Statics: map[string]StaticMapping{},
		Det: DetNAT{Inside: map[string]bool{}, Outside: map[string]bool{}, Maps: map[netip.Prefix]netip.Prefix{}, Limits: map[netip.Prefix]uint16{}},
		N64: NAT64{Inside: map[string]bool{}, Outside: map[string]bool{}, Prefixes: map[netip.Prefix]bool{}, Pool: map[netip.Addr]bool{}}}
}

// used reports whether any NAT is configured.
func (n NAT) used() bool {
	return len(n.Outputs)+len(n.Inside)+len(n.IfAddrs)+len(n.Pool)+len(n.Statics) > 0
}

func (n NAT) clone() NAT {
	c := newNAT()
	c.Enabled, c.Logging, c.Forwarding, c.Timeouts, c.SessionLimit = n.Enabled, n.Logging, n.Forwarding, n.Timeouts, n.SessionLimit
	for k := range n.Outputs {
		c.Outputs[k] = true
	}
	for k := range n.Inside {
		c.Inside[k] = true
	}
	for k := range n.IfAddrs {
		c.IfAddrs[k] = true
	}
	for k := range n.Pool {
		c.Pool[k] = true
	}
	for k, v := range n.Statics {
		c.Statics[k] = v
	}
	c.Det.Enabled, c.Det.Timeouts = n.Det.Enabled, n.Det.Timeouts
	maps.Copy(c.Det.Inside, n.Det.Inside)
	maps.Copy(c.Det.Outside, n.Det.Outside)
	maps.Copy(c.Det.Maps, n.Det.Maps)
	maps.Copy(c.Det.Limits, n.Det.Limits)
	c.N64.Enabled = n.N64.Enabled
	maps.Copy(c.N64.Inside, n.N64.Inside)
	maps.Copy(c.N64.Outside, n.N64.Outside)
	maps.Copy(c.N64.Prefixes, n.N64.Prefixes)
	maps.Copy(c.N64.Pool, n.N64.Pool)
	return c
}

// NewState returns an empty state.
func NewState() *State {
	return &State{Tables: map[uint32]string{}, Interfaces: map[string]Interface{}, Routes: map[RouteKey]Route{}, ACLs: map[string][]ACLRule{}, WGPeers: map[string]WGPeer{}, IKE: map[string]IKEProfile{}, URPF: map[string]string{}, NAT: newNAT(), Flows: FlowExport{Observe: map[string]bool{}}, DPI: map[string]bool{},
		IDS: IDSMirror{Mirror: map[string]bool{}}, Zeek: IDSMirror{Mirror: map[string]bool{}}, IPS: IPSSteer{Steer: map[string]SteerMode{}}, IPSPolicy: map[AppPolicyKey]IPSPolicy{}, QoS: newQoS(), Capture: newCapture(), Shapers: map[ShaperKey]Shaper{}, SegmentOrigins: map[string][]string{}, AppRules: map[uint32]AppRule{}, Bypass: map[uint8]IPSBypass{}, AppPolicy: map[AppPolicyKey][]AppSegment{}, Down: map[string]bool{}, DHCPRouters: map[string]netip.Addr{}, RARouters: map[string]netip.Addr{}, NPT: map[string]NPTBinding{}, DHCPDNS: map[string][]netip.Addr{}, V6Dynamic: map[string][]netip.Prefix{},
		DenyLog: DenyLog{Points: map[AppPolicyKey]DenyLogPoint{}}, GfwV2: newGfwV2(), WAN: newWAN()}
}

// Clone returns a deep copy.
func (s *State) Clone() *State {
	c := NewState()
	for k, v := range s.Tables {
		c.Tables[k] = v
	}
	for k, v := range s.Interfaces {
		v.Addresses = slices.Clone(v.Addresses)
		c.Interfaces[k] = v
	}
	for k, v := range s.Routes {
		c.Routes[k] = v
	}
	for k, v := range s.ACLs {
		c.ACLs[k] = slices.Clone(v)
	}
	for k, v := range s.URPF {
		c.URPF[k] = v
	}
	c.CoPP = s.CoPP
	for k, v := range s.IKE {
		c.IKE[k] = v
	}
	for k, v := range s.WGPeers {
		v.Allowed = slices.Clone(v.Allowed)
		c.WGPeers[k] = v
	}
	c.NAT = s.NAT.clone()
	c.DHCPRelay = maps.Clone(s.DHCPRelay)
	c.DHCPRelayItfs = maps.Clone(s.DHCPRelayItfs)
	c.Flows = s.Flows.clone()
	for k := range s.DPI {
		c.DPI[k] = true
	}
	c.NoDPI = s.NoDPI
	c.QoS = s.QoS.clone()
	c.NoQoS = s.NoQoS
	c.NoQueues = s.NoQueues
	c.QueueTargets = slices.Clone(s.QueueTargets)
	c.DenyLog, c.NoGFW = s.DenyLog.clone(), s.NoGFW
	c.GfwV2, c.NoGfwV2 = s.GfwV2.clone(), s.NoGfwV2
	c.Shapers, c.NoShape = cloneShapers(s.Shapers), s.NoShape
	c.Capture, c.NoCapture = s.Capture.clone(), s.NoCapture
	c.URLDB, c.NoURLDB = s.URLDB, s.NoURLDB
	c.CustomApps, c.NoCustomApps = s.CustomApps, s.NoCustomApps
	c.Bypass, c.NoBypass = maps.Clone(s.Bypass), s.NoBypass
	c.IDS.Enabled, c.IDS.NoGSO = s.IDS.Enabled, s.IDS.NoGSO
	for k := range s.IDS.Mirror {
		c.IDS.Mirror[k] = true
	}
	c.Zeek.Enabled, c.Zeek.NoGSO = s.Zeek.Enabled, s.Zeek.NoGSO
	for k := range s.Zeek.Mirror {
		c.Zeek.Mirror[k] = true
	}
	c.IPS.Enabled, c.IPS.Memif, c.IPS.FailClosed, c.IPS.BusyFailOpen = s.IPS.Enabled, s.IPS.Memif, s.IPS.FailClosed, s.IPS.BusyFailOpen
	for k, v := range s.IPSPolicy {
		c.IPSPolicy[k] = IPSPolicy{ACL: v.ACL, Modes: slices.Clone(v.Modes), Profiles: slices.Clone(v.Profiles)}
	}
	for k, v := range s.IPS.Steer {
		c.IPS.Steer[k] = v
	}
	c.NoSteer = s.NoSteer
	for k, v := range s.AppRules {
		c.AppRules[k] = v
	}
	for k, v := range s.AppPolicy {
		c.AppPolicy[k] = slices.Clone(v)
	}
	if s.PPPoE != nil {
		p := *s.PPPoE
		c.PPPoE = &p
	}
	if s.PPPoEServer != nil {
		p := *s.PPPoEServer
		p.Interfaces = slices.Clone(p.Interfaces)
		c.PPPoEServer = &p
	}
	for k := range s.Down {
		c.Down[k] = true
	}
	maps.Copy(c.DHCPRouters, s.DHCPRouters)
	maps.Copy(c.RARouters, s.RARouters)
	maps.Copy(c.NPT, s.NPT)
	c.NoNPT = s.NoNPT
	for k, v := range s.DHCPDNS {
		c.DHCPDNS[k] = slices.Clone(v)
	}
	for k, v := range s.V6Dynamic {
		c.V6Dynamic[k] = slices.Clone(v)
	}
	c.WAN, c.NoWAN = s.WAN.clone(), s.NoWAN
	c.TLS = TLSSteer{Tap: s.TLS.Tap, Up: s.TLS.Up, Sources: slices.Clone(s.TLS.Sources), Exclude: slices.Clone(s.TLS.Exclude), FailClosed: s.TLS.FailClosed, QUIC: s.TLS.QUIC}
	c.LLDP, c.LLDPName, c.NoLLDP = maps.Clone(s.LLDP), s.LLDPName, s.NoLLDP
	c.ACLTimeouts, c.NoACLTimeouts = s.ACLTimeouts, s.NoACLTimeouts
	if s.VRRP != nil {
		c.VRRP = map[VRRPKey]VRRP{}
		for k, v := range s.VRRP {
			c.VRRP[k] = v.clone()
		}
	}
	c.NoVRRP = s.NoVRRP
	c.IPsec = s.IPsec.clone()
	c.Access = AccessState{On: s.Access.On, Allowed: slices.Clone(s.Access.Allowed)}
	for _, ra := range s.RA {
		ra.Prefixes, ra.DNS, ra.Domains = slices.Clone(ra.Prefixes), slices.Clone(ra.DNS), slices.Clone(ra.Domains)
		c.RA = append(c.RA, ra)
	}
	return c
}

func sortPrefixes(ps []netip.Prefix) {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
}

// depth orders interfaces so that parents come before children: a VLAN after its parent, a
// bridge member after its bridge.
func (s *State) depth(name string) int {
	return s.depthN(name, 0)
}

func (s *State) depthN(name string, guard int) int {
	i, ok := s.Interfaces[name]
	if !ok || guard > 8 {
		return 0
	}
	d := 0
	if i.Kind == KindVLAN || i.Kind == KindPPPoE {
		d = s.depthN(i.Parent, guard+1) + 1
	}
	if i.Bridge != "" {
		d = max(d, s.depthN(i.Bridge, guard+1)+1)
	}
	return d
}

// ordered returns interface names parents first, then by name.
func (s *State) ordered() []string {
	names := make([]string, 0, len(s.Interfaces))
	for n := range s.Interfaces {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int {
		if c := cmp.Compare(s.depth(a), s.depth(b)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return names
}

func (s *State) orderedRoutes() []Route {
	out := make([]Route, 0, len(s.Routes))
	for _, r := range s.Routes {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Route) int {
		if c := cmp.Compare(a.Table, b.Table); c != 0 {
			return c
		}
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()); c != 0 {
			return c
		}
		if c := a.NextHop.Compare(b.NextHop); c != 0 {
			return c
		}
		return cmp.Compare(a.Interface, b.Interface)
	})
	return out
}

// AccessState is network access control as compiled: whether some zone is controlled, and the
// sources allowed out of the controlled zones (authorized devices and exempt objects).
type AccessState struct {
	On      bool
	Allowed []netip.Prefix
}

// AccessChanges are the cuts (ADR-0169) for a change of access control from before to after.
// Cut are single addresses allowed before and no longer, while access control stays on.
// Uncut are single addresses allowed now and not before (all of them when before is not
// known), so a device allowed again is not held by its old cut; uncutAll is set when access
// control is off now and was on, or is not known to have been off. The agent keeps no cut
// state across restarts: what it sends is right whatever gdpi holds.
func AccessChanges(before, after AccessState, known bool) (cut, uncut []netip.Addr, uncutAll bool) {
	if !after.On {
		return nil, nil, !known || before.On
	}
	singles := func(s AccessState) []netip.Addr {
		var out []netip.Addr
		for _, p := range s.Allowed {
			if p.IsSingleIP() {
				out = append(out, p.Addr())
			}
		}
		return out
	}
	covered := func(s AccessState, a netip.Addr) bool {
		return slices.ContainsFunc(s.Allowed, func(q netip.Prefix) bool { return q.Contains(a) })
	}
	for _, a := range singles(after) {
		if !known || !before.On || !covered(before, a) {
			uncut = append(uncut, a)
		}
	}
	if known && before.On {
		for _, a := range singles(before) {
			if !covered(after, a) {
				cut = append(cut, a)
			}
		}
	}
	return cut, uncut, false
}

// OwnAddresses are the appliance's addresses on its data-plane interfaces, sorted.
func OwnAddresses(st *State) []netip.Addr {
	var out []netip.Addr
	for _, i := range st.Interfaces {
		for _, p := range i.Addresses {
			out = append(out, p.Addr())
		}
	}
	for _, ps := range st.V6Dynamic {
		for _, p := range ps {
			out = append(out, p.Addr())
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}
