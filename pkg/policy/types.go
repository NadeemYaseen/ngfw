package policy

// SchemaVersion is the current version of the policy document format.
const SchemaVersion = 1

// Policy is a complete security policy for one appliance (or a compiled policy
// package in Gencore Central).
type Policy struct {
	SchemaVersion  int             `json:"schema_version" jsonschema:"required,minimum=1,description=Policy document format version"`
	Zones          []Zone          `json:"zones" jsonschema:"required,description=Security zones; every interface belongs to exactly one zone"`
	AddressObjects []AddressObject `json:"address_objects,omitempty"`
	ServiceObjects []ServiceObject `json:"service_objects,omitempty"`
	AppObjects     []AppObject     `json:"app_objects,omitempty"`
	Schedules      []Schedule      `json:"schedules,omitempty"`
	// BandwidthProfiles are the limits allow rules refer to (ADR-0057).
	BandwidthProfiles []BandwidthProfile `json:"bandwidth_profiles,omitempty"`
	// Queues limit clients wherever their connections go (ADR-0066 §1).
	Queues   []Queue   `json:"queues,omitempty" jsonschema:"description=Bandwidth limits per client\\, network or user; the most specific queue of a connection's initiator applies"`
	Rules    []Rule    `json:"rules" jsonschema:"description=Ordered firewall rules; first match wins"`
	NATRules []NATRule `json:"nat_rules,omitempty" jsonschema:"description=Ordered NAT rules; first match wins per NAT type"`
	// WANRules are policy routes over the multi-WAN links (ADR-0073 §3).
	WANRules []WANRule `json:"wan_rules,omitempty" jsonschema:"description=Ordered policy routes: Internet connections that match go by the rule's link; first match wins"`
	Defaults Defaults  `json:"defaults"`
}

// Action is a firewall verdict.
type Action string

const (
	ActionAllow  Action = "allow"
	ActionDeny   Action = "deny"   // silent drop
	ActionReject Action = "reject" // drop with TCP RST / ICMP unreachable
)

// LogMode selects which session events a rule logs.
type LogMode string

const (
	LogNone  LogMode = "none"
	LogStart LogMode = "start"
	LogEnd   LogMode = "end"
	LogBoth  LogMode = "both"
)

// AnyZone is the wildcard accepted in Rule.From/To and NATMatch zones.
const AnyZone = "any"

// Zone groups interfaces that share a trust level.
type Zone struct {
	Name            string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Description     string   `json:"description,omitempty"`
	Interfaces      []string `json:"interfaces,omitempty" jsonschema:"description=Logical interface names (e.g. eth1\\, eth1.100\\, bond0\\, wg0)"`
	IntraZoneAction Action   `json:"intra_zone_action,omitempty" jsonschema:"enum=allow,enum=deny,enum=reject,default=allow,description=Verdict for traffic between interfaces of the same zone when no rule matches"`
	// Protection drops spoofed and impossible source addresses arriving on the zone (FW-06).
	Protection *ZoneProtection `json:"protection,omitempty"`
}

// ZoneProtection is a zone's protection against spoofed traffic (FW-06, ADR-0041).
type ZoneProtection struct {
	// AntiSpoofing enables reverse-path filtering on the zone's interfaces: strict drops a packet
	// whose source is not routed back through the interface it arrived on; loose drops one whose
	// source has no route at all.
	AntiSpoofing string `json:"anti_spoofing,omitempty" jsonschema:"enum=strict,enum=loose,description=Reverse-path filtering (uRPF): strict for single-homed zones\\, loose for multi-homed ones"`
	// BlockBogons drops sources that never appear on a network (RFC 6890 special-purpose ranges:
	// this-network, loopback, link-local IPv4, documentation, benchmarking, multicast, reserved).
	BlockBogons bool `json:"block_bogons,omitempty" jsonschema:"description=Drop special-purpose source addresses (RFC 6890): loopback\\, documentation\\, multicast\\, reserved"`
	// BlockPrivate drops private sources (RFC 1918, shared address space RFC 6598, ULA): for an
	// Internet zone whose upstream does not itself use private addresses.
	BlockPrivate bool `json:"block_private,omitempty" jsonschema:"description=Drop private source addresses (RFC 1918\\, RFC 6598\\, IPv6 ULA); only for zones facing the public Internet"`
	// Flood limits new connections arriving on the zone and the sessions one source may hold
	// (ADR-0134). It needs the session firewall v2, which then runs in at least shadow mode.
	Flood *FloodProtection `json:"flood,omitempty"`
}

// FloodProtection is a zone's protection against connection floods (FW-06, ADR-0134).
type FloodProtection struct {
	SYN  *FloodThreshold `json:"syn,omitempty" jsonschema:"description=New TCP connections (SYN packets) per second"`
	UDP  *FloodThreshold `json:"udp,omitempty" jsonschema:"description=New UDP sessions per second"`
	ICMP *FloodThreshold `json:"icmp,omitempty" jsonschema:"description=New ICMP and ICMPv6 sessions per second"`
	// MaxSessionsPerSource caps the concurrent sessions one source address opens from the zone.
	MaxSessionsPerSource uint32 `json:"max_sessions_per_source,omitempty" jsonschema:"minimum=1,maximum=1000000,description=Concurrent sessions one source address may hold; new ones beyond are dropped"`
}

// FloodThreshold is a rate of new connections per second arriving on a zone. Above activate,
// new connections are dropped at random (random early drop), more the nearer the rate is to
// maximum; above maximum, all are. Alarm only raises the zone's flood alarm.
type FloodThreshold struct {
	Alarm    uint32 `json:"alarm,omitempty" jsonschema:"maximum=100000000,description=Rate that raises the alarm (0: none)"`
	Activate uint32 `json:"activate,omitempty" jsonschema:"maximum=100000000,description=Rate from which new connections are dropped at random (default: maximum)"`
	Maximum  uint32 `json:"maximum" jsonschema:"required,minimum=1,maximum=100000000,description=Rate above which every new connection is dropped"`
}

// AddressType enumerates address object kinds.
type AddressType string

const (
	AddressPrefix AddressType = "prefix" // CIDR, IPv4 or IPv6
	AddressRange  AddressType = "range"  // "a.b.c.d-e.f.g.h"
	AddressFQDN   AddressType = "fqdn"   // resolved periodically by the agent
	AddressGeo    AddressType = "geo"    // ISO 3166-1 alpha-2 country codes
	AddressGroup  AddressType = "group"  // members reference other address objects
	AddressMAC    AddressType = "mac"    // devices by MAC address, resolved to their current addresses (FW-13)
	AddressFeed   AddressType = "feed"   // the current networks of threat-intelligence IP feeds (security.feeds, ADR-0088)
)

// AddressObject is a named set of addresses.
type AddressObject struct {
	Name        string      `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,64}$"`
	Description string      `json:"description,omitempty"`
	Type        AddressType `json:"type" jsonschema:"required,enum=prefix,enum=range,enum=fqdn,enum=geo,enum=group,enum=mac,enum=feed"`
	Values      []string    `json:"values,omitempty" jsonschema:"description=Prefixes\\, ranges\\, FQDNs\\, country codes\\, MAC addresses or IP feed names depending on type"`
	Members     []string    `json:"members,omitempty" jsonschema:"description=Names of member address objects (type=group)"`
}

// Protocol enumerates L4 protocols for service objects.
type Protocol string

const (
	ProtoTCP   Protocol = "tcp"
	ProtoUDP   Protocol = "udp"
	ProtoSCTP  Protocol = "sctp"
	ProtoICMP  Protocol = "icmp"
	ProtoICMP6 Protocol = "icmp6"
	ProtoAny   Protocol = "any"
	ProtoGroup Protocol = "group"
)

// ServiceObject is a named L4 service or a group of services.
type ServiceObject struct {
	Name        string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,64}$"`
	Description string   `json:"description,omitempty"`
	Protocol    Protocol `json:"protocol" jsonschema:"required,enum=tcp,enum=udp,enum=sctp,enum=icmp,enum=icmp6,enum=any,enum=group"`
	Ports       string   `json:"ports,omitempty" jsonschema:"description=Destination port spec for tcp/udp/sctp e.g. 80\\,443\\,1000-2000; empty means any"`
	SourcePorts string   `json:"source_ports,omitempty" jsonschema:"description=Optional source port spec"`
	ICMPType    *uint8   `json:"icmp_type,omitempty"`
	ICMPCode    *uint8   `json:"icmp_code,omitempty"`
	Members     []string `json:"members,omitempty" jsonschema:"description=Names of member service objects (protocol=group)"`
}

// PortRange is an inclusive port interval.
type PortRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// MaxWebCategories is the most distinct URL categories app objects may name: the data plane
// keeps a flow's categories in a 64-bit mask (ADR-0089).
const MaxWebCategories = 64

// AppObject names applications and categories as classified by the DPI engine.
type AppObject struct {
	Name        string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,64}$"`
	Description string   `json:"description,omitempty"`
	Apps        []string `json:"apps,omitempty" jsonschema:"description=DPI application names (nDPI protocol names\\, e.g. TLS.YouTube)"`
	Categories  []string `json:"categories,omitempty" jsonschema:"description=DPI categories (e.g. Streaming\\, SocialNetwork)"`
	// WebCategories are URL categories of the site a flow goes to (ADR-0089): UT1 list names
	// such as gambling or adult, looked up by the flow's TLS/QUIC server name or HTTP host.
	WebCategories []string `json:"web_categories,omitempty" jsonschema:"description=URL categories (UT1 list names\\, e.g. gambling\\, adult; feed-<name> for a domain feed in security.feeds)"`
}

// Weekday is a three-letter lowercase weekday abbreviation (mon..sun).
type Weekday string

// Recurring is a weekly schedule window in the appliance local time zone.
type Recurring struct {
	Days  []Weekday `json:"days" jsonschema:"required,minItems=1,enum=mon,enum=tue,enum=wed,enum=thu,enum=fri,enum=sat,enum=sun"`
	Start string    `json:"start" jsonschema:"required,pattern=^([01][0-9]|2[0-3]):[0-5][0-9]$,description=HH:MM local time"`
	End   string    `json:"end" jsonschema:"required,pattern=^([01][0-9]|2[0-3]):[0-5][0-9]$,description=HH:MM local time; may be earlier than start to wrap midnight"`
}

// Absolute is a one-off window in RFC 3339.
type Absolute struct {
	Start string `json:"start" jsonschema:"required,format=date-time"`
	End   string `json:"end" jsonschema:"required,format=date-time"`
}

// BandwidthScope says who shares a bandwidth profile's budget (ADR-0057 §1).
type BandwidthScope string

const (
	BandwidthPerRule   BandwidthScope = "rule"   // one budget for all connections of the rule
	BandwidthPerUser   BandwidthScope = "user"   // one per logged-in user; per address without a login
	BandwidthPerClient BandwidthScope = "client" // one per initiating address
)

// MaxBandwidthKbps bounds a profile's rates (400 Gbit/s).
const MaxBandwidthKbps = 400_000_000

// Priority is a shaper class (ADR-0059), in priority order.
type Priority string

const (
	PriorityVoice      Priority = "voice"
	PriorityVideo      Priority = "video"
	PriorityBestEffort Priority = "best_effort"
	PriorityBulk       Priority = "bulk"
)

// Priorities lists the classes in the shaper's tin order.
var Priorities = []Priority{PriorityVoice, PriorityVideo, PriorityBestEffort, PriorityBulk}

// BandwidthProfile limits the connections of the allow rules that refer to it, in each
// direction. Upload is the direction from the side that opened the connection.
type BandwidthProfile struct {
	Name         string         `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,64}$"`
	Description  string         `json:"description,omitempty"`
	DownloadKbps uint32         `json:"download_kbps,omitempty" jsonschema:"maximum=400000000,description=Limit towards the side that opened the connection, in kbit/s; 0 means unlimited"`
	UploadKbps   uint32         `json:"upload_kbps,omitempty" jsonschema:"maximum=400000000,description=Limit from the side that opened the connection, in kbit/s; 0 means unlimited"`
	Per          BandwidthScope `json:"per,omitempty" jsonschema:"enum=rule,enum=user,enum=client,default=rule,description=Who shares the budget: the whole rule, each user, or each client address"`
}

// QueueScope says who shares a queue's budget (ADR-0066 §1).
type QueueScope string

const (
	QueuePerClient QueueScope = "client" // each client address its own budget (the usual case)
	QueuePerUser   QueueScope = "user"   // each logged-in user one budget over all their devices
	QueueShared    QueueScope = "shared" // one budget for everything the queue covers
)

// AnyClient as a queue's address target means every client of the queue's zones.
const AnyClient = "any"

// MaxQueues bounds the number of queues.
const MaxQueues = 512

// Queue limits the bandwidth of the clients it targets, whatever rule lets their connections
// through (ADR-0066 §1). A connection belongs to the most specific queue that covers the
// address that opened it: a user's address, then the longest matching prefix. Upload is the
// direction from that client.
type Queue struct {
	Name        string `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,64}$"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	// Addresses are address objects (prefixes, ranges, groups of them), or "any" with Zones.
	Addresses []string `json:"addresses,omitempty" jsonschema:"description=Address object names (prefixes\\, ranges\\, groups)\\, or \"any\" for every client of the zones"`
	// Zones are the zones whose networks "any" covers.
	Zones []string `json:"zones,omitempty" jsonschema:"description=With addresses \"any\": the zones whose client networks the queue covers"`
	// Users are user or group identities (ADR-0050): the addresses they are logged in at.
	Users        []string   `json:"users,omitempty" jsonschema:"description=User or group identities; the queue follows their logins"`
	DownloadKbps uint32     `json:"download_kbps,omitempty" jsonschema:"maximum=400000000,description=Limit towards the client\\, in kbit/s; 0 means unlimited"`
	UploadKbps   uint32     `json:"upload_kbps,omitempty" jsonschema:"maximum=400000000,description=Limit from the client\\, in kbit/s; 0 means unlimited"`
	Per          QueueScope `json:"per,omitempty" jsonschema:"enum=client,enum=user,enum=shared,default=client,description=Who shares the budget: each client address\\, each user\\, or everything the queue covers"`
}

// Schedule constrains when a rule is active. Exactly one of Recurring or Absolute is set.
type Schedule struct {
	Name        string     `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_.-]{1\\,64}$"`
	Description string     `json:"description,omitempty"`
	Recurring   *Recurring `json:"recurring,omitempty"`
	Absolute    *Absolute  `json:"absolute,omitempty"`
}

// Rule is one firewall policy rule between zone sets.
type Rule struct {
	ID             string   `json:"id" jsonschema:"required,format=uuid,description=Stable UUID; survives reordering and renames"`
	Name           string   `json:"name" jsonschema:"required,minLength=1,maxLength=128"`
	Enabled        bool     `json:"enabled"`
	From           []string `json:"from" jsonschema:"required,minItems=1,description=Source zone names or \"any\""`
	To             []string `json:"to" jsonschema:"required,minItems=1,description=Destination zone names or \"any\""`
	Src            []string `json:"src,omitempty" jsonschema:"description=Source address object names; empty means any"`
	Dst            []string `json:"dst,omitempty" jsonschema:"description=Destination address object names; empty means any"`
	Services       []string `json:"services,omitempty" jsonschema:"description=Service object names; empty means any"`
	Apps           []string `json:"apps,omitempty" jsonschema:"description=App object names; empty means any application"`
	Users          []string `json:"users,omitempty" jsonschema:"description=User or group identities; empty means any user"`
	Schedule       string   `json:"schedule,omitempty" jsonschema:"description=Schedule object name; empty means always"`
	Action         Action   `json:"action" jsonschema:"required,enum=allow,enum=deny,enum=reject"`
	Log            LogMode  `json:"log,omitempty" jsonschema:"enum=none,enum=start,enum=end,enum=both,default=none"`
	IPSProfile     string   `json:"ips_profile,omitempty" jsonschema:"description=IDS/IPS profile name (IDS-08); empty means no inspection"`
	CaptureProfile string   `json:"capture_profile,omitempty" jsonschema:"description=Packet capture profile name (CAP-01)"`
	RateLimitKbps  uint32   `json:"rate_limit_kbps,omitempty" jsonschema:"description=Shared limit of the rule in each direction, in kbit/s; 0 means unlimited. Shorthand for a bandwidth profile with per rule"`
	// BandwidthProfile names the rule's limits (ADR-0057); not with RateLimitKbps.
	BandwidthProfile string `json:"bandwidth_profile,omitempty" jsonschema:"description=Bandwidth profile name; empty means unlimited"`
	DSCP             *uint8 `json:"dscp,omitempty" jsonschema:"minimum=0,maximum=63,description=Rewrite DSCP of matching traffic"`
	// Priority places the rule's connections in a shaper class (ADR-0059) without rewriting
	// their DSCP.
	Priority    Priority `json:"priority,omitempty" jsonschema:"enum=voice,enum=video,enum=best_effort,enum=bulk,description=Class on shaped interfaces (network.shapers); empty: the packet's DSCP decides"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// NATType enumerates NAT rule kinds.
type NATType string

const (
	NATSource NATType = "snat"   // source NAT (masquerade / pool)
	NATDest   NATType = "dnat"   // destination NAT / port forward
	NATStatic NATType = "static" // 1:1 bidirectional
	NAT64     NATType = "nat64"  // IPv6 clients to IPv4 servers
	NATCGNAT  NATType = "cgnat"  // carrier-grade NAT: deterministic port blocks per subscriber (FW-11)
)

// NATMatch selects the traffic a NAT rule applies to.
type NATMatch struct {
	FromZone string `json:"from_zone,omitempty" jsonschema:"description=Ingress zone or \"any\""`
	ToZone   string `json:"to_zone,omitempty" jsonschema:"description=Egress zone or \"any\""`
	Src      string `json:"src,omitempty" jsonschema:"description=Source address object; empty means any"`
	Dst      string `json:"dst,omitempty" jsonschema:"description=Destination address object (for dnat: the public address)"`
	Service  string `json:"service,omitempty" jsonschema:"description=Service object; for dnat the public port(s)"`
}

// NATTranslate describes the rewrite.
type NATTranslate struct {
	Address   string     `json:"address,omitempty" jsonschema:"description=Single IP address (dnat/static target\\, or snat address)"`
	Pool      string     `json:"pool,omitempty" jsonschema:"description=Address object (prefix/range) used as snat pool or nat64 pool"`
	Interface string     `json:"interface,omitempty" jsonschema:"description=Use the egress interface address (snat masquerade)"`
	Port      uint16     `json:"port,omitempty" jsonschema:"description=Translated destination port (dnat)"`
	PortRange *PortRange `json:"port_range,omitempty" jsonschema:"description=Port range for snat pool allocation"`
}

// NATRule is one NAT policy entry.
type NATRule struct {
	ID        string       `json:"id" jsonschema:"required,format=uuid"`
	Name      string       `json:"name" jsonschema:"required,minLength=1,maxLength=128"`
	Enabled   bool         `json:"enabled"`
	Type      NATType      `json:"type" jsonschema:"required,enum=snat,enum=dnat,enum=static,enum=nat64,enum=cgnat"`
	Match     NATMatch     `json:"match"`
	Translate NATTranslate `json:"translate"`
	// CGNAT holds a cgnat rule's per-subscriber settings (FW-11, ADR-0140).
	CGNAT       *CGNATOptions `json:"cgnat,omitempty"`
	Description string        `json:"description,omitempty"`
}

// CGNATOptions are a cgnat rule's per-subscriber settings (ADR-0140). A cgnat rule maps the
// subscriber prefix (match.src) deterministically onto the outside pool (translate.pool), RFC
// 7422: each subscriber owns a fixed block of ports on one pool address, so the mapping itself is
// the log and no per-session records are needed.
type CGNATOptions struct {
	// PortsPerSubscriber, when set, must equal the block size the prefixes give (64512 divided by
	// the sharing ratio, subscribers per pool address); it guards against a pool of the wrong size.
	PortsPerSubscriber uint16 `json:"ports_per_subscriber,omitempty" jsonschema:"maximum=64512,description=Expected ports per subscriber (the block size); must match what the subscriber prefix and pool give"`
	// SessionLimit caps the concurrent sessions of one subscriber; the data plane holds at most
	// 1000 (det44). Below 1000 it is enforced by gfw v2's per-source limit on the subscriber zone.
	SessionLimit uint16 `json:"session_limit,omitempty" jsonschema:"maximum=1000,description=Concurrent sessions per subscriber (1 to 1000); empty: 1000"`
}

// WANRule sends the Internet connections it matches by one multi-WAN link (ADR-0073 §3). The
// links are the appliance configuration's network.multi_wan.links.
type WANRule struct {
	ID       string   `json:"id" jsonschema:"required,format=uuid"`
	Name     string   `json:"name" jsonschema:"required,minLength=1,maxLength=128"`
	Enabled  bool     `json:"enabled"`
	Src      []string `json:"src,omitempty" jsonschema:"description=Source address object names (devices by MAC too); empty means any"`
	Dst      []string `json:"dst,omitempty" jsonschema:"description=Destination address object names; empty means any"`
	Services []string `json:"services,omitempty" jsonschema:"description=Service object names; empty means any"`
	Users    []string `json:"users,omitempty" jsonschema:"description=User or group identities: their logged-in devices; empty means any user"`
	// Link is the name of a network.multi_wan link.
	Link        string      `json:"link" jsonschema:"required,minLength=1,description=The link the connections take"`
	Fallback    WANFallback `json:"fallback,omitempty" jsonschema:"enum=other_links,enum=none,default=other_links,description=While the link is down: use the other links\\, or drop the connections"`
	Description string      `json:"description,omitempty"`
}

// WANFallback is what a policy route does while its link is down.
type WANFallback string

const (
	WANFallbackOtherLinks WANFallback = "other_links"
	WANFallbackNone       WANFallback = "none"
)

// Defaults apply when no rule matches.
type Defaults struct {
	InterZoneAction Action  `json:"inter_zone_action" jsonschema:"required,enum=allow,enum=deny,enum=reject,default=deny"`
	Log             LogMode `json:"log,omitempty" jsonschema:"enum=none,enum=start,enum=end,enum=both,default=none"`
	// SessionTimeouts are how long an idle connection is kept (ADR-0065).
	SessionTimeouts *SessionTimeouts `json:"session_timeouts,omitempty"`
	// DisabledALGs turns application-level gateways off (ADR-0138); FTP and TFTP are on.
	DisabledALGs []string `json:"disabled_algs,omitempty" jsonschema:"uniqueItems=true,description=ALGs turned off: ftp\\, tftp. An ALG lets the data connection its control connection announces through (FTP PORT/PASV\\, a TFTP server's answer)"`
	// NATSessionLimit caps the NAT translation table per data-plane thread (FW-03); when it is
	// full, new connections that need NAT are dropped and existing ones go on. Zero or absent:
	// the table size.
	NATSessionLimit uint32 `json:"nat_session_limit,omitempty" jsonschema:"minimum=0,maximum=262144,description=Most NAT sessions per data-plane thread (1000 to 262144); empty: the table size\\, 262144"`
}

// The ALGs (ADR-0138).
const (
	ALGFTP  = "ftp"
	ALGTFTP = "tftp"
)

// NAT session limit bounds (FW-03): the nat44-ed table holds MaxNATSessions per thread.
const (
	MinNATSessions = 1000
	MaxNATSessions = 1 << 18
)

// SessionTimeouts are the idle times, in seconds, after which the data plane forgets a
// connection and its translation (ADR-0065). Zero or absent: the default.
type SessionTimeouts struct {
	TCPEstablished uint32 `json:"tcp_established,omitempty" jsonschema:"minimum=0,maximum=86400,default=7440,description=Idle TCP connection (seconds; 60 to 86400; RFC 5382 minimum 7440)"`
	TCPClosing     uint32 `json:"tcp_closing,omitempty" jsonschema:"minimum=0,maximum=3600,default=240,description=TCP connection being opened or closed (seconds; 10 to 3600; RFC 5382 minimum 240)"`
	UDP            uint32 `json:"udp,omitempty" jsonschema:"minimum=0,maximum=3600,default=120,description=UDP flow (seconds; 10 to 3600; RFC 4787 minimum 120)"`
	ICMP           uint32 `json:"icmp,omitempty" jsonschema:"minimum=0,maximum=600,default=60,description=ICMP query such as a ping (seconds; 5 to 600; RFC 5508 minimum 60)"`
}

// Session timeout defaults (ADR-0065 addendum), in seconds: the minimums of the NAT
// behavioural RFCs (5382 REQ-5 for TCP, 4787 REQ-5 for UDP, 5508 REQ-1 for ICMP), so the
// defaults are compliant and as short as compliance allows.
const (
	DefaultTCPEstablished = 7440
	DefaultTCPClosing     = 240
	DefaultUDP            = 120
	DefaultICMP           = 60
)

// Resolved returns the timeouts with defaults for the unset ones; t may be nil.
func (t *SessionTimeouts) Resolved() SessionTimeouts {
	out := SessionTimeouts{DefaultTCPEstablished, DefaultTCPClosing, DefaultUDP, DefaultICMP}
	if t == nil {
		return out
	}
	for _, f := range []struct {
		v   uint32
		dst *uint32
	}{{t.TCPEstablished, &out.TCPEstablished}, {t.TCPClosing, &out.TCPClosing}, {t.UDP, &out.UDP}, {t.ICMP, &out.ICMP}} {
		if f.v != 0 {
			*f.dst = f.v
		}
	}
	return out
}
