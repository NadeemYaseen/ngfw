package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// FirewallSource is the live firewall state of the data plane (FW-05, ADR-0030).
type FirewallSource interface {
	// RuleHits returns per-rule counters since VPP started, in policy order.
	RuleHits(ctx context.Context) ([]RuleHit, error)
	// Connections returns live connections the data plane tracks with their translations.
	Connections(ctx context.Context) ([]Connection, error)
	// CloseConnection ends one tracked connection.
	CloseConnection(ctx context.Context, c ConnectionKey) error
	// Inspection returns the state of inspection through gsteer (ADR-0035).
	Inspection(ctx context.Context) (Inspection, error)
	// VPN returns the live state of IPsec connections and WireGuard peers.
	VPN(ctx context.Context) (VPNStatus, error)
	// DenyLog returns the state and counters of denied-connection logging (ADR-0056).
	DenyLog(ctx context.Context) (DenyLogStatus, error)
	// Bandwidth returns the bandwidth limits in force and their counters (ADR-0057).
	Bandwidth(ctx context.Context) (BandwidthStatus, error)
	// GfwV2 returns gfw v2's state, counters and latest denials (ADR-0130).
	GfwV2(ctx context.Context) (GfwV2Status, error)
	// GfwV2Sessions lists up to max live connections gfw v2 judged.
	GfwV2Sessions(ctx context.Context, max int) ([]GfwV2Connection, error)
}

// GfwV2Status is the session firewall v2 (ADR-0130): in shadow mode it judges every
// connection beside the enforcing firewall and records what it would deny.
type GfwV2Status struct {
	Available   bool   `json:"available" jsonschema:"description=VPP's gfw has v2 and SFDP is loaded"`
	Mode        string `json:"mode" jsonschema:"enum=off,enum=shadow,enum=enforce"`
	MaxSessions uint32 `json:"max_sessions" jsonschema:"description=Size of the session table"`
	// Counters since VPP started.
	Judged       uint64 `json:"judged" jsonschema:"description=Connections judged (once each\\, again after a policy change)"`
	AllowRule    uint64 `json:"allow_rule"`
	AllowDefault uint64 `json:"allow_default"`
	DenyRule     uint64 `json:"deny_rule"`
	DenyDefault  uint64 `json:"deny_default"`
	ToAppliance  uint64 `json:"to_appliance" jsonschema:"description=Connections to the appliance's own addresses"`
	NoZone       uint64 `json:"no_zone" jsonschema:"description=Connections whose destination zone was not found (no route or an unzoned interface): denied by default"`
	Rejudged     uint64 `json:"rejudged" jsonschema:"description=Live connections judged again after policy changes"`
	// Packets v2 does not judge and leaves to the current firewall: ICMP errors, fragments,
	// other protocols (ICMPv6 neighbour discovery among them), and when the table is full.
	Unjudged GfwV2Unjudged `json:"unjudged"`
	// Flood is the zones' flood protection and its state (FW-06, ADR-0134).
	Flood []ZoneFlood `json:"flood"`
	// ALG counts the ALGs' data connections (ADR-0138).
	ALG GfwV2ALG `json:"alg"`
	// DenyState counts TCP connections refused because their first packet was not a SYN (out
	// of state; ADR-0139).
	DenyState uint64 `json:"deny_state"`
	// Stateless counts, when v2 enforces, the packets without a session judged one by one
	// (other protocols, fragments; ADR-0139).
	Stateless GfwV2Stateless `json:"stateless"`
	// Denied are the latest connections denied (in shadow mode: that would have been), up to 64
	// per worker, newest last.
	Denied []GfwV2Connection `json:"denied"`
}

// ZoneFlood is a zone's flood protection: thresholds as configured, and since VPP started.
type ZoneFlood struct {
	Zone                 string     `json:"zone"`
	SYN                  FloodClass `json:"syn"`
	UDP                  FloodClass `json:"udp"`
	ICMP                 FloodClass `json:"icmp"`
	MaxSessionsPerSource uint32     `json:"max_sessions_per_source,omitempty"`
	SourceDrops          uint64     `json:"source_drops" jsonschema:"description=New sessions refused: their source held max_sessions_per_source"`
}

// FloodClass is one class of new connections arriving on a zone; Maximum 0 means off.
type FloodClass struct {
	Alarm    uint32 `json:"alarm,omitempty"`
	Activate uint32 `json:"activate,omitempty"`
	Maximum  uint32 `json:"maximum,omitempty"`
	Rate     uint32 `json:"rate" jsonschema:"description=New connections per second now"`
	Alarming bool   `json:"alarming" jsonschema:"description=The rate passed the alarm threshold in the last 10 seconds"`
	Dropped  uint64 `json:"dropped" jsonschema:"description=New connections dropped (at random above activate\\, all above maximum)"`
}

// GfwV2ALG counts what the FTP and TFTP ALGs did since VPP started.
type GfwV2ALG struct {
	Expected uint64 `json:"expected" jsonschema:"description=Data connections a control connection announced"`
	Allowed  uint64 `json:"allowed" jsonschema:"description=Data connections allowed only because they were announced"`
	Refused  uint64 `json:"refused" jsonschema:"description=Announcements naming another address than the control connection's (FTP bounce)"`
}

// GfwV2Stateless counts packets judged without a session while v2 enforces.
type GfwV2Stateless struct {
	Judged uint64 `json:"judged"`
	Denied uint64 `json:"denied"`
}

// GfwV2Unjudged counts packets gfw v2 passes to the current firewall without a verdict.
type GfwV2Unjudged struct {
	ICMPErrors uint64 `json:"icmp_errors"`
	Fragments  uint64 `json:"fragments"`
	Other      uint64 `json:"other"`
	TableFull  uint64 `json:"table_full" jsonschema:"description=Non-zero means the session table is too small for the traffic"`
}

// GfwV2Connection is a connection as gfw v2 judged it.
type GfwV2Connection struct {
	Src      string    `json:"src" jsonschema:"description=address:port of the side that opened it"`
	Dst      string    `json:"dst"`
	Proto    uint8     `json:"proto"`
	SrcZone  string    `json:"src_zone"`
	DstZone  string    `json:"dst_zone"`
	Verdict  string    `json:"verdict" jsonschema:"enum=allow,enum=deny"`
	Origin   string    `json:"origin" jsonschema:"description=The rule id\\, default / intra:<zone> for the zone default\\, alg for a data connection an ALG let through\\, or state for a TCP connection not opened by a SYN"`
	RuleName string    `json:"rule_name,omitempty"`
	State    string    `json:"state,omitempty" jsonschema:"description=Sessions only: embryonic\\, established or time-wait"`
	At       time.Time `json:"at" jsonschema:"description=When it was judged"`
}

func (s *Server) handleGfwV2(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	st, err := fw.GfwV2(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	if st.Denied == nil {
		st.Denied = []GfwV2Connection{}
	}
	if st.Flood == nil {
		st.Flood = []ZoneFlood{}
	}
	return st, nil
}

// GfwV2Sessions is a page of gfw v2's live connections.
type GfwV2Sessions struct {
	Sessions  []GfwV2Connection `json:"sessions"`
	Truncated bool              `json:"truncated" jsonschema:"description=More connections exist than limit"`
}

func (s *Server) handleGfwV2Sessions(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	limit := 1000
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100000 {
			return nil, errf(http.StatusBadRequest, "request.invalid", "limit must be 1 to 100000")
		}
		limit = n
	}
	cs, err := fw.GfwV2Sessions(r.Context(), limit+1)
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	out := GfwV2Sessions{Sessions: cs}
	if len(cs) > limit {
		out.Sessions, out.Truncated = cs[:limit], true
	}
	if out.Sessions == nil {
		out.Sessions = []GfwV2Connection{}
	}
	return out, nil
}

// BandwidthStatus is the bandwidth limits and DSCP marking the data plane enforces (ADR-0057).
type BandwidthStatus struct {
	Available bool             `json:"available" jsonschema:"description=VPP's gdpi can limit and mark; without it, rules with limits are enforced without them"`
	Classes   []BandwidthClass `json:"classes"`
}

// BandwidthClass is one set of limits in force: a bandwidth profile (of one rule, for per-rule
// profiles) with a DSCP value. Counters are since the class was last set; [0] is upload (from
// the side that opened the connection), [1] download.
type BandwidthClass struct {
	Name           string          `json:"name" jsonschema:"description=The bandwidth profile, or the rule's rate_limit_kbps, or DSCP n, or queue <name>"`
	Queue          string          `json:"queue,omitempty" jsonschema:"description=Set for a queue's class (policy.queues\\, ADR-0066): the queue's name"`
	Per            string          `json:"per" jsonschema:"enum=rule,enum=user,enum=client"`
	DSCP           *uint8          `json:"dscp,omitempty"`
	UploadKbps     uint32          `json:"upload_kbps" jsonschema:"description=0 means unlimited"`
	DownloadKbps   uint32          `json:"download_kbps" jsonschema:"description=0 means unlimited"`
	Rules          []BandwidthRule `json:"rules"`
	Budgets        uint32          `json:"budgets" jsonschema:"description=Budgets in use: 1 for a per-rule profile, else one per active user or client"`
	PassedPackets  [2]uint64       `json:"passed_packets"`
	PassedBytes    [2]uint64       `json:"passed_bytes"`
	DroppedPackets [2]uint64       `json:"dropped_packets"`
	DroppedBytes   [2]uint64       `json:"dropped_bytes"`
}

// BandwidthRule is a policy rule that uses a class.
type BandwidthRule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Server) handleBandwidth(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	st, err := fw.Bandwidth(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	if st.Classes == nil {
		st.Classes = []BandwidthClass{}
	}
	return st, nil
}

// DenyLogStatus is gfw's logging of denied connections (ADR-0056): its limits and, since VPP
// started, what happened to the packets the firewall dropped.
type DenyLogStatus struct {
	Available        bool   `json:"available" jsonschema:"description=VPP has the gfw plugin; without it denies are enforced but not logged"`
	Enabled          bool   `json:"enabled" jsonschema:"description=Some rule (or defaults.log) logs denied connections"`
	ExportReady      bool   `json:"export_ready" jsonschema:"description=Records can be sent: the flow export is configured"`
	RecordsPerSecond uint32 `json:"records_per_second" jsonschema:"description=Record budget for the appliance"`
	DedupeMs         uint32 `json:"dedupe_ms" jsonschema:"description=An attempt (5-tuple, interface, direction) is recorded once per this time"`
	ACLDrops         uint64 `json:"acl_drops" jsonschema:"description=Packets the firewall policy dropped"`
	Logged           uint64 `json:"logged" jsonschema:"description=Denied attempts recorded"`
	Deduplicated     uint64 `json:"deduplicated" jsonschema:"description=Drops of an attempt already recorded (retransmissions)"`
	RateLimited      uint64 `json:"rate_limited" jsonschema:"description=Attempts not recorded: over the record budget"`
	NotLogged        uint64 `json:"not_logged" jsonschema:"description=Drops by rules that do not log"`
	InspectSkipped   uint64 `json:"inspect_skipped" jsonschema:"description=Drops not inspected: over the inspection budget (a flood)"`
	Unexported       uint64 `json:"unexported" jsonschema:"description=Records not sent: no flow export"`
}

func (s *Server) handleDenyLog(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	st, err := fw.DenyLog(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	return st, nil
}

// VPNStatus is the live state of the tunnels (ADR-0040, ADR-0077).
type VPNStatus struct {
	IPsec     []IPsecConnStatus `json:"ipsec"`
	WireGuard []WGPeerStatus    `json:"wireguard"`
	// IPsecClients are the remote-access users connected now (vpn.ipsec_remote_access).
	IPsecClients []IPsecClient `json:"ipsec_clients"`
	// IPsecProblems are why IPsec connections cannot be up (strongSwan not running, an SA the
	// data plane cannot carry).
	IPsecProblems []string  `json:"ipsec_problems"`
	At            time.Time `json:"at"`
}

// IPsecConnStatus is one site-to-site IPsec connection.
type IPsecConnStatus struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Up        bool   `json:"up" jsonschema:"description=An IKE SA and its child SA are established and carried by the data plane"`
	State     string `json:"state" jsonschema:"description=strongSwan's state of the connection: INSTALLED (up)\\, IKE-CONNECTING or down"`
	Remote    string `json:"remote,omitempty" jsonschema:"description=The peer's address in use"`
	// EstablishedSeconds is the age of the IKE SA.
	EstablishedSeconds int64 `json:"established_seconds,omitempty"`
}

// IPsecClient is one connected remote-access user.
type IPsecClient struct {
	User               string `json:"user"`
	Address            string `json:"address" jsonschema:"description=The address the client was given from the pool"`
	Remote             string `json:"remote" jsonschema:"description=Where the client connects from"`
	EstablishedSeconds int64  `json:"established_seconds"`
}

// IPsecCA is the certificate remote-access clients trust (ADR-0077 §5).
type IPsecCA struct {
	PEM string `json:"pem"`
}

// WGPeerStatus is one WireGuard peer.
type WGPeerStatus struct {
	Interface   string `json:"interface"`
	PublicKey   string `json:"public_key"`
	Established bool   `json:"established" jsonschema:"description=Connected: a handshake within the last 3 minutes (WireGuard's session lifetime). On a data plane that cannot tell the handshake time: a handshake completed once"`
	Endpoint    string `json:"endpoint,omitempty"`
	// LatestHandshake is the seconds since the last handshake; absent when there was none or
	// the data plane cannot tell.
	LatestHandshake *int64 `json:"latest_handshake_seconds,omitempty" jsonschema:"description=Seconds since the last handshake; absent when unknown or never"`
}

func (s *Server) handleVPNStatus(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Firewall == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	st, err := s.opts.Firewall.VPN(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%s", err.Error())
	}
	return st, nil
}

func (s *Server) handleIPsecCA(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.IPsec == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "IPsec is not managed by this agent")
	}
	pem, err := s.opts.IPsec.CA()
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "vpn.ca_unavailable", "%s", err.Error())
	}
	return IPsecCA{PEM: pem}, nil
}

func (s *Server) handleIPsecDisconnect(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.IPsec == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "IPsec is not managed by this agent")
	}
	user := r.PathValue("user")
	auditDetail(r, "user", user)
	if err := s.opts.IPsec.Disconnect(r.Context(), user); err != nil {
		return nil, errf(http.StatusConflict, "vpn.disconnect", "%s", err.Error())
	}
	return nil, nil
}

// IPsecControl manages the IPsec engine (ADR-0077).
type IPsecControl interface {
	// CA returns the remote-access CA certificate (PEM), creating it on first use.
	CA() (string, error)
	// Disconnect closes a remote-access user's sessions.
	Disconnect(ctx context.Context, user string) error
}

// Inspection is the live state of IDS/IPS inspection through VPP gsteer (ADR-0035).
type Inspection struct {
	Available  bool                 `json:"available" jsonschema:"description=VPP has the gsteer plugin; without it ids-mode profiles use the SPAN mirror (ADR-0033) and ips mode cannot be committed"`
	Transport  bool                 `json:"transport" jsonschema:"description=The TAP pair to Suricata is set up: some zone is inspected"`
	Healthy    bool                 `json:"healthy" jsonschema:"description=Suricata passed a packet or heartbeat in the last 100 ms"`
	FailClosed bool                 `json:"fail_closed" jsonschema:"description=While Suricata is down inline traffic is dropped (true) or forwarded uninspected (false)"`
	TimeoutMs  uint32               `json:"timeout_ms" jsonschema:"description=Verdict timeout: an original whose copy Suricata did not pass in time is dropped"`
	Interfaces []InspectedInterface `json:"interfaces"`
	Counters   InspectionCounters   `json:"counters"`
	// Bypass is the flow bypass of each IPS profile that has one or bypassed flows (ADR-0090).
	Bypass []InspectionBypass `json:"bypass"`
	At     time.Time          `json:"at"`
}

// InspectionBypass is one IPS profile's flow bypass: its policy as the data plane has it, and
// the flows it stopped inspecting since VPP started.
type InspectionBypass struct {
	Profile string `json:"profile"`
	AfterMB uint64 `json:"after_mb" jsonschema:"description=Flows stop being inspected after this many MiB; 0 never"`
	Apps    string `json:"apps,omitempty" jsonschema:"description=Applications not inspected once identified (comma-separated nDPI names)"`
	BySize  uint64 `json:"by_size" jsonschema:"description=Flows bypassed for their size"`
	ByApp   uint64 `json:"by_app" jsonschema:"description=Flows bypassed for their application"`
}

// InspectedInterface is one interface gsteer inspects.
type InspectedInterface struct {
	Name string `json:"name"`
	Mode string `json:"mode" jsonschema:"enum=copy,enum=inline,description=copy: IDS (a copy to Suricata); inline: IPS (forwarded once Suricata passes it)"`
	// PerRule: only the traffic of rules with an IPS profile is inspected (ADR-0038); otherwise
	// all traffic of the interface (no gdpi).
	PerRule bool `json:"per_rule"`
}

// InspectionCounters are gsteer's counters since VPP started.
type InspectionCounters struct {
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

// RuleHit is the use of one policy rule, or of a built-in part (preamble, intra-zone, default).
type RuleHit struct {
	ID         string `json:"id" jsonschema:"description=Policy rule id\\, or preamble\\, default\\, intra:<zone>"`
	Name       string `json:"name"`
	Packets    uint64 `json:"packets" jsonschema:"description=Packets that matched the rule rather than an existing connection: connection openings for allow rules\\, dropped packets for deny rules"`
	Bytes      uint64 `json:"bytes"`
	InPackets  uint64 `json:"in_packets" jsonschema:"description=Count at the input enforcement point"`
	OutPackets uint64 `json:"out_packets" jsonschema:"description=Count at the output enforcement point"`
	AppBlocked uint64 `json:"app_blocked,omitempty" jsonschema:"description=Flows this application rule blocked once DPI classified them (ADR-0034); flows\\, not packets"`
}

// RuleHitsInfo is the rule hit table.
type RuleHitsInfo struct {
	Rules []RuleHit `json:"rules"`
	At    time.Time `json:"at"`
	Note  string    `json:"note,omitempty"`
}

// ConnectionKey identifies a tracked connection.
type ConnectionKey struct {
	Proto  uint8  `json:"proto" jsonschema:"required"`
	Inside string `json:"inside" jsonschema:"required,description=Inside address:port (source firewall: the side that opened it)"`
	Remote string `json:"remote" jsonschema:"required,description=Remote (external) address:port (source firewall: the side it was opened to)"`
	// Session names a connection of source firewall to close (FW-05).
	Session string `json:"session,omitempty" jsonschema:"description=Source firewall: the connection's session handle from the list; closes that session"`
}

// Connection is one live connection with its NAT translation.
type Connection struct {
	ConnectionKey
	Outside     string `json:"outside" jsonschema:"description=Translated (outside) address:port"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	IdleSeconds uint64 `json:"idle_seconds"`
	Static      bool   `json:"static" jsonschema:"description=Port forward (static mapping)"`
	Source      string `json:"source" jsonschema:"enum=nat,enum=firewall,description=Where the data plane tracks it: nat44 (with counters) or the session firewall v2 (connections without NAT; no counters)"`
	// Source firewall (gfw v2, FW-05): zones, the deciding rule, SFDP's state.
	SrcZone  string `json:"src_zone,omitempty"`
	DstZone  string `json:"dst_zone,omitempty"`
	Rule     string `json:"rule,omitempty" jsonschema:"description=The rule id\\, default / intra:<zone> for the zone default\\, or alg"`
	RuleName string `json:"rule_name,omitempty"`
	State    string `json:"state,omitempty"`
}

// ConnectionsInfo is the live connection table.
type ConnectionsInfo struct {
	Connections []Connection `json:"connections"`
	At          time.Time    `json:"at"`
	Note        string       `json:"note,omitempty"`
}

// connectionsNote says what stage 1 cannot list (ADR-0030 §3).
const connectionsNote = "Stage 1 lists connections through NAT. Connections the firewall allows without NAT are tracked by VPP but not exposed; see analytics sessions for them."

// connectionsNoteV2: with the session firewall v2 every connection is listed.
const connectionsNoteV2 = "Connections through NAT have counters; the others are listed by the session firewall v2, with the rule that allowed them."

func (s *Server) firewall() (FirewallSource, error) {
	if s.opts.Firewall == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data-plane renderer is off on this appliance (dataplane.enabled=false)")
	}
	return s.opts.Firewall, nil
}

func (s *Server) handleRuleHits(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	hits, err := fw.RuleHits(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	return RuleHitsInfo{Rules: hits, At: time.Now().UTC(), Note: "Counters start at zero when VPP starts."}, nil
}

func (s *Server) handleInspection(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	in, err := fw.Inspection(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	return in, nil
}

func (s *Server) handleConnections(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	cs, err := fw.Connections(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	note := connectionsNote
	if s.firewallV2Tracks(r.Context(), fw) {
		note = connectionsNoteV2
	}
	if cs == nil {
		cs = []Connection{}
	}
	return ConnectionsInfo{Connections: cs, At: time.Now().UTC(), Note: note}, nil
}

// CloseClientRequest names the client whose connections are ended.
type CloseClientRequest struct {
	IP string `json:"ip" jsonschema:"required,description=The inside (client) IPv4 address"`
}

// CloseClientResult says how many connections were ended.
type CloseClientResult struct {
	Closed int `json:"closed"`
	Failed int `json:"failed" jsonschema:"description=Connections that ended on their own before they could be closed"`
}

func (s *Server) handleCloseClient(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	var req CloseClientRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(req.IP)
	if err != nil || !ip.Is4() {
		return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "ip must be an IPv4 address")
	}
	cs, err := fw.Connections(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	var res CloseClientResult
	for _, c := range cs {
		in, err := netip.ParseAddrPort(c.Inside)
		if err != nil { // ICMP listed by gfw v2: an address alone
			a, aerr := netip.ParseAddr(c.Inside)
			in, err = netip.AddrPortFrom(a, 0), aerr
		}
		if err != nil || in.Addr() != ip || c.Static {
			continue
		}
		if err := fw.CloseConnection(r.Context(), c.ConnectionKey); err != nil {
			res.Failed++
			continue
		}
		res.Closed++
	}
	return res, nil
}

func (s *Server) handleCloseConnection(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	var k ConnectionKey
	if err := decodeJSON(r, &k, false); err != nil {
		return nil, err
	}
	if k.Session != "" {
		if _, _, ok := ParseSessionHandle(k.Session); !ok {
			return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "session must be a handle from the connection list")
		}
	} else {
		in, err1 := netip.ParseAddrPort(k.Inside)
		rem, err2 := netip.ParseAddrPort(k.Remote)
		if err1 != nil || err2 != nil || !in.Addr().Is4() || !rem.Addr().Is4() || k.Proto == 0 {
			return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "inside and remote must be IPv4 address:port and proto a protocol number")
		}
	}
	if err := fw.CloseConnection(r.Context(), k); err != nil {
		return nil, errf(http.StatusNotFound, "connection.not_found", "%v", err)
	}
	return nil, nil
}

// SessionHandle names a gfw v2 session for closing: SFDP's index and session id.
func SessionHandle(index uint32, id uint64) string { return fmt.Sprintf("%d:%x", index, id) }

// ParseSessionHandle reads a SessionHandle.
func ParseSessionHandle(h string) (index uint32, id uint64, ok bool) {
	i, x, found := strings.Cut(h, ":")
	if !found {
		return 0, 0, false
	}
	a, err1 := strconv.ParseUint(i, 10, 32)
	b, err2 := strconv.ParseUint(x, 16, 64)
	return uint32(a), b, err1 == nil && err2 == nil
}

// firewallV2Tracks says whether the session firewall v2 runs (shadow or enforce), and so lists
// connections without NAT.
func (s *Server) firewallV2Tracks(ctx context.Context, fw FirewallSource) bool {
	st, err := fw.GfwV2(ctx)
	return err == nil && st.Available && st.Mode != "off"
}
