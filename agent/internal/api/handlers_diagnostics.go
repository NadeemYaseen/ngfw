package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/hastate"
	"github.com/gencore/ngfw/agent/internal/hasync"
	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/ldapdir"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Diagnostics runs troubleshooting tools in the data plane (DIAG-01, ADR-0045): ping and
// traceroute from the data-plane network namespace, and packet capture on a data-plane
// interface.
type Diagnostics interface {
	Ping(ctx context.Context, host string, count int) (string, error)
	Traceroute(ctx context.Context, host string) (string, error)
	Capture(ctx context.Context, c CaptureRequest) ([]byte, error)
}

// ErrCaptureBusy is returned while another capture runs (VPP has one pcap trace).
var ErrCaptureBusy = errors.New("another capture is running")

// PingRequest pings a host from the data plane.
type PingRequest struct {
	Host  string `json:"host" jsonschema:"required,description=IP address or host name"`
	Count int    `json:"count,omitempty" jsonschema:"minimum=1,maximum=20,default=4"`
}

// TracerouteRequest traces the route to a host from the data plane.
type TracerouteRequest struct {
	Host string `json:"host" jsonschema:"required"`
}

// ToolOutput is the text a tool printed.
type ToolOutput struct {
	Output string `json:"output"`
}

// CaptureRequest captures packets on a data-plane interface (both directions).
type CaptureRequest struct {
	Interface  string `json:"interface" jsonschema:"required"`
	Host       string `json:"host,omitempty" jsonschema:"description=Only packets from or to this address"`
	Seconds    int    `json:"seconds,omitempty" jsonschema:"minimum=1,maximum=60,default=10"`
	MaxPackets int    `json:"max_packets,omitempty" jsonschema:"minimum=1,maximum=100000,default=10000"`
}

var reHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$`)

func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return reHost.MatchString(h) && !strings.Contains(h, "..")
}

func (s *Server) diagnostics() (Diagnostics, error) {
	if s.opts.Diagnostics == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	return s.opts.Diagnostics, nil
}

func (s *Server) handlePing(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	d, err := s.diagnostics()
	if err != nil {
		return nil, err
	}
	var req PingRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if !validHost(req.Host) {
		return nil, errf(http.StatusBadRequest, "request.bad_host", "host must be an IP address or a host name")
	}
	if req.Count == 0 {
		req.Count = 4
	}
	if req.Count < 1 || req.Count > 20 {
		return nil, errf(http.StatusBadRequest, "request.bad_count", "count must be 1-20")
	}
	out, err := d.Ping(r.Context(), req.Host, req.Count)
	if err != nil && out == "" {
		return nil, errf(http.StatusServiceUnavailable, "diagnostics.failed", "%s", err.Error())
	}
	return ToolOutput{Output: out}, nil
}

func (s *Server) handleTraceroute(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	d, err := s.diagnostics()
	if err != nil {
		return nil, err
	}
	var req TracerouteRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if !validHost(req.Host) {
		return nil, errf(http.StatusBadRequest, "request.bad_host", "host must be an IP address or a host name")
	}
	out, err := d.Traceroute(r.Context(), req.Host)
	if err != nil && out == "" {
		return nil, errf(http.StatusServiceUnavailable, "diagnostics.failed", "%s", err.Error())
	}
	return ToolOutput{Output: out}, nil
}

func (s *Server) handleCapture(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	d, err := s.diagnostics()
	if err != nil {
		return nil, err
	}
	var req CaptureRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if req.Seconds == 0 {
		req.Seconds = 10
	}
	if req.MaxPackets == 0 {
		req.MaxPackets = 10000
	}
	switch {
	case req.Interface == "":
		return nil, errf(http.StatusBadRequest, "request.bad_interface", "interface is required")
	case req.Seconds < 1 || req.Seconds > 60:
		return nil, errf(http.StatusBadRequest, "request.bad_seconds", "seconds must be 1-60")
	case req.MaxPackets < 1 || req.MaxPackets > 100000:
		return nil, errf(http.StatusBadRequest, "request.bad_count", "max_packets must be 1-100000")
	}
	if req.Host != "" {
		if _, err := netip.ParseAddr(req.Host); err != nil {
			return nil, errf(http.StatusBadRequest, "request.bad_host", "host must be an IP address")
		}
	}
	data, err := d.Capture(r.Context(), req)
	switch {
	case errors.Is(err, ErrCaptureBusy):
		return nil, errf(http.StatusConflict, "diagnostics.busy", "another capture is running; try again when it ends")
	case err != nil:
		return nil, errf(http.StatusBadRequest, "diagnostics.failed", "%s", err.Error())
	}
	name := fmt.Sprintf("capture-%s-%s.pcap", req.Interface, time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return responded, nil
}

func (s *Server) handleResources(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.Resources == nil {
		return nil, errf(http.StatusServiceUnavailable, "system.unavailable", "resource information is not available")
	}
	return s.opts.Resources()
}

// WANLinksStatus is the state of the multi-WAN links (DP-18, ADR-0073).
type WANLinksStatus struct {
	Links []WANLinkState `json:"links"`
}

// WANLinkState is one configured link: as applied, and its health.
type WANLinkState struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	// Address and Gateway are empty while the link has none (a DHCP link before its lease).
	Address string `json:"address,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Weight  int    `json:"weight"`
	Tier    int    `json:"tier"`
	// Up: healthy, and the link carries traffic. A link without an address or gateway is down.
	Up    bool      `json:"up"`
	Since time.Time `json:"since,omitzero"`
	// Probing: the health checks run (the link has an address and a gateway).
	Probing bool `json:"probing"`
	// Reason is why the link is down or not probed.
	Reason  string   `json:"reason,omitempty"`
	Targets []string `json:"targets,omitempty"`
	// LossPercent and LatencyMS are over the last 20 probe rounds (-1: not known).
	LossPercent int `json:"loss_percent"`
	LatencyMS   int `json:"latency_ms"`
	// PolicyRoutes are the IDs of the policy routes (wan_rules) that send connections to the link.
	PolicyRoutes []string `json:"policy_routes,omitempty"`
	// Pinned: connections are pinned to the link (gdpi); false: plain routes share traffic
	// (DPI off or gdpi missing, ADR-0073 §1).
	Pinned bool `json:"pinned"`
	// IPv6 is the link's IPv6 (ADR-0171); absent without IPv6 multi-WAN on the link
	// (network.multi_wan.ipv6_prefix and the link's ipv6_prefix).
	IPv6 *WANLinkIPv6 `json:"ipv6,omitempty"`
}

// WANLinkIPv6 is a multi-WAN link's IPv6 (ADR-0171).
type WANLinkIPv6 struct {
	// Carries: IPv6 connections use the link. It needs a gateway (configured or advertised)
	// and, unless the LANs are numbered from its prefix, NPTv6 in the data plane.
	Carries bool `json:"carries"`
	// Reason is why it does not.
	Reason string `json:"reason,omitempty"`
	// Prefix is the prefix the LANs' connections leave by the link as; Translated: by NPTv6.
	Prefix     string `json:"prefix"`
	Translated bool   `json:"translated"`
	Address    string `json:"address,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
}

func (s *Server) handleWANLinks(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.WANLinks == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	return s.opts.WANLinks(), nil
}

// HAStatus is this node's part in an HA pair and the configuration sync (ADR-0122).
type HAStatus struct {
	hastate.Status
	Sync *hasync.Status `json:"sync,omitempty"`
	// Sessions is the session sync of gfw v2's connections (AGT-11, ADR-0141).
	Sessions *hasync.SessionStatus `json:"sessions,omitempty"`
}

func (s *Server) handleHA(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.HA == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	return s.opts.HA(), nil
}

// LLDPStatus lists what the LLDP ports last heard (ENG-06, ADR-0076).
type LLDPStatus struct {
	Neighbors []LLDPNeighbor `json:"neighbors"`
}

// LLDPNeighbor is a device announcing itself on one of the appliance's ports.
type LLDPNeighbor struct {
	Interface string `json:"interface"`
	// Chassis identifies the neighbour (usually its MAC address); Port is its port.
	Chassis    string  `json:"chassis"`
	Port       string  `json:"port"`
	TTLSeconds uint16  `json:"ttl_seconds"`
	AgeSeconds float64 `json:"age_seconds"`
}

func (s *Server) handleLLDP(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.LLDP == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	st, err := s.opts.LLDP(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	if st.Neighbors == nil {
		st.Neighbors = []LLDPNeighbor{}
	}
	return st, nil
}

// PPPoEStatus is the state of the PPPoE WAN client (DP-13, ADR-0051).
type PPPoEStatus struct {
	Interfaces []PPPoEInterface `json:"interfaces"`
}

// PPPoEInterface is one configured PPPoE interface.
type PPPoEInterface struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	// State: connected (pppd holds a session the data plane carries), connecting (dialling or
	// redialling) or disabled.
	State   string              `json:"state" jsonschema:"enum=connected,enum=connecting,enum=disabled"`
	Session *pppoe.SessionState `json:"session,omitempty"`
	// Error is a session report the agent could not read.
	Error string `json:"error,omitempty"`
}

func (s *Server) handlePPPoE(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoE == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	return s.opts.PPPoE(), nil
}

func (s *Server) handleRoutingStatus(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Routing == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	st, err := s.opts.Routing(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "routing.unavailable", "%s", err.Error())
	}
	return st, nil
}

// BondMember is the live state of one port of a bond (DP-05).
type BondMember struct {
	Port   string `json:"port"`
	LinkUp bool   `json:"link_up"`
	// InUse: LACP has the port collecting and distributing (it carries traffic).
	InUse bool `json:"in_use"`
	// Partner is the switch's LACP system id; empty when no LACP partner is heard.
	Partner   string `json:"partner,omitempty"`
	Defaulted bool   `json:"no_lacp_partner,omitempty" jsonschema:"description=LACP mode but the switch does not answer LACP"`
}

// BondState is the live state of one bond.
type BondState struct {
	Name          string       `json:"name"`
	Mode          string       `json:"mode"`
	ActiveMembers int          `json:"active_members"`
	Members       []BondMember `json:"members"`
}

// BondsStatus answers GET /api/v1/network/bonds.
type BondsStatus struct {
	Bonds []BondState `json:"bonds"`
}

func (s *Server) handleBonds(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Bonds == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	bs, err := s.opts.Bonds(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%s", err.Error())
	}
	return BondsStatus{Bonds: bs}, nil
}

// Link is the live state of one data-plane interface.
type Link struct {
	Name      string `json:"name"`
	AdminUp   bool   `json:"admin_up"`
	LinkUp    bool   `json:"link_up" jsonschema:"description=Carrier: a cable is connected and the other side is up"`
	SpeedMbps uint32 `json:"speed_mbps,omitempty"`
	MAC       string `json:"mac,omitempty"`
}

// LinksStatus answers GET /api/v1/network/links.
type LinksStatus struct {
	Links []Link `json:"links"`
}

func (s *Server) handleLinks(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Links == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	ls, err := s.opts.Links(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%s", err.Error())
	}
	return LinksStatus{Links: ls}, nil
}

// ShaperClass is one class of a shaped direction (ADR-0059). Counters are since VPP started;
// max_delay_us since the previous read.
type ShaperClass struct {
	Class          string `json:"class" jsonschema:"enum=voice,enum=video,enum=best_effort,enum=bulk"`
	SentPackets    uint64 `json:"sent_packets"`
	SentBytes      uint64 `json:"sent_bytes" jsonschema:"description=Bytes sent\\, counting the link overhead"`
	CoDelDrops     uint64 `json:"codel_drops" jsonschema:"description=Packets dropped to keep the queueing delay down"`
	OverflowDrops  uint64 `json:"overflow_drops" jsonschema:"description=Packets dropped because the queue was full"`
	ECNMarks       uint64 `json:"ecn_marks" jsonschema:"description=Packets of ECN-capable connections marked Congestion Experienced instead of dropped (RFC 3168)"`
	BacklogPackets uint32 `json:"backlog_packets"`
	BacklogBytes   uint32 `json:"backlog_bytes"`
	MaxDelayMicros uint32 `json:"max_delay_us" jsonschema:"description=Longest queueing delay of a sent packet since the previous read"`
}

// ShaperState is one shaped direction of an interface.
type ShaperState struct {
	Interface     string        `json:"interface"`
	Direction     string        `json:"direction" jsonschema:"enum=upload,enum=download"`
	RateKbps      uint32        `json:"rate_kbps"`
	OverheadBytes uint16        `json:"overhead_bytes"`
	Thread        uint32        `json:"thread" jsonschema:"description=VPP thread that runs the shaper"`
	LimitBytes    uint32        `json:"limit_bytes" jsonschema:"description=Most bytes the shaper queues"`
	Classes       []ShaperClass `json:"classes"`
}

// ShapersStatus answers GET /api/v1/network/shapers.
type ShapersStatus struct {
	Available bool          `json:"available" jsonschema:"description=VPP has the gshape plugin; without it shapers are not applied"`
	Shapers   []ShaperState `json:"shapers"`
}

func (s *Server) handleShapers(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Shapers == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	st, err := s.opts.Shapers(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%s", err.Error())
	}
	if st.Shapers == nil {
		st.Shapers = []ShaperState{}
	}
	return st, nil
}

// DHCPLeases answers GET /api/v1/dhcp/leases.
type DHCPLeases struct {
	Running bool             `json:"running" jsonschema:"description=False when the DHCP server is not running (none configured)"`
	Leases  []identity.Lease `json:"leases"`
}

func (s *Server) handleDHCPLeases(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.DHCPLeases == nil {
		return DHCPLeases{Leases: []identity.Lease{}}, nil
	}
	ls, err := s.opts.DHCPLeases(r.Context())
	if err != nil { // Kea not running: no control socket
		return DHCPLeases{Leases: []identity.Lease{}}, nil
	}
	return DHCPLeases{Running: true, Leases: ls}, nil
}

// IdentityLogins answers GET /api/v1/identity/logins.
type IdentityLogins struct {
	Logins []radius.Login `json:"logins"`
	// Directory is the LDAP directory's state, when identity.ldap is set (ADR-0152).
	Directory *ldapdir.Status `json:"directory,omitempty"`
}

func (s *Server) handleLogins(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	out := IdentityLogins{Logins: []radius.Login{}}
	if s.opts.Logins != nil {
		out.Logins = s.opts.Logins()
	}
	if s.opts.Directory != nil {
		out.Directory = s.opts.Directory()
	}
	return out, nil
}

// LDAPTestRequest is LDAP settings to try and a user to look up (ADR-0152 §7).
type LDAPTestRequest struct {
	LDAP appconfig.LDAP `json:"ldap" jsonschema:"required"`
	User string         `json:"user" jsonschema:"required,description=Login name to look up"`
}

// LDAPTestResult is what the directory knows of the user.
type LDAPTestResult struct {
	Found  bool     `json:"found"`
	DN     string   `json:"dn,omitempty"`
	Groups []string `json:"groups"`
	// Detail says why the user was not found (none, or more than one entry).
	Detail string `json:"detail,omitempty"`
}

func (s *Server) handleLDAPTest(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.LDAPLookup == nil {
		return nil, errf(http.StatusServiceUnavailable, "identity.ldap_unavailable", "directory lookups are not available on this agent")
	}
	var req LDAPTestRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if !authn.ValidUser(req.User) {
		return nil, errf(http.StatusBadRequest, "identity.ldap_user", "give the login name to look up")
	}
	for _, p := range appconfig.Validate(&appconfig.Config{Identity: &appconfig.Identity{LDAP: &req.LDAP}}) {
		if p.Severity == appconfig.SeverityError && strings.HasPrefix(p.Path, "/identity/ldap") {
			return nil, errf(http.StatusBadRequest, "identity.ldap_invalid", "%s: %s", p.Path, p.Message)
		}
	}
	res, err := s.opts.LDAPLookup(r.Context(), &req.LDAP, req.User)
	switch {
	case errors.Is(err, ldapdir.ErrNotFound):
		return LDAPTestResult{Groups: []string{}, Detail: err.Error()}, nil
	case err != nil:
		return nil, errf(http.StatusBadGateway, "identity.ldap_failed", "%s", err.Error())
	}
	if res.Groups == nil {
		res.Groups = []string{}
	}
	return LDAPTestResult{Found: true, DN: res.DN, Groups: res.Groups}, nil
}
