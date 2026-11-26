package api

import (
	"context"
	"net/http"
	"net/netip"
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
	Inside string `json:"inside" jsonschema:"required,description=Inside address:port"`
	Remote string `json:"remote" jsonschema:"required,description=Remote (external) address:port"`
}

// Connection is one live connection with its NAT translation.
type Connection struct {
	ConnectionKey
	Outside     string `json:"outside" jsonschema:"description=Translated (outside) address:port"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	IdleSeconds uint64 `json:"idle_seconds"`
	Static      bool   `json:"static" jsonschema:"description=Port forward (static mapping)"`
	Source      string `json:"source" jsonschema:"enum=nat,description=Where the data plane tracks it"`
}

// ConnectionsInfo is the live connection table.
type ConnectionsInfo struct {
	Connections []Connection `json:"connections"`
	At          time.Time    `json:"at"`
	Note        string       `json:"note,omitempty"`
}

// connectionsNote says what stage 1 cannot list (ADR-0030 §3).
const connectionsNote = "Stage 1 lists connections through NAT. Connections the firewall allows without NAT are tracked by VPP but not exposed; see analytics sessions for them."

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

func (s *Server) handleConnections(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	fw, err := s.firewall()
	if err != nil {
		return nil, err
	}
	cs, err := fw.Connections(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	if cs == nil {
		cs = []Connection{}
	}
	return ConnectionsInfo{Connections: cs, At: time.Now().UTC(), Note: connectionsNote}, nil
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
	in, err1 := netip.ParseAddrPort(k.Inside)
	rem, err2 := netip.ParseAddrPort(k.Remote)
	if err1 != nil || err2 != nil || !in.Addr().Is4() || !rem.Addr().Is4() || k.Proto == 0 {
		return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "inside and remote must be IPv4 address:port and proto a protocol number")
	}
	if err := fw.CloseConnection(r.Context(), k); err != nil {
		return nil, errf(http.StatusNotFound, "connection.not_found", "%v", err)
	}
	return nil, nil
}
