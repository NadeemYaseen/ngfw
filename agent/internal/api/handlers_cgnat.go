package api

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/gencore/ngfw/pkg/policy"
)

// CGNATSource is CGNAT's state (FW-11, ADR-0140): the deterministic mappings of the running
// policy and what det44 holds.
type CGNATSource interface {
	// CGNAT returns the running cgnat rules with det44's live state.
	CGNAT(ctx context.Context) (CGNATStatus, error)
	// CGNATSessions lists a subscriber's live det44 sessions.
	CGNATSessions(ctx context.Context, subscriber netip.Addr) ([]CGNATSession, error)
}

// CGNATStatus lists the deterministic CGNAT mappings (RFC 7422): every subscriber owns one block
// of ports on one pool address, computed from the mapping, so the table is the NAT log.
type CGNATStatus struct {
	Available bool           `json:"available" jsonschema:"description=VPP has det44 (deterministic NAT44)"`
	Mappings  []CGNATMapping `json:"mappings"`
	// Lookup answers ?subscriber= or ?address=&port=.
	Lookup *CGNATBlock `json:"lookup,omitempty"`
	// Blocks is every subscriber's block, with ?blocks=true (at most 16384).
	Blocks []CGNATBlock `json:"blocks,omitempty"`
}

// CGNATMapping is one cgnat rule's mapping, with RFC 7422's parameters: inside prefix and mask,
// outside prefix and mask, subscribers per address (D), ports per subscriber (M) and the first
// port (A); no ports are reserved (R).
type CGNATMapping struct {
	Rule              string `json:"rule"`
	RuleID            string `json:"rule_id"`
	Subscribers       string `json:"subscribers" jsonschema:"description=Subscriber prefix"`
	Pool              string `json:"pool" jsonschema:"description=Outside pool prefix"`
	SubscriberCount   int    `json:"subscriber_count"`
	PerAddress        int    `json:"per_address" jsonschema:"description=Subscribers sharing one pool address"`
	PortsPerSub       int    `json:"ports_per_subscriber"`
	FirstPort         int    `json:"first_port"`
	SessionLimit      int    `json:"session_limit" jsonschema:"description=Concurrent sessions per subscriber"`
	Installed         bool   `json:"installed" jsonschema:"description=det44 holds the mapping"`
	Sessions          uint32 `json:"sessions" jsonschema:"description=Live det44 sessions of the mapping"`
	SessionsPerSubMax int    `json:"sessions_per_subscriber_max" jsonschema:"description=det44's own cap per subscriber (1000)"`
}

// CGNATBlock is one subscriber's ports.
type CGNATBlock struct {
	Rule       string         `json:"rule"`
	Subscriber string         `json:"subscriber"`
	Address    string         `json:"address"`
	FirstPort  uint16         `json:"first_port"`
	LastPort   uint16         `json:"last_port"`
	Sessions   []CGNATSession `json:"sessions,omitempty" jsonschema:"description=The subscriber's live sessions (lookup by subscriber only)"`
}

// CGNATSession is one live det44 session.
type CGNATSession struct {
	InsidePort  uint16 `json:"inside_port"`
	OutsidePort uint16 `json:"outside_port"`
	Remote      string `json:"remote"`
	State       string `json:"state"`
}

func (s *Server) handleCGNAT(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if q := r.URL.Query(); !Allowed(p.Role, PermIPDR) && (q.Get("subscriber") != "" || q.Get("address") != "" || q.Get("blocks") != "") {
		return nil, errf(http.StatusForbidden, "auth.forbidden", "role %q lacks permission %q to look up subscribers", p.Role, PermIPDR)
	}
	if s.opts.CGNAT == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data-plane renderer is off on this appliance (dataplane.enabled=false)")
	}
	st, err := s.opts.CGNAT.CGNAT(r.Context())
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
	}
	if st.Mappings == nil {
		st.Mappings = []CGNATMapping{}
	}
	maps := make([]policy.CGNATMapping, len(st.Mappings))
	for i, m := range st.Mappings {
		maps[i] = policy.CGNATMapping{Inside: netip.MustParsePrefix(m.Subscribers), Outside: netip.MustParsePrefix(m.Pool)}
	}
	block := func(i int, b policy.CGNATBlock) *CGNATBlock {
		return &CGNATBlock{Rule: st.Mappings[i].Rule, Subscriber: b.Subscriber.String(), Address: b.Address.String(), FirstPort: b.First, LastPort: b.Last}
	}
	q := r.URL.Query()
	switch {
	case q.Get("subscriber") != "":
		a, err := netip.ParseAddr(q.Get("subscriber"))
		if err != nil || !a.Is4() {
			return nil, errf(http.StatusBadRequest, "request.invalid", "subscriber must be an IPv4 address")
		}
		for i, m := range maps {
			if b, ok := m.Forward(a); ok {
				st.Lookup = block(i, b)
				if st.Mappings[i].Installed {
					if st.Lookup.Sessions, err = s.opts.CGNAT.CGNATSessions(r.Context(), a); err != nil {
						return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "%v", err)
					}
				}
				return st, nil
			}
		}
		return nil, errf(http.StatusNotFound, "cgnat.not_found", "%s is not a CGNAT subscriber", a)
	case q.Get("address") != "":
		a, err := netip.ParseAddr(q.Get("address"))
		port, perr := strconv.ParseUint(q.Get("port"), 10, 16)
		if err != nil || !a.Is4() || perr != nil {
			return nil, errf(http.StatusBadRequest, "request.invalid", "address must be an IPv4 address and port a port number")
		}
		for i, m := range maps {
			if b, ok := m.Reverse(a, uint16(port)); ok {
				st.Lookup = block(i, b)
				return st, nil
			}
		}
		return nil, errf(http.StatusNotFound, "cgnat.not_found", "%s port %d belongs to no CGNAT subscriber", a, port)
	case q.Get("blocks") == "true":
		st.Blocks = []CGNATBlock{}
		for i, m := range maps {
			for sub := m.Inside.Addr(); m.Inside.Contains(sub); sub = sub.Next() {
				if b, ok := m.Forward(sub); ok {
					st.Blocks = append(st.Blocks, *block(i, b))
				}
			}
		}
	}
	return st, nil
}
