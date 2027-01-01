package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/gencore/ngfw/central/internal/flows"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// FlowSourceBackend is the store part of third-party flow sources (TEL-09, ADR-0125).
type FlowSourceBackend interface {
	FlowSources(ctx context.Context) ([]store.FlowSource, error)
	FlowSource(ctx context.Context, id string) (store.FlowSource, error)
	PutFlowSource(ctx context.Context, id string, in store.FlowSourceInput) (store.FlowSource, error)
	SetFlowSourceSNMP(ctx context.Context, id string, set *store.SNMPSettings) error
	DeleteFlowSource(ctx context.Context, id string) error
}

// FlowsOptions enable the third-party flow routes.
type FlowsOptions struct {
	Collector *flows.Collector    // nil: the collector is off (sources can still be managed)
	SNMP      *flows.SNMPPoller   // nil: SNMP polling is off
	Query     flows.Querier       // nil: the traffic route answers 503
	Listen    FlowCollectorListen // what the collector listens on
}

// FlowCollectorListen are the collector's listen addresses.
type FlowCollectorListen struct {
	NetFlow string `json:"netflow,omitempty" jsonschema:"description=NetFlow v5/v9 and IPFIX (UDP)"`
	SFlow   string `json:"sflow,omitempty" jsonschema:"description=sFlow v5 (UDP)"`
}

// FlowCollectorStatus is the collector's state.
type FlowCollectorStatus struct {
	Enabled bool                `json:"enabled"`
	Listen  FlowCollectorListen `json:"listen"`
	SNMP    bool                `json:"snmp" jsonschema:"description=SNMP polling is available (Central has a secrets key)"`
	// Unknown are exporters whose packets were dropped because no source lists them (last 50).
	Unknown []flows.Unknown `json:"unknown"`
	Stats   *flows.Stats    `json:"stats,omitempty" jsonschema:"description=Counters since Central started (enabled only)"`
}

// FlowSourceRequest creates or replaces a flow source.
type FlowSourceRequest struct {
	Name         string            `json:"name" jsonschema:"required"`
	Description  string            `json:"description,omitempty"`
	Addresses    []string          `json:"addresses" jsonschema:"required,description=Export addresses (1 to 16)"`
	GroupID      *string           `json:"group_id,omitempty"`
	SamplingRate int               `json:"sampling_rate,omitempty" jsonschema:"description=Override of the exported sampling rate (0: as exported; 1: unsampled)"`
	Enabled      *bool             `json:"enabled,omitempty"`
	Interfaces   map[string]string `json:"interfaces,omitempty" jsonschema:"description=Interface names by ifIndex; they win over SNMP"`
}

// SNMPRequest sets a source's SNMP polling. Omitted secrets are kept.
type SNMPRequest struct {
	Version   string  `json:"version" jsonschema:"required,enum=2c,enum=3"`
	Address   string  `json:"address,omitempty" jsonschema:"description=Agent to poll (default: the first export address)"`
	Port      int     `json:"port,omitempty" jsonschema:"description=Default 161"`
	Community *string `json:"community,omitempty" jsonschema:"description=v2c; write-only"`
	User      string  `json:"user,omitempty" jsonschema:"description=v3 user (authPriv)"`
	AuthProto string  `json:"auth_proto,omitempty" jsonschema:"enum=SHA,enum=SHA256,enum=SHA512"`
	AuthPass  *string `json:"auth_pass,omitempty" jsonschema:"description=v3; write-only"`
	PrivProto string  `json:"priv_proto,omitempty" jsonschema:"enum=AES,enum=AES256"`
	PrivPass  *string `json:"priv_pass,omitempty" jsonschema:"description=v3; write-only"`
}

var reFlowSourceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func invalid(format string, a ...any) error {
	return errf(http.StatusUnprocessableEntity, "resource.invalid", format, a...)
}

func (s *Server) flowSourceInput(r *http.Request) (store.FlowSourceInput, error) {
	var in FlowSourceRequest
	if err := decode(r, &in); err != nil {
		return store.FlowSourceInput{}, err
	}
	return s.checkFlowSource(in)
}

func (s *Server) checkFlowSource(in FlowSourceRequest) (store.FlowSourceInput, error) {
	out := store.FlowSourceInput{Name: in.Name, Description: strings.TrimSpace(in.Description), GroupID: in.GroupID,
		SamplingRate: in.SamplingRate, Enabled: in.Enabled == nil || *in.Enabled, Interfaces: map[string]string{}}
	if !reFlowSourceName.MatchString(in.Name) {
		return out, invalid("name: 1-63 letters, digits, . _ -, starting with a letter or digit")
	}
	if len(out.Description) > 256 {
		return out, invalid("description: at most 256 characters")
	}
	if len(in.Addresses) == 0 || len(in.Addresses) > 16 {
		return out, invalid("addresses: 1 to 16 export addresses")
	}
	seen := map[netip.Addr]bool{}
	for _, a := range in.Addresses {
		addr, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil || addr.Zone() != "" {
			return out, invalid("addresses: %q is not an IP address", a)
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return out, invalid("addresses: %s cannot export flows", addr)
		}
		if !seen[addr] {
			seen[addr] = true
			out.Addresses = append(out.Addresses, addr)
		}
	}
	if in.GroupID != nil && !reUUID.MatchString(*in.GroupID) {
		return out, invalid("group_id must be a UUID")
	}
	if in.SamplingRate < 0 || in.SamplingRate > 1000000 {
		return out, invalid("sampling_rate: 0 to 1000000")
	}
	if len(in.Interfaces) > 10000 {
		return out, invalid("interfaces: at most 10000")
	}
	for k, v := range in.Interfaces {
		if _, err := strconv.ParseUint(k, 10, 32); err != nil {
			return out, invalid("interfaces: %q is not an ifIndex", k)
		}
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 64 || strings.IndexFunc(v, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
			return out, invalid("interfaces[%s]: 1-64 printable characters", k)
		}
		out.Interfaces[k] = v
	}
	return out, nil
}

func (s *Server) saveFlowSource(r *http.Request, id string) (any, error) {
	in, err := s.flowSourceInput(r)
	if err != nil {
		return nil, err
	}
	f, err := s.putFlowSource(r, id, in)
	if err != nil {
		return nil, err
	}
	return f.Redacted(), nil
}

func (s *Server) putFlowSource(r *http.Request, id string, in store.FlowSourceInput) (store.FlowSource, error) {
	f, err := s.fb.PutFlowSource(r.Context(), id, in)
	if errors.Is(err, store.ErrAddressTaken) {
		return f, errf(http.StatusConflict, "resource.conflict", "%v", err)
	}
	if err == nil {
		s.reloadFlows(r.Context())
	}
	return f, err
}

func (s *Server) reloadFlows(ctx context.Context) {
	if s.flows.Collector != nil {
		if err := s.flows.Collector.Reload(ctx); err != nil {
			s.log.Warn("flow collector not reloaded", "err", err)
		}
	}
}

// snmpAAD binds a sealed SNMP secret to its source and kind.
func snmpAAD(id, kind string) string { return "flow-source/" + id + "/snmp-" + kind }

func (s *Server) setSNMP(r *http.Request, id string) (any, error) {
	var in SNMPRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if s.box == nil {
		return nil, errf(http.StatusServiceUnavailable, "secrets.unavailable", "the secrets key is not configured")
	}
	cur, err := s.fb.FlowSource(r.Context(), id)
	if err != nil {
		return nil, err
	}
	old := cur.SNMP
	if old == nil {
		old = &store.SNMPSettings{}
	}
	set := &store.SNMPSettings{Version: in.Version, Port: in.Port}
	if in.Port < 0 || in.Port > 65535 {
		return nil, invalid("port: 1 to 65535")
	}
	if in.Address != "" {
		host := strings.TrimSpace(in.Address)
		if _, err := netip.ParseAddr(host); err != nil && !reHostname.MatchString(host) {
			return nil, invalid("address: an IP address or host name")
		}
		set.Address = host
	}
	keep := func(p *string, sealed, kind string) (string, error) {
		if p == nil {
			return sealed, nil
		}
		if *p == "" {
			return "", nil
		}
		if len(*p) > 128 {
			return "", invalid("%s: at most 128 characters", kind)
		}
		return s.box.Seal(*p, snmpAAD(id, kind))
	}
	switch in.Version {
	case "2c":
		if set.CommunitySealed, err = keep(in.Community, old.CommunitySealed, "community"); err != nil {
			return nil, err
		}
		if set.CommunitySealed == "" {
			return nil, invalid("community is required for SNMP v2c")
		}
		set.Set = []string{"community"}
	case "3":
		set.User, set.AuthProto, set.PrivProto = strings.TrimSpace(in.User), in.AuthProto, in.PrivProto
		if set.User == "" || len(set.User) > 32 {
			return nil, invalid("user: 1 to 32 characters")
		}
		if set.AuthProto != "SHA" && set.AuthProto != "SHA256" && set.AuthProto != "SHA512" {
			return nil, invalid("auth_proto: SHA, SHA256 or SHA512 (v3 runs authPriv only)")
		}
		if set.PrivProto != "AES" && set.PrivProto != "AES256" {
			return nil, invalid("priv_proto: AES or AES256")
		}
		for _, p := range []*string{in.AuthPass, in.PrivPass} {
			if p != nil && *p != "" && len(*p) < 8 {
				return nil, invalid("v3 passphrases need at least 8 characters")
			}
		}
		if set.AuthSealed, err = keep(in.AuthPass, old.AuthSealed, "auth"); err != nil {
			return nil, err
		}
		if set.PrivSealed, err = keep(in.PrivPass, old.PrivSealed, "priv"); err != nil {
			return nil, err
		}
		if set.AuthSealed == "" || set.PrivSealed == "" {
			return nil, invalid("auth_pass and priv_pass are required for SNMP v3")
		}
		set.Set = []string{"auth", "priv"}
	default:
		return nil, invalid("version: 2c or 3")
	}
	if err := s.fb.SetFlowSourceSNMP(r.Context(), id, set); err != nil {
		return nil, err
	}
	if s.flows.SNMP != nil {
		s.flows.SNMP.Kick(id)
	}
	f, err := s.fb.FlowSource(r.Context(), id)
	return f.Redacted(), err
}

var reHostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$`)

// OpenSNMP returns an opener of sealed SNMP secrets for the poller.
func OpenSNMP(box interface {
	Open(sealed, aad string) (string, error)
}) flows.Opener {
	return func(id string, set *store.SNMPSettings) (flows.SNMPCreds, error) {
		c := flows.SNMPCreds{Target: set.Address, Port: set.Port, Version: set.Version, User: set.User, AuthProto: set.AuthProto, PrivProto: set.PrivProto}
		var err error
		open := func(sealed, kind string) string {
			if sealed == "" || err != nil {
				return ""
			}
			var v string
			v, err = box.Open(sealed, snmpAAD(id, kind))
			return v
		}
		c.Community, c.AuthPass, c.PrivPass = open(set.CommunitySealed, "community"), open(set.AuthSealed, "auth"), open(set.PrivSealed, "priv")
		return c, err
	}
}

func (s *Server) flowRoutes() []Route {
	byID := func(fn func(*http.Request, string) (any, error)) func(http.ResponseWriter, *http.Request) (any, error) {
		return func(w http.ResponseWriter, r *http.Request) (any, error) {
			id, err := pathID(r)
			if err != nil {
				return nil, err
			}
			return fn(r, id)
		}
	}
	return []Route{
		{Method: "GET", Path: "/api/v1/flow-collector", ID: "flow_collector.status", Tag: "flows", Summary: "Third-party flow collector state, and for provider principals its counters and the unknown exporters it dropped", MinRole: RoleAuditor, Response: FlowCollectorStatus{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				st := FlowCollectorStatus{Enabled: s.flows.Collector != nil, Listen: s.flows.Listen, SNMP: s.flows.SNMP != nil && s.box != nil, Unknown: []flows.Unknown{}}
				// The collector listens for the whole installation: its counters and the unknown
				// exporters (any network's addresses) are the provider's to see (ADR-0136).
				if s.flows.Collector != nil && principal(r.Context()).provider() {
					st.Unknown = s.flows.Collector.Unknown()
					stats := s.flows.Collector.Stats()
					st.Stats = &stats
				}
				return st, nil
			}},
		{Method: "GET", Path: "/api/v1/flow-sources", ID: "flow_sources.list", Tag: "flows", Summary: "List third-party flow sources (routers, switches)", MinRole: RoleAuditor, Response: []store.FlowSource{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				list, err := s.fb.FlowSources(r.Context())
				out := make([]store.FlowSource, 0, len(list))
				for _, f := range list {
					out = append(out, f.Redacted())
				}
				return out, err
			}},
		{Method: "POST", Path: "/api/v1/flow-sources", ID: "flow_sources.create", Tag: "flows", Summary: "Register a flow source", MinRole: RoleAdmin, Audit: true,
			Request: FlowSourceRequest{}, Response: store.FlowSource{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.saveFlowSource(r, "") }},
		{Method: "GET", Path: "/api/v1/flow-sources/{id}", ID: "flow_sources.get", Tag: "flows", Summary: "Get a flow source", MinRole: RoleAuditor,
			Params: []openapi.Param{idParam}, Response: store.FlowSource{},
			Handler: byID(func(r *http.Request, id string) (any, error) {
				f, err := s.fb.FlowSource(r.Context(), id)
				return f.Redacted(), err
			})},
		{Method: "PUT", Path: "/api/v1/flow-sources/{id}", ID: "flow_sources.update", Tag: "flows", Summary: "Replace a flow source's settings (SNMP is set separately)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: FlowSourceRequest{}, Response: store.FlowSource{}, Handler: byID(s.saveFlowSource)},
		{Method: "DELETE", Path: "/api/v1/flow-sources/{id}", ID: "flow_sources.delete", Tag: "flows", Summary: "Remove a flow source (its stored flows age out)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Handler: byID(func(r *http.Request, id string) (any, error) {
				err := s.fb.DeleteFlowSource(r.Context(), id)
				if err == nil {
					s.reloadFlows(r.Context())
				}
				return nil, err
			})},
		{Method: "PUT", Path: "/api/v1/flow-sources/{id}/snmp", ID: "flow_sources.snmp_set", Tag: "flows", Summary: "Set SNMP polling of interface names (omit a secret to keep it)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: SNMPRequest{}, Response: store.FlowSource{}, Handler: byID(s.setSNMP)},
		{Method: "DELETE", Path: "/api/v1/flow-sources/{id}/snmp", ID: "flow_sources.snmp_delete", Tag: "flows", Summary: "Stop SNMP polling and forget the polled names", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Handler: byID(func(r *http.Request, id string) (any, error) {
				err := s.fb.SetFlowSourceSNMP(r.Context(), id, nil)
				if err == nil {
					s.reloadFlows(r.Context())
				}
				return nil, err
			})},
		{Method: "POST", Path: "/api/v1/flow-sources/{id}/snmp/poll", ID: "flow_sources.snmp_poll", Tag: "flows", Summary: "Poll the source's interface names now (asynchronous)", MinRole: RoleOperator, Status: http.StatusAccepted,
			Params: []openapi.Param{idParam}, Handler: byID(func(r *http.Request, id string) (any, error) {
				if s.flows.SNMP == nil {
					return nil, errf(http.StatusServiceUnavailable, "snmp.unavailable", "SNMP polling is off (it needs the secrets key)")
				}
				f, err := s.fb.FlowSource(r.Context(), id)
				if err != nil {
					return nil, err
				}
				if f.SNMP == nil {
					return nil, errf(http.StatusConflict, "snmp.not_configured", "the source has no SNMP settings")
				}
				s.flows.SNMP.Kick(id)
				return nil, nil
			})},
		{Method: "GET", Path: "/api/v1/flow-sources/{id}/traffic", ID: "flow_sources.traffic", Tag: "flows", Summary: "A source's interface load and top conversations (estimated from sampled flows)", MinRole: RoleAuditor,
			Params: []openapi.Param{idParam, {Name: "hours", In: "query", Schema: map[string]any{"type": "integer", "minimum": 1, "maximum": 720}}}, Response: flows.Traffic{},
			Handler: byID(func(r *http.Request, id string) (any, error) {
				if s.flows.Query == nil {
					return nil, errf(http.StatusServiceUnavailable, "telemetry.unavailable", "the telemetry store is not configured")
				}
				hours, err := queryInt(r, "hours")
				if err != nil {
					return nil, err
				}
				if hours == 0 {
					hours = 24
				}
				if hours < 1 || hours > 720 {
					return nil, errf(http.StatusBadRequest, "request.invalid", "hours: 1 to 720")
				}
				if _, err := s.fb.FlowSource(r.Context(), id); err != nil {
					return nil, err
				}
				return flows.SourceTraffic(r.Context(), s.flows.Query, id, int(hours))
			})},
	}
}
