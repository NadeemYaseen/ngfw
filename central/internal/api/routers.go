package api

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/routers"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// RouterBackend is the store part of routers that send IPDR records (ADR-0183 §10).
type RouterBackend interface {
	Routers(ctx context.Context) ([]store.Router, error)
	Router(ctx context.Context, id string) (store.Router, error)
	SetRouterSettings(ctx context.Context, id string, set store.RouterSettings) error
}

// RoutersOptions configure the routes; Collector nil: nothing is received.
type RoutersOptions struct {
	Collector *routers.Service
	// NetFlow is the flow collector's listen address, which NAT events come to.
	NetFlow string
}

// RouterList is the page about routers.
type RouterList struct {
	Listen routers.Listen `json:"listen"`
	// Unknown are senders that were refused (provider only).
	Unknown []routers.Unknown `json:"unknown"`
	Routers []store.Router    `json:"routers"`
}

// RouterRequest creates or changes a router. Secrets that are left out are kept.
type RouterRequest struct {
	Name        string   `json:"name" jsonschema:"required"`
	Description string   `json:"description,omitempty"`
	Addresses   []string `json:"addresses" jsonschema:"required,description=The addresses the router sends from (1 to 16)"`
	Enabled     *bool    `json:"enabled,omitempty"`
	Syslog      string   `json:"syslog,omitempty" jsonschema:"enum=,enum=mikrotik,enum=juniper,description=Whose NAT log messages it sends; empty: none or IPFIX only"`
	NATRouter   string   `json:"nat_router,omitempty" jsonschema:"description=Id of the router that translates this one's users\\, when it is not itself"`
	RADIUS      bool     `json:"radius,omitempty" jsonschema:"description=Accept RADIUS accounting from its addresses"`
	// RADIUSSecret is write-only.
	RADIUSSecret *string           `json:"radius_secret,omitempty"`
	API          *RouterAPIRequest `json:"api,omitempty" jsonschema:"description=Read users and leases from a MikroTik; left out: not"`
}

// RouterAPIRequest is how a MikroTik is asked.
type RouterAPIRequest struct {
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
	TLS     bool   `json:"tls,omitempty"`
	User    string `json:"user" jsonschema:"required"`
	// Password is write-only.
	Password *string `json:"password,omitempty"`
	// ForgetPin accepts a new certificate.
	ForgetPin bool `json:"forget_pin,omitempty" jsonschema:"description=Accept the certificate the router shows next"`
}

// RouterTest is the outcome of asking a router.
type RouterTest struct {
	Sessions int    `json:"sessions"`
	Leases   int    `json:"leases"`
	Error    string `json:"error,omitempty"`
}

func routerAAD(id, kind string) string { return "flow-source/" + id + "/ipdr-" + kind }

// OpenRouterSecret opens a router's sealed secret.
func OpenRouterSecret(box *seal.Box) func(id, kind, sealed string) (string, error) {
	return func(id, kind, sealed string) (string, error) { return box.Open(sealed, routerAAD(id, kind)) }
}

var reSecret = regexp.MustCompile(`^[!-~]{1,128}$`)

func (s *Server) saveRouter(r *http.Request, id string) (any, error) {
	ctx := r.Context()
	var in RouterRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var cur store.Router
	req := FlowSourceRequest{Name: in.Name, Description: in.Description, Addresses: in.Addresses, Enabled: in.Enabled}
	if id != "" {
		var err error
		if cur, err = s.rb.Router(ctx, id); err != nil {
			return nil, err
		}
		f, err := s.fb.FlowSource(ctx, id)
		if err != nil {
			return nil, err
		}
		// What only the flow pages set stays.
		req.GroupID, req.SamplingRate, req.Interfaces = f.GroupID, f.SamplingRate, f.Interfaces
	}
	set := store.RouterSettings{Syslog: in.Syslog, NATRouter: in.NATRouter, RADIUS: in.RADIUS}
	switch in.Syslog {
	case "", "mikrotik", "juniper":
	default:
		return nil, invalid("syslog: mikrotik, juniper or empty")
	}
	if in.NATRouter != "" {
		if in.NATRouter == id {
			set.NATRouter = ""
		} else if x, err := s.rb.Router(ctx, in.NATRouter); err != nil {
			return nil, invalid("nat_router: there is no such router")
		} else if x.Settings.NATRouter != "" {
			return nil, invalid("nat_router: %s leaves its translations to another router itself", x.Name)
		}
	}
	secrets := (in.RADIUSSecret != nil && *in.RADIUSSecret != "") || (in.API != nil && in.API.Password != nil)
	if secrets && s.box == nil {
		return nil, errf(http.StatusServiceUnavailable, "secrets.unavailable", "Central has no secrets key")
	}
	if in.RADIUS && (in.RADIUSSecret == nil || *in.RADIUSSecret == "") && cur.Settings.RADIUSSealed == "" {
		return nil, invalid("radius_secret is needed")
	}
	if in.RADIUSSecret != nil && *in.RADIUSSecret != "" && !reSecret.MatchString(*in.RADIUSSecret) {
		return nil, invalid("radius_secret: 1 to 128 printable characters without spaces")
	}
	if a := in.API; a != nil {
		if a.User == "" || len(a.User) > 64 || a.Port < 0 || a.Port > 65535 {
			return nil, invalid("api: a user and a port up to 65535 are needed")
		}
		n := &store.RouterAPI{Address: strings.TrimSpace(a.Address), Port: a.Port, TLS: a.TLS, User: a.User}
		if n.Address != "" {
			if _, err := netip.ParseAddr(n.Address); err != nil {
				return nil, invalid("api.address: %q is not an IP address", a.Address)
			}
		}
		if a.Password != nil && !reSecret.MatchString(*a.Password) {
			return nil, invalid("api.password: 1 to 128 printable characters without spaces")
		}
		if old := cur.Settings.API; old != nil {
			same := old.Address == n.Address && old.Port == n.Port && old.TLS == n.TLS
			if same && !a.ForgetPin {
				n.Pin = old.Pin
			}
			n.PasswordSealed = old.PasswordSealed
			// The stored password is not sent to another place than it was entered for.
			if !same && a.Password == nil {
				return nil, invalid("api.password is needed again when the address, port or TLS changes")
			}
		}
		if n.PasswordSealed == "" && a.Password == nil {
			return nil, invalid("api.password is needed")
		}
		set.API = n
	}
	fin, err := s.checkFlowSource(req)
	if err != nil {
		return nil, err
	}
	if cur.Settings.API != nil && set.API != nil && set.API.Address == "" && in.API.Password == nil && len(fin.Addresses) > 0 && len(cur.Addresses) > 0 && fin.Addresses[0].String() != cur.Addresses[0] {
		return nil, invalid("api.password is needed again when the router's first address changes")
	}
	f, err := s.putFlowSource(r, id, fin)
	if err != nil {
		return nil, err
	}
	if id = f.ID; in.RADIUS {
		set.RADIUSSealed = cur.Settings.RADIUSSealed
		if in.RADIUSSecret != nil && *in.RADIUSSecret != "" {
			if set.RADIUSSealed, err = s.box.Seal(*in.RADIUSSecret, routerAAD(id, routers.SecretRADIUS)); err != nil {
				return nil, err
			}
		}
	}
	if set.API != nil && in.API.Password != nil {
		if set.API.PasswordSealed, err = s.box.Seal(*in.API.Password, routerAAD(id, routers.SecretAPI)); err != nil {
			return nil, err
		}
	}
	if err := s.rb.SetRouterSettings(ctx, id, set); err != nil {
		return nil, err
	}
	if c := s.routersOpt.Collector; c != nil {
		_ = c.Reload(ctx)
		if set.API != nil {
			c.Kick(id)
		}
	}
	x, err := s.rb.Router(ctx, id)
	return x.Redacted(), err
}

func (s *Server) routerRoutes() []Route {
	id := openapi.Param{Name: "id", In: "path", Description: "Router id", Schema: map[string]any{"type": "string", "format": "uuid"}}
	byID := func(h func(r *http.Request, id string) (any, error)) func(http.ResponseWriter, *http.Request) (any, error) {
		return func(_ http.ResponseWriter, r *http.Request) (any, error) {
			v := r.PathValue("id")
			if !reUUID.MatchString(v) {
				return nil, errf(http.StatusNotFound, "resource.not_found", "no such router")
			}
			return h(r, v)
		}
	}
	return []Route{
		{Method: "GET", Path: "/api/v1/ipdr-routers", ID: "ipdr_routers.list", Tag: "ipdr-routers", Summary: "Routers that send NAT logs, NAT events or logins, and what came from them", MinRole: RoleAdmin,
			Response: RouterList{}, Handler: func(_ http.ResponseWriter, r *http.Request) (any, error) {
				list, err := s.rb.Routers(r.Context())
				if err != nil {
					return nil, err
				}
				out := RouterList{Unknown: []routers.Unknown{}, Routers: make([]store.Router, 0, len(list))}
				for _, x := range list {
					out.Routers = append(out.Routers, x.Redacted())
				}
				if c := s.routersOpt.Collector; c != nil {
					out.Listen = c.Listening()
					if principal(r.Context()).provider() {
						out.Unknown = c.Unknown()
					}
				}
				return out, nil
			}},
		{Method: "POST", Path: "/api/v1/ipdr-routers", ID: "ipdr_routers.create", Tag: "ipdr-routers", Summary: "Register a router", MinRole: RoleAdmin, Audit: true,
			Request: RouterRequest{}, Response: store.Router{}, Status: http.StatusCreated,
			Handler: func(_ http.ResponseWriter, r *http.Request) (any, error) { return s.saveRouter(r, "") }},
		{Method: "PUT", Path: "/api/v1/ipdr-routers/{id}", ID: "ipdr_routers.update", Tag: "ipdr-routers", Summary: "Change a router (secrets that are left out are kept)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{id}, Request: RouterRequest{}, Response: store.Router{}, Handler: byID(s.saveRouter)},
		{Method: "POST", Path: "/api/v1/ipdr-routers/{id}/test", ID: "ipdr_routers.test", Tag: "ipdr-routers", Summary: "Ask a MikroTik for its users now", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{id}, Response: RouterTest{}, Handler: byID(func(r *http.Request, id string) (any, error) {
				x, err := s.rb.Router(r.Context(), id)
				if err != nil {
					return nil, err
				}
				c := s.routersOpt.Collector
				if c == nil {
					return nil, errf(http.StatusServiceUnavailable, "routers.unavailable", "the router collector needs Central's ClickHouse store and its secrets key")
				}
				if x.Settings.API == nil {
					return nil, invalid("the router's users are not read over its API")
				}
				ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
				defer cancel()
				got, err := c.Read(ctx, x.ID, x.Settings.API, x.Addresses)
				if err != nil {
					return RouterTest{Error: err.Error()}, nil
				}
				return RouterTest{Sessions: len(got.Sessions), Leases: len(got.Leases)}, nil
			})},
		{Method: "GET", Path: "/api/v1/ipdr-routers/{id}/config", ID: "ipdr_routers.config", Tag: "ipdr-routers", Summary: "Configuration to enter on the router", MinRole: RoleAdmin,
			Params:   []openapi.Param{id, {Name: "address", In: "query", Description: "Central's address as the router reaches it", Schema: map[string]any{"type": "string"}}},
			Response: []routers.Snippet{}, Handler: byID(func(r *http.Request, id string) (any, error) {
				x, err := s.rb.Router(r.Context(), id)
				if err != nil {
					return nil, err
				}
				a, err := netip.ParseAddr(strings.TrimSpace(r.URL.Query().Get("address")))
				if err != nil || a.Zone() != "" {
					return nil, invalid("address: Central's IP address as the router reaches it")
				}
				t := routers.Target{Address: a, NetFlow: routers.Port(s.routersOpt.NetFlow)}
				if c := s.routersOpt.Collector; c != nil {
					l := c.Listening()
					t.Syslog, t.RADIUS = routers.Port(l.Syslog), routers.Port(l.RADIUS)
				}
				u, tls := "", false
				if x.Settings.API != nil {
					u, tls = x.Settings.API.User, x.Settings.API.TLS
				}
				out := routers.Snippets(x.Name, x.Addresses[0], x.Settings.Syslog, u, x.Settings.API != nil, tls, x.Settings.RADIUS, t)
				if out == nil {
					out = []routers.Snippet{}
				}
				return out, nil
			})},
		{Method: "DELETE", Path: "/api/v1/ipdr-routers/{id}", ID: "ipdr_routers.delete", Tag: "ipdr-routers", Summary: "Remove a router; its records stay searchable", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{id}, Status: http.StatusNoContent, Handler: byID(func(r *http.Request, id string) (any, error) {
				if err := s.fb.DeleteFlowSource(r.Context(), id); err != nil {
					return nil, err
				}
				s.reloadFlows(r.Context())
				if c := s.routersOpt.Collector; c != nil {
					_ = c.Reload(r.Context())
				}
				return nil, nil
			})},
	}
}
