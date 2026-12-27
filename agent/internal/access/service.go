package access

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/macmap"
	"github.com/gencore/ngfw/agent/internal/radclient"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Options configure the service.
type Options struct {
	Store  *Store
	Config func() *appconfig.Config
	// MACOf returns the MAC at an address (the tracker); Seen every MAC seen with its addresses.
	MACOf func(netip.Addr) string
	Seen  func() map[string][]netip.Addr
	// Networks are the controlled networks (the portal plan).
	Networks func(*appconfig.Config) []netip.Prefix
	// Secret resolves secret:// references.
	Secret func(ref string) (string, error)
	RADIUS *radclient.Client
	// LDAP checks users of identity.ldap (ADR-0152).
	LDAP authn.LDAP
	// Audit records a login attempt or logout (who, from where, the outcome).
	Audit func(action, user, client string, ok bool, detail string)
	Now   func() time.Time
	Log   *slog.Logger
}

// Service answers the portal and checks credentials (ADR-0112 §4). It holds the secrets; the
// portal process holds none.
type Service struct {
	o     Options
	check *authn.Checker
	limit *authn.Limiter
}

// Failure limits per minute (ADR-0112 §4).
const (
	FailuresPerAddress = authn.FailuresPerAddress
	FailuresPerUser    = authn.FailuresPerUser
)

// NewService creates the service.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.RADIUS == nil {
		o.RADIUS = &radclient.Client{}
	}
	return &Service{o: o, check: &authn.Checker{Secret: o.Secret, RADIUS: o.RADIUS, LDAP: o.LDAP, Now: o.Now, Log: o.Log}, limit: &authn.Limiter{Now: o.Now}}
}

// Request is one question from the portal.
type Request struct {
	// Op: status, login or logout.
	Op       string `json:"op"`
	Client   string `json:"client"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	// Accept says the user accepted the terms.
	Accept bool `json:"accept,omitempty"`
}

// Reply is the agent's answer: the client's state and the page texts.
type Reply struct {
	// State: authorized, restricted, or off (the client is not controlled).
	State   string    `json:"state"`
	Mode    string    `json:"mode,omitempty"`
	MAC     string    `json:"mac,omitempty"`
	User    string    `json:"user,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	// Approved: the device is approved (no login needed).
	Approved bool   `json:"approved,omitempty"`
	Title    string `json:"title,omitempty"`
	Message  string `json:"message,omitempty"`
	Terms    string `json:"terms,omitempty"`
	// Login says the portal offers the login form.
	Login bool `json:"login,omitempty"`
	// Error: credentials, rate_limited, terms, unavailable, bad_request.
	Error string `json:"error,omitempty"`
}

// Client states.
const (
	StateAuthorized = "authorized"
	StateRestricted = "restricted"
	StateOff        = "off"
)

func (s *Service) config() (*appconfig.Config, *appconfig.AccessControl) {
	if s.o.Config == nil {
		return nil, nil
	}
	cfg := s.o.Config()
	if cfg == nil || cfg.Identity == nil {
		return cfg, nil
	}
	return cfg, cfg.Identity.AccessControl
}

// Handle answers one request.
func (s *Service) Handle(ctx context.Context, req Request) Reply {
	addr, err := netip.ParseAddr(req.Client)
	if err != nil {
		return Reply{State: StateOff, Error: "bad_request"}
	}
	addr = addr.Unmap()
	cfg, ac := s.config()
	if ac == nil {
		return Reply{State: StateOff}
	}
	var mac string
	if s.o.MACOf != nil {
		mac = s.o.MACOf(addr)
	}
	switch req.Op {
	case "status":
	case "login":
		if r, failed := s.login(ctx, cfg, ac, addr, mac, req); failed {
			return r
		}
	case "logout":
		st := s.o.Store.Lookup(mac, addr)
		if st.Session != nil {
			_ = s.o.Store.Logout(st.Session.ID)
			s.audit("portal.logout", st.Session.User, addr.String(), true, "")
		}
	default:
		return Reply{State: StateOff, Error: "bad_request"}
	}
	return s.reply(ac, addr, mac)
}

func (s *Service) reply(ac *appconfig.AccessControl, addr netip.Addr, mac string) Reply {
	r := Reply{State: StateRestricted, Mode: ac.AccessMode(), MAC: mac, Login: ac.PortalAllowed()}
	if p := ac.Portal; p != nil {
		r.Title, r.Message, r.Terms = p.Title, p.Message, p.Terms
	}
	if r.Title == "" {
		r.Title = "Network access"
	}
	st := s.o.Store.Lookup(mac, addr)
	if st.Approved != nil {
		r.State, r.Approved, r.Expires = StateAuthorized, true, st.Approved.Expires
	}
	if st.Session != nil {
		r.State, r.User, r.Expires = StateAuthorized, st.Session.User, st.Session.Expires
	}
	return r
}

// login checks the credentials; failed is true when the reply is an error to return as is.
func (s *Service) login(ctx context.Context, cfg *appconfig.Config, ac *appconfig.AccessControl, addr netip.Addr, mac string, req Request) (Reply, bool) {
	fail := func(code string) (Reply, bool) {
		r := s.reply(ac, addr, mac)
		r.Error = code
		return r, true
	}
	if !ac.PortalAllowed() || ac.Portal == nil {
		return fail("bad_request")
	}
	if ac.Portal.Terms != "" && !req.Accept {
		return fail("terms")
	}
	user := strings.TrimSpace(req.User)
	if !authn.ValidUser(user) || req.Password == "" || len(req.Password) > 128 {
		return fail("credentials")
	}
	if !s.limit.Allow(addr, user) {
		s.audit("portal.login", user, addr.String(), false, "rate limited")
		return fail("rate_limited")
	}
	method, name, err := s.check.Check(ctx, cfg, authn.Policy{Service: appconfig.ServicePortal, Groups: ac.Portal.DirectoryGroups, RADIUS: ac.Portal.RADIUS, NAS: cfg.System.Hostname},
		authn.Attempt{User: user, Password: req.Password, CallingStation: strings.ToUpper(strings.ReplaceAll(mac, ":", "-")), Framed: addr})
	if err != nil {
		s.limit.Failed(addr, user)
		code := "credentials"
		if errors.Is(err, radclient.ErrNoAnswer) {
			code = "unavailable"
		}
		s.audit("portal.login", user, addr.String(), false, err.Error())
		return fail(code)
	}
	if _, err := s.o.Store.Login(mac, addr, name, method, ac.Portal.SessionLength()); err != nil {
		s.o.Log.Warn("portal login could not be saved", "user", name, "err", err)
		return fail("unavailable")
	}
	s.audit("portal.login", name, addr.String(), true, method)
	return Reply{}, false
}

func (s *Service) audit(action, user, client string, ok bool, detail string) {
	if s.o.Audit != nil {
		s.o.Audit(action, user, client, ok, detail)
	}
}

// Maintain expires approvals and sessions and ends directory users' sessions once they are
// disabled, deleted, expired or no longer admitted (as VPN and PPPoE do, ADR-0091).
func (s *Service) Maintain() {
	s.o.Store.Expire()
	cfg, ac := s.config()
	var groups []string
	if ac != nil && ac.Portal != nil {
		groups = ac.Portal.DirectoryGroups
	}
	admitted := map[string]bool{}
	for _, u := range cfg.DirectoryUsers(appconfig.ServicePortal, groups, s.o.Now()) {
		admitted[strings.ToLower(u.Name)] = true
	}
	for _, x := range s.o.Store.End(func(x PortalSession) bool { return x.Method == MethodDirectory && !admitted[strings.ToLower(x.User)] }) {
		s.o.Log.Info("portal session ended: the user is no longer admitted", "user", x.User, "addr", x.Addr)
		s.audit("portal.logout", x.User, x.Addr.String(), true, "user no longer admitted")
	}
}

// AccessDevice is a device seen in a controlled network, for Clients › Network access.
type AccessDevice struct {
	MAC   string       `json:"mac"`
	Addrs []netip.Addr `json:"addrs"`
	// Status: pending, approved, logged_in or exempt.
	Status   string          `json:"status"`
	Approval *DeviceApproval `json:"approval,omitempty"`
	Session  *PortalSession  `json:"session,omitempty"`
}

// Devices lists the devices in the controlled networks (seen now), and approved devices not
// seen, with their status.
func (s *Service) Devices() []AccessDevice {
	cfg, ac := s.config()
	if ac == nil {
		return nil
	}
	var nets []netip.Prefix
	if s.o.Networks != nil {
		nets = s.o.Networks(cfg)
	}
	exempt := exemptMACs(cfg, ac)
	byMAC := map[string]*AccessDevice{}
	if s.o.Seen != nil {
		for m, as := range s.o.Seen() {
			var in []netip.Addr
			for _, a := range as {
				if slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) }) {
					in = append(in, a)
				}
			}
			if len(in) > 0 {
				byMAC[m] = &AccessDevice{MAC: m, Addrs: in}
			}
		}
	}
	for _, a := range s.o.Store.Approvals() {
		if byMAC[a.MAC] == nil {
			byMAC[a.MAC] = &AccessDevice{MAC: a.MAC, Addrs: []netip.Addr{}}
		}
	}
	for _, x := range s.o.Store.Sessions() {
		if x.MAC != "" && byMAC[x.MAC] == nil {
			byMAC[x.MAC] = &AccessDevice{MAC: x.MAC, Addrs: []netip.Addr{}}
		}
	}
	out := make([]AccessDevice, 0, len(byMAC))
	for _, d := range byMAC {
		st := s.o.Store.Lookup(d.MAC, netip.Addr{})
		d.Approval, d.Session = st.Approved, st.Session
		switch {
		case exempt[d.MAC]:
			d.Status = "exempt"
		case d.Session != nil:
			d.Status = "logged_in"
		case d.Approval != nil:
			d.Status = "approved"
		default:
			d.Status = "pending"
		}
		out = append(out, *d)
	}
	slices.SortFunc(out, func(a, b AccessDevice) int { return strings.Compare(a.MAC, b.MAC) })
	return out
}

// exemptMACs are the MACs of the exempt MAC objects (groups expanded).
func exemptMACs(cfg *appconfig.Config, ac *appconfig.AccessControl) map[string]bool {
	out := map[string]bool{}
	if cfg == nil || cfg.Policy == nil {
		return out
	}
	objs := map[string]policy.AddressObject{}
	for _, o := range cfg.Policy.AddressObjects {
		objs[o.Name] = o
	}
	seen := map[string]bool{}
	var walk func(string)
	walk = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		o := objs[name]
		switch o.Type {
		case policy.AddressMAC:
			for _, v := range o.Values {
				if m := macmap.Normalize(v); m != "" {
					out[m] = true
				}
			}
		case policy.AddressGroup:
			for _, m := range o.Members {
				walk(m)
			}
		}
	}
	for _, e := range ac.Exempt {
		walk(e)
	}
	return out
}

// Serve answers the portal on a Unix socket at path, readable by group gid (the portal's),
// until ctx ends. One JSON request per connection.
func (s *Service) Serve(ctx context.Context, path string, gid int) error {
	// The parent (/run/gencore) must stay traversable by the portal's user; the socket's own
	// directory is the group's alone.
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(path)), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	// The owner stays (root, or the agent's own user with privsep, which is in the group: the
	// installer creates the directory for it, ADR-0165).
	if gid >= 0 {
		_ = os.Chown(filepath.Dir(path), -1, gid)
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return err
	}
	if gid >= 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			l.Close()
			return err
		}
	}
	go func() { <-ctx.Done(); l.Close() }()
	sem := make(chan struct{}, 64)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			s.serveConn(ctx, c)
		}()
	}
}

func (s *Service) serveConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	var req Request
	if err := json.NewDecoder(io.LimitReader(c, 16<<10)).Decode(&req); err != nil {
		_ = json.NewEncoder(c).Encode(Reply{State: StateOff, Error: "bad_request"})
		return
	}
	_ = json.NewEncoder(c).Encode(s.Handle(ctx, req))
}

// Ask sends one request to the agent's socket (the portal's side).
func Ask(ctx context.Context, path string, req Request) (Reply, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return Reply{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Reply{}, err
	}
	var r Reply
	if err := json.NewDecoder(io.LimitReader(c, 64<<10)).Decode(&r); err != nil {
		return Reply{}, err
	}
	return r, nil
}

// GroupID looks up a group's id; -1 when it does not exist (the socket stays root-only).
func GroupID(name string) int {
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1
	}
	return n
}
