package openvpn

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/radclient"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Options configure the service.
type Options struct {
	// Socket is OpenVPN's management socket (render.OpenVPNManagement).
	Socket string
	Config func() *appconfig.Config
	Check  *authn.Checker
	Limit  *authn.Limiter
	// Audit records a login attempt or a disconnect (who, from where, the outcome).
	Audit func(action, user, client string, ok bool, detail string)
	// OnClients is called with the connected clients after every status read (the login table).
	OnClients func([]Client)
	Log       *slog.Logger
	// Dial opens the management connection (default Dial).
	Dial func(ctx context.Context, path string) (*Mgmt, error)
	// Poll is the status interval (default 10 s).
	Poll time.Duration
}

// Service decides OpenVPN logins (ADR-0113 §4): OpenVPN asks over its management socket for
// every new connection and renegotiation; without the agent nobody is admitted.
type Service struct {
	o       Options
	mu      sync.Mutex
	m       *Mgmt
	clients []Client
	// methods is how each connected client was admitted, by client id.
	methods map[uint64]string
	sem     chan struct{}
	kick    chan struct{}
}

// Concurrent login checks (each may wait up to 10 s on RADIUS).
const maxChecks = 32

// NewService creates the service.
func NewService(o Options) *Service {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Dial == nil {
		o.Dial = Dial
	}
	if o.Poll == 0 {
		o.Poll = 10 * time.Second
	}
	if o.Check == nil {
		o.Check = &authn.Checker{}
	}
	if o.Limit == nil {
		o.Limit = &authn.Limiter{}
	}
	return &Service{o: o, methods: map[uint64]string{}, sem: make(chan struct{}, maxChecks), kick: make(chan struct{}, 1)}
}

// policy is who the server admits.
func policy(cfg *appconfig.Config, o *appconfig.OpenVPNServer) authn.Policy {
	return authn.Policy{Service: appconfig.ServiceVPN, Groups: o.DirectoryGroups, RADIUS: o.RADIUS, NAS: cfg.System.Hostname}
}

func (s *Service) server() (*appconfig.Config, *appconfig.OpenVPNServer) {
	cfg := s.o.Config()
	if cfg == nil || cfg.VPN.OpenVPN == nil || cfg.VPN.OpenVPN.Disabled {
		return cfg, nil
	}
	return cfg, cfg.VPN.OpenVPN
}

// Run connects to OpenVPN while a server is configured, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	logged := ""
	for ctx.Err() == nil {
		if _, o := s.server(); o != nil {
			m, err := s.o.Dial(ctx, s.o.Socket)
			if err == nil {
				logged = ""
				s.o.Log.Info("connected to the OpenVPN server's management interface")
				s.serve(ctx, m)
				_ = m.Close()
				if err := m.Err(); err != nil && ctx.Err() == nil {
					s.o.Log.Warn("OpenVPN management connection ended", "err", err)
				}
			} else if err.Error() != logged {
				logged = err.Error()
				s.o.Log.Debug("OpenVPN management socket not reachable yet", "err", err)
			}
		}
		s.publish(nil)
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *Service) serve(ctx context.Context, m *Mgmt) {
	s.mu.Lock()
	s.m = m
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.m = nil
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Status reads run apart from the events, which OpenVPN may send while one is answered.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(s.o.Poll)
		defer t.Stop()
		for {
			s.refresh(ctx, m)
			select {
			case <-ctx.Done():
				return
			case <-m.Done():
				return
			case <-t.C:
				if _, o := s.server(); o == nil {
					_ = m.Close() // removed: Run stops connecting
					return
				}
			case <-s.kick:
			}
		}
	}()
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-m.Events():
			if !ok {
				return
			}
			s.handle(ctx, m, ev)
		}
	}
}

func (s *Service) handle(ctx context.Context, m *Mgmt, ev Event) {
	switch ev.Kind {
	case "CONNECT", "REAUTH":
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.decide(ctx, m, ev)
			}()
		default:
			_ = m.Deny(ctx, ev.CID, ev.KID, "busy")
		}
	case "ESTABLISHED":
		s.poke()
	case "DISCONNECT":
		s.mu.Lock()
		delete(s.methods, ev.CID)
		s.mu.Unlock()
		s.poke()
	}
}

func (s *Service) poke() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// decide answers one CONNECT or REAUTH.
func (s *Service) decide(ctx context.Context, m *Mgmt, ev Event) {
	cfg, o := s.server()
	from, _ := netip.ParseAddr(ev.Env["untrusted_ip"])
	from = from.Unmap()
	user := strings.TrimSpace(ev.Env["username"])
	deny := func(reason string) {
		if err := m.Deny(ctx, ev.CID, ev.KID, reason); err != nil {
			s.o.Log.Warn("OpenVPN client-deny", "err", err)
		}
	}
	if o == nil {
		deny("no server configured")
		return
	}
	pol := policy(cfg, o)
	switch ev.Env["session_state"] {
	case "Authenticated", "AuthenticatedEmptyUser":
		// A renegotiation with the token OpenVPN gave at login: still admitted?
		if user == "" {
			user = ev.Env["common_name"]
		}
		s.mu.Lock()
		method, known := s.methods[ev.CID]
		s.mu.Unlock()
		if !known {
			method = s.guessMethod(cfg, pol, user)
		}
		if method == "" || !s.o.Check.Admitted(cfg, pol, method, user) {
			deny("no longer admitted")
			s.audit("openvpn.login", user, from.String(), false, "no longer admitted")
			return
		}
		s.remember(ev.CID, method)
		if err := m.AuthOK(ctx, ev.CID, ev.KID); err != nil {
			s.o.Log.Warn("OpenVPN client-auth", "err", err)
		}
		return
	case "Expired", "Invalid":
		deny("session token " + strings.ToLower(ev.Env["session_state"]))
		return
	}
	if !authn.ValidUser(user) {
		deny("no user name")
		return
	}
	if !s.o.Limit.Allow(from, user) {
		deny("rate limited")
		s.audit("openvpn.login", user, from.String(), false, "rate limited")
		return
	}
	method, name, err := s.o.Check.Check(ctx, cfg, pol, authn.Attempt{User: user, Password: ev.Env["password"], CallingStation: from.String()})
	if err != nil {
		s.o.Limit.Failed(from, user)
		reason := "wrong user name or password"
		if errors.Is(err, radclient.ErrNoAnswer) {
			reason = "no RADIUS server answered"
		}
		deny(reason)
		s.audit("openvpn.login", user, from.String(), false, reason)
		return
	}
	s.remember(ev.CID, method)
	if err := m.AuthOK(ctx, ev.CID, ev.KID); err != nil {
		s.o.Log.Warn("OpenVPN client-auth", "err", err)
		return
	}
	s.audit("openvpn.login", name, from.String(), true, method)
}

func (s *Service) remember(cid uint64, method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.methods) < 65536 {
		s.methods[cid] = method
	}
}

// guessMethod is how a client the agent did not admit itself (connected before the agent
// restarted) was admitted: a directory user the server admits, else RADIUS if configured.
func (s *Service) guessMethod(cfg *appconfig.Config, pol authn.Policy, user string) string {
	if s.o.Check.Admitted(cfg, pol, authn.MethodDirectory, user) {
		return authn.MethodDirectory
	}
	if len(pol.RADIUS) > 0 {
		return authn.MethodRADIUS
	}
	return ""
}

// refresh reads the clients and disconnects those no longer admitted.
func (s *Service) refresh(ctx context.Context, m *Mgmt) {
	clients, err := m.Status(ctx)
	if err != nil {
		s.o.Log.Warn("OpenVPN status", "err", err)
		return
	}
	cfg, o := s.server()
	if o != nil {
		pol := policy(cfg, o)
		kept := clients[:0]
		for _, c := range clients {
			s.mu.Lock()
			method, known := s.methods[c.CID]
			s.mu.Unlock()
			if !known {
				method = s.guessMethod(cfg, pol, c.User)
				if method != "" {
					s.remember(c.CID, method)
				}
			}
			if method == "" || !s.o.Check.Admitted(cfg, pol, method, c.User) {
				if err := m.Kill(ctx, c.CID); err != nil {
					s.o.Log.Warn("OpenVPN client-kill", "user", c.User, "err", err)
				} else {
					s.audit("openvpn.disconnect", c.User, c.Real.Addr().String(), true, "no longer admitted")
				}
				continue
			}
			kept = append(kept, c)
		}
		clients = kept
	}
	s.publish(clients)
}

func (s *Service) publish(clients []Client) {
	s.mu.Lock()
	if clients == nil && s.clients == nil {
		s.mu.Unlock()
		return
	}
	s.clients = slices.Clone(clients)
	s.mu.Unlock()
	if s.o.OnClients != nil {
		s.o.OnClients(slices.Clone(clients))
	}
}

// Clients are the connected clients from the last status read.
func (s *Service) Clients() []Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.clients)
}

// ErrNotRunning means the agent has no connection to the server.
var ErrNotRunning = errors.New("the OpenVPN server is not running")

// Disconnect ends a client's session (it may reconnect if still admitted).
func (s *Service) Disconnect(ctx context.Context, cid uint64) error {
	s.mu.Lock()
	m := s.m
	s.mu.Unlock()
	if m == nil {
		return ErrNotRunning
	}
	if err := m.Kill(ctx, cid); err != nil {
		return err
	}
	s.poke()
	return nil
}

func (s *Service) audit(action, user, client string, ok bool, detail string) {
	if s.o.Audit != nil {
		s.o.Audit(action, user, client, ok, detail)
	}
}
