package ipsec

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/vpprender"
)

// Options configure the Service.
type Options struct {
	// Socket is charon's VICI socket (/run/charon.vici).
	Socket string
	// Kernel lists and watches the SAs charon installs (XFRM in the data-plane namespace).
	Kernel Kernel
	// Plan returns the plan of the configuration last applied (vpprender.Renderer.IPsec).
	Plan func() vpprender.IPsecPlan
	// VPP returns the data plane connection; an error while VPP is down.
	VPP func() (Dataplane, error)
	// Logins receives the connected remote-access users by address after every pass, for the
	// identity table (user rules, flows; SEC-08 item 7). Optional.
	Logins func(map[netip.Addr]string)
	// Secrets keeps the remote-access CA and server key.
	Secrets SecretStore
	Logger  *slog.Logger
	// Interval is the period of the full pass besides events (default 30 s); Poll how often the
	// plan is compared (default 1 s); Retry how long a site-to-site connection without an IKE SA
	// waits before it is initiated again (default 30 s).
	Interval, Poll, Retry time.Duration
}

// Kernel is the namespace's SA database (XFRM).
type Kernel interface {
	SAs() ([]KernelSA, error)
	Watch(ctx context.Context, notify func()) error
}

// Service loads the plan into charon and keeps VPP's SAs equal to charon's (ADR-0077).
type Service struct {
	o    Options
	kick chan struct{}

	mu       sync.Mutex
	charon   *Charon
	status   Status
	loaded   *vpprender.IPsecPlan
	lastWarn string
	// initiated is when each site-to-site connection was last initiated (re-initiation).
	initiated map[string]time.Time
}

// Status is the live state for the API.
type Status struct {
	// Running: charon answers on its socket.
	Running bool
	// Children are the CHILD_SAs (and IKE SAs without one yet) of the agent's connections.
	Children []Child
	// Problems are why something could not be done (charon load errors, SAs VPP cannot carry).
	Problems []string
	At       time.Time
}

// New makes a Service; Run starts it.
func New(o Options) *Service {
	if o.Interval == 0 {
		o.Interval = 30 * time.Second
	}
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	if o.Retry == 0 {
		o.Retry = 30 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Service{o: o, kick: make(chan struct{}, 1)}
}

// Kick asks for a pass now.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Status returns the last pass's view.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Children = append([]Child(nil), st.Children...)
	st.Problems = append([]string(nil), st.Problems...)
	return st
}

// Run works until ctx ends.
func (s *Service) Run(ctx context.Context) {
	log := s.o.Logger.With("component", "ipsec")
	go func() {
		for ctx.Err() == nil {
			if err := s.o.Kernel.Watch(ctx, s.Kick); err != nil && ctx.Err() == nil {
				log.Warn("watching the kernel SAs failed; retrying", "err", err)
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
				}
			}
		}
	}()
	poll := time.NewTicker(s.o.Poll)
	defer poll.Stop()
	full := time.NewTimer(0)
	defer full.Stop()
	var events <-chan struct{}
	for {
		plan := s.o.Plan()
		empty := len(plan.Conns) == 0 && plan.RemoteAccess == nil
		s.mu.Lock()
		// Without IPsec charon is stopped (render.StrongSwan): the full pass alone clears what
		// is left in VPP, rather than a dial every Poll.
		changed := (s.loaded == nil && (!empty || s.charon != nil)) || (s.loaded != nil && !reflect.DeepEqual(*s.loaded, plan))
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			s.disconnect()
			return
		case <-s.kick:
		case _, ok := <-events:
			if !ok { // charon closed the session (restart): reconnect and reload
				events = nil
				s.disconnect()
			}
		case <-full.C:
			full.Reset(s.o.Interval)
		case <-poll.C:
			if !changed {
				continue
			}
		}
		events = s.pass(ctx, log, plan, events)
	}
}

func (s *Service) disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.charon != nil {
		_ = s.charon.Close()
		s.charon = nil
	}
	s.loaded = nil
}

// pass connects to charon if needed, loads a changed plan and copies the SAs. It returns the
// channel that signals charon's SA events.
func (s *Service) pass(ctx context.Context, log *slog.Logger, plan vpprender.IPsecPlan, events <-chan struct{}) <-chan struct{} {
	var problems []string
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s.mu.Lock()
	c := s.charon
	s.mu.Unlock()
	empty := len(plan.Conns) == 0 && plan.RemoteAccess == nil
	if c == nil {
		var err error
		c, err = DialCharon(s.o.Socket)
		if err != nil {
			if !empty {
				s.warnOnce(log, "strongSwan (charon) is not running; IPsec connections are down", err)
				problems = append(problems, "strongSwan (charon) is not running")
			}
			c = nil
		} else {
			ev, err := c.Events()
			if err != nil {
				_ = c.Close()
				c = nil
				problems = append(problems, "strongSwan: "+err.Error())
			} else {
				events = relay(ev)
				s.mu.Lock()
				s.charon, s.loaded, s.lastWarn = c, nil, ""
				s.mu.Unlock()
				log.Info("connected to strongSwan", "socket", s.o.Socket)
			}
		}
	}
	var children []Child
	if c != nil {
		s.mu.Lock()
		load := s.loaded == nil || !reflect.DeepEqual(*s.loaded, plan)
		var before *vpprender.IPsecPlan
		if s.loaded != nil {
			p := *s.loaded
			before = &p
		}
		s.mu.Unlock()
		if load {
			var creds Creds
			if ra := plan.RemoteAccess; ra != nil && s.o.Secrets == nil {
				problems = append(problems, "remote access certificate: no secret store")
			} else if ra != nil {
				var err error
				if creds.Server, err = ServerCredentials(s.o.Secrets, ra.ServerName); err != nil {
					problems = append(problems, "remote access certificate: "+err.Error())
				}
			}
			// Site certificates from the VPN CA, for connections that import none (ADR-0083).
			for _, conn := range plan.Conns {
				if !conn.Cert || len(conn.LocalCerts) > 0 {
					continue
				}
				if s.o.Secrets == nil {
					problems = append(problems, "ipsec "+conn.Name+" certificate: no secret store")
					continue
				}
				id := conn.LocalID
				if id == "" {
					id = conn.Local.String()
				}
				cred, err := SiteCredentials(s.o.Secrets, conn.Name, id)
				if err != nil {
					problems = append(problems, "ipsec "+conn.Name+" certificate: "+err.Error())
					continue
				}
				if creds.Sites == nil {
					creds.Sites = map[string]*Credentials{}
				}
				creds.Sites[conn.Name] = cred
			}
			if err := c.Load(ctx, plan, creds); err != nil {
				log.Warn("loading the IPsec configuration into strongSwan", "err", err)
				problems = append(problems, err.Error())
			} else {
				p := plan
				s.mu.Lock()
				s.loaded = &p
				s.mu.Unlock()
				log.Info("IPsec configuration loaded into strongSwan", "connections", len(plan.Conns), "remote_access", plan.RemoteAccess != nil)
			}
		}
		var err error
		children, err = c.Children(ctx)
		if err == nil {
			s.reinitiate(ctx, log, c, plan, children)
			if cut := revoked(before, plan, children); len(cut) > 0 {
				for _, u := range cut {
					if terr := c.Terminate(ctx, u); terr == nil {
						log.Info("remote-access user disconnected: no longer admitted or password changed", "user", u)
					}
				}
				children, err = c.Children(ctx)
			}
		}
		if err != nil {
			// The session is gone (charon restarted): reconnect and reload next pass.
			log.Warn("strongSwan session lost", "err", err)
			s.disconnect()
			events = nil
			problems = append(problems, "strongSwan: "+err.Error())
			s.Kick()
		}
	}
	running := c != nil
	kernel, err := s.o.Kernel.SAs()
	if err != nil {
		problems = append(problems, err.Error())
	}
	dp, err := s.o.VPP()
	if err == nil {
		res, cerr := Copy(ctx, dp, plan, children, kernel)
		for _, op := range res.Ops {
			log.Info("ipsec sa copier", "op", op)
		}
		for conn, why := range res.Unsupported {
			problems = append(problems, conn+": the data plane cannot carry the negotiated SA ("+why+")")
		}
		if cerr != nil {
			log.Warn("ipsec sa copier", "err", cerr)
			problems = append(problems, cerr.Error())
		}
	}
	if s.o.Logins != nil {
		logins := map[netip.Addr]string{}
		for _, ch := range children {
			if ch.Conn == raConn && ch.State == "INSTALLED" && ch.User != "" {
				for _, v := range ch.VIPs {
					logins[v] = ch.User
				}
			}
		}
		s.o.Logins(logins)
	}
	sort.Strings(problems)
	s.mu.Lock()
	s.status = Status{Running: running, Children: children, Problems: problems, At: time.Now().UTC()}
	s.mu.Unlock()
	return events
}

// reinitiate starts site-to-site connections that have no IKE SA: charon gives up when a peer
// refuses (NO_PROPOSAL_CHOSEN, AUTHENTICATION_FAILED), and the peer may be fixed later. Each is
// tried at most every Retry.
func (s *Service) reinitiate(ctx context.Context, log *slog.Logger, c *Charon, plan vpprender.IPsecPlan, children []Child) {
	up := map[string]bool{}
	for _, ch := range children {
		up[ch.Conn] = true
	}
	s.mu.Lock()
	if s.initiated == nil {
		s.initiated = map[string]time.Time{}
	}
	s.mu.Unlock()
	for _, conn := range plan.Conns {
		if conn.Remote == "%any" || up[connName(conn.Name)] {
			continue
		}
		s.mu.Lock()
		last, ok := s.initiated[conn.Name]
		if !ok { // loaded just now: charon starts it (start_action)
			s.initiated[conn.Name] = time.Now()
		}
		s.mu.Unlock()
		if !ok || time.Since(last) < s.o.Retry {
			continue
		}
		s.mu.Lock()
		s.initiated[conn.Name] = time.Now()
		s.mu.Unlock()
		if err := c.Initiate(ctx, conn.Name); err != nil {
			log.Warn("initiating an IPsec connection", "connection", conn.Name, "err", err)
		}
	}
}

func (s *Service) warnOnce(log *slog.Logger, msg string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastWarn == msg {
		return
	}
	s.lastWarn = msg
	log.Warn(msg, "err", err)
}

// relay turns VICI events into a signal channel (closed with the session).
func relay[T any](in <-chan T) <-chan struct{} {
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		for range in {
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()
	return out
}

// CA returns the remote-access CA certificate (PEM), creating the CA on first use.
func (s *Service) CA() (string, error) {
	if s.o.Secrets == nil {
		return "", errors.New("no secret store")
	}
	return CACert(s.o.Secrets)
}

// Initiate starts a site-to-site connection now.
func (s *Service) Initiate(ctx context.Context, conn string) error {
	c, err := s.session()
	if err != nil {
		return err
	}
	return c.Initiate(ctx, conn)
}

// Disconnect closes a remote-access user's sessions.
func (s *Service) Disconnect(ctx context.Context, user string) error {
	c, err := s.session()
	if err != nil {
		return err
	}
	return c.Terminate(ctx, user)
}

func (s *Service) session() (*Charon, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.charon == nil {
		return nil, errors.New("strongSwan (charon) is not running")
	}
	return s.charon, nil
}

// revoked returns the connected remote-access users who may no longer connect with the
// credentials they used (ADR-0091): no longer in the plan (deleted, disabled, expired, left the
// admitted groups) or whose password changed since the last load.
func revoked(before *vpprender.IPsecPlan, plan vpprender.IPsecPlan, children []Child) []string {
	now := map[string][]byte{}
	if ra := plan.RemoteAccess; ra != nil {
		for _, u := range ra.Users {
			now[strings.ToLower(u.Name)] = u.Password
		}
	}
	old := map[string][]byte{}
	if before != nil && before.RemoteAccess != nil {
		for _, u := range before.RemoteAccess.Users {
			old[strings.ToLower(u.Name)] = u.Password
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, ch := range children {
		k := strings.ToLower(ch.User)
		if ch.Conn != raConn || ch.User == "" || seen[k] {
			continue
		}
		seen[k] = true
		pw, ok := now[k]
		if pw0, was := old[k]; !ok || (was && !bytes.Equal(pw0, pw)) {
			out = append(out, ch.User)
		}
	}
	sort.Strings(out)
	return out
}
