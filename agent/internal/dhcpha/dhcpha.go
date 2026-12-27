// Package dhcpha keeps the DHCP service of an HA pair on the active node (AGT-10, ADR-0122 §3).
//
// Both nodes run Kea with its HA hook in hot-standby mode: the primary's server answers and
// the secondary's holds every lease. Kea fails over by itself only when the two servers lose
// contact. When VRRP moves the virtual addresses while both servers still talk (a tracked
// link failed on the primary), Kea would keep answering from the node clients no longer
// reach. So each agent steers its local servers by its node's VRRP state:
//
//   - active, local server not answering: ha-maintenance-start, which puts the partner in
//     maintenance and makes this server answer; with the partner gone it moves to
//     partner-down after Kea's 10 s timeout. A server in-maintenance waits for its partner's
//     agent to cancel the maintenance (as below); it is reset (ha-reset) when the partner
//     is evidently not holding it: in partner-down (this server came back from a failure
//     with a stale state), out of touch (the partner failed too), or after two minutes;
//   - standby, local server answering because of an earlier ha-maintenance-start
//     (partner-in-maintenance): ha-maintenance-cancel, so the pair returns to hot-standby;
//   - anything else is Kea's own business (syncing, partner-down and its recovery).
//
// Each agent acts only on its own servers, so the two never race on one server. The
// behaviour of these commands was checked against two Kea 2.6.3 servers (Debian trixie).
package dhcpha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

// Role is what the node's VRRP state asks of its DHCP servers.
type Role int

const (
	// Hold: no decision (standalone, a split pair, or the state is unknown).
	Hold Role = iota
	// Serve: the node is active.
	Serve
	// Stand: the node is standby.
	Stand
)

// Options configure a Steer.
type Options struct {
	// Sockets are the Kea control sockets (kea-dhcp4, kea-dhcp6); a missing one is skipped.
	Sockets []string
	// Want is the node's role now.
	Want     func() Role
	Interval time.Duration // default 10 s
	Logger   *slog.Logger
	Dial     func(ctx context.Context, socket string) (net.Conn, error)
	Now      func() time.Time
}

// Steer keeps the local Kea servers in line with the node's VRRP state.
type Steer struct {
	o    Options
	kick chan struct{}
	mu   sync.Mutex
	last map[string]State
	// waiting: since when a server has been in maintenance while the node is active.
	waiting map[string]time.Time
}

// State is a server's HA state as last read.
type State struct {
	State   string   `json:"state"`
	Scopes  []string `json:"scopes"`
	Partner string   `json:"partner_state,omitempty"`
	Action  string   `json:"action,omitempty"`
	Error   string   `json:"error,omitempty"`
	Checked time.Time
}

// New returns a Steer; Run starts it.
func New(o Options) *Steer {
	if o.Interval <= 0 {
		o.Interval = 10 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Dial == nil {
		o.Dial = func(ctx context.Context, socket string) (net.Conn, error) {
			return ctlsock.Dial(ctx, socket)
		}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Steer{o: o, kick: make(chan struct{}, 1), last: map[string]State{}, waiting: map[string]time.Time{}}
}

// Kick asks for a check now (the node's role changed).
func (s *Steer) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// States are the servers' states as last read, by socket.
func (s *Steer) States() map[string]State {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]State, len(s.last))
	for k, v := range s.last {
		out[k] = v
	}
	return out
}

// Run steers until ctx ends.
func (s *Steer) Run(ctx context.Context) {
	t := time.NewTicker(s.o.Interval)
	defer t.Stop()
	for {
		s.Reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// Reconcile checks each server once and sends at most one command to it.
func (s *Steer) Reconcile(ctx context.Context) {
	want := s.o.Want()
	for _, sock := range s.o.Sockets {
		if _, err := os.Stat(sock); err != nil {
			continue // the server is not running (no DHCP service configured)
		}
		st := s.reconcile(ctx, sock, want)
		st.Checked = s.o.Now()
		s.mu.Lock()
		s.last[sock] = st
		s.mu.Unlock()
	}
}

func (s *Steer) reconcile(ctx context.Context, sock string, want Role) State {
	var status struct {
		HA []struct {
			Servers struct {
				Local struct {
					State  string   `json:"state"`
					Scopes []string `json:"scopes"`
				} `json:"local"`
				Remote struct {
					LastState   string `json:"last-state"`
					Interrupted bool   `json:"communication-interrupted"`
				} `json:"remote"`
			} `json:"ha-servers"`
		} `json:"high-availability"`
	}
	res, err := s.command(ctx, sock, "status-get", &status)
	if err != nil {
		return State{Error: err.Error()}
	}
	if res != 0 || len(status.HA) == 0 {
		return State{} // no HA hook: a standalone server
	}
	local, remote := status.HA[0].Servers.Local, status.HA[0].Servers.Remote
	st := State{State: local.State, Scopes: local.Scopes, Partner: remote.LastState}
	serving := len(local.Scopes) > 0
	stuck := false
	if want == Serve && !serving && local.State == "in-maintenance" {
		s.mu.Lock()
		if s.waiting[sock].IsZero() {
			s.waiting[sock] = s.o.Now()
		}
		stuck = s.o.Now().Sub(s.waiting[sock]) > 2*time.Minute
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		delete(s.waiting, sock)
		s.mu.Unlock()
	}
	switch {
	case want == Serve && !serving && local.State == "in-maintenance" && (remote.LastState == "partner-down" || remote.Interrupted || stuck):
		st.Action = "ha-reset"
	case want == Serve && !serving && local.State == "hot-standby":
		st.Action = "ha-maintenance-start"
	case want == Stand && serving && local.State == "partner-in-maintenance":
		st.Action = "ha-maintenance-cancel"
	default:
		return st
	}
	s.o.Logger.Info("moving the DHCP service with the HA state", "socket", sock, "kea_state", local.State, "partner", remote.LastState, "command", st.Action)
	res, err = s.command(ctx, sock, st.Action, nil)
	if err == nil && res != 0 {
		err = fmt.Errorf("%s refused (result %d)", st.Action, res)
	}
	if err != nil {
		st.Error = err.Error()
		s.o.Logger.Warn("moving the DHCP service failed", "socket", sock, "command", st.Action, "err", err)
	}
	return st
}

// command sends one command and decodes the reply's arguments into args. ha-maintenance-start
// waits for the partner up to Kea's 10 s HTTP timeout, so the deadline is 30 s.
func (s *Steer) command(ctx context.Context, sock, cmd string, args any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := s.o.Dial(ctx, sock)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	req, _ := json.Marshal(map[string]any{"command": cmd})
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	// Kea answers with one JSON object and closes the connection.
	var reply struct {
		Result    int             `json:"result"`
		Text      string          `json:"text"`
		Arguments json.RawMessage `json:"arguments"`
	}
	dec := json.NewDecoder(conn)
	if err := dec.Decode(&reply); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, fmt.Errorf("%s: no reply", cmd)
		}
		return 0, fmt.Errorf("%s: %w", cmd, err)
	}
	if args != nil && len(reply.Arguments) > 0 && reply.Result == 0 {
		if err := json.Unmarshal(reply.Arguments, args); err != nil {
			return 0, fmt.Errorf("%s: %w", cmd, err)
		}
	}
	return reply.Result, nil
}
