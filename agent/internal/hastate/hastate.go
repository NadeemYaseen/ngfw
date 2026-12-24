// Package hastate follows this node's part in an HA pair (AGT-10, ADR-0122): it reads the
// data plane's virtual routers every interval, keeps the last status for the API, and reports
// when the node's role changes (active, standby, partial), so that events are raised and
// the services that run only on the active node follow.
package hastate

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Node states.
const (
	Standalone = "standalone" // no HA configured
	Active     = "active"     // master of every group: holds every virtual address
	Standby    = "standby"    // master of no group
	Partial    = "partial"    // master of some groups only (a tracked interface on each side)
	Unknown    = "unknown"    // the data plane could not be read
)

// Group is one virtual router as the data plane reports it.
type Group struct {
	Interface string   `json:"interface"`
	VRID      int      `json:"vrid"`
	IPv6      bool     `json:"ipv6"`
	State     string   `json:"state" jsonschema:"enum=init,enum=backup,enum=master,enum=interface-down"`
	Priority  int      `json:"priority" jsonschema:"description=Configured priority for this node's role"`
	Adjusted  int      `json:"adjusted_priority" jsonschema:"description=After the decrements of tracked interfaces that are down"`
	Addresses []string `json:"addresses"`
	Peers     []string `json:"peers,omitempty"`
	Tracked   []string `json:"tracked,omitempty"`
}

// Config is the HA part of the applied configuration.
type Config struct {
	Mode, Role, Peer string
	Groups           int
}

// Status is the node's HA state.
type Status struct {
	Mode  string `json:"mode" jsonschema:"enum=standalone,enum=active-passive"`
	Role  string `json:"role,omitempty" jsonschema:"enum=primary,enum=secondary"`
	Peer  string `json:"peer,omitempty"`
	State string `json:"state" jsonschema:"enum=standalone,enum=active,enum=standby,enum=partial,enum=unknown"`
	// Since is when the node entered State (as seen by this agent).
	Since  time.Time `json:"since"`
	Groups []Group   `json:"groups"`
	Error  string    `json:"error,omitempty"`
}

// Options configure a Monitor.
type Options struct {
	// Config is the HA configuration last applied; Read reads the virtual routers.
	Config func() Config
	Read   func(context.Context) ([]Group, error)
	// OnChange is called (from the monitor's goroutine) when State changes.
	OnChange func(prev, cur Status)
	Interval time.Duration // default 1 s
	Logger   *slog.Logger
	Now      func() time.Time
}

// Monitor polls the HA state.
type Monitor struct {
	o  Options
	mu sync.RWMutex
	st Status
}

// New returns a monitor; Run starts it.
func New(o Options) *Monitor {
	if o.Interval <= 0 {
		o.Interval = time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Monitor{o: o, st: Status{Mode: Standalone, State: Standalone, Since: o.Now(), Groups: []Group{}}}
}

// Status is the last state read.
func (m *Monitor) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.st
	s.Groups = slices.Clone(s.Groups)
	return s
}

// Active reports whether this node should run the services of the active node: standalone,
// or master of the group on iface (any group when iface is empty). An unknown state counts as
// not active only when HA is configured.
func (m *Monitor) Active(iface string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	switch m.st.State {
	case Standalone, Active:
		return true
	case Standby, Unknown:
		return false
	}
	for _, g := range m.st.Groups {
		if (iface == "" || g.Interface == iface) && g.State == "master" {
			return true
		}
	}
	return false
}

// Run polls until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.o.Interval)
	defer t.Stop()
	for {
		m.Poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Poll reads the state once.
func (m *Monitor) Poll(ctx context.Context) {
	cfg := Config{}
	if m.o.Config != nil {
		cfg = m.o.Config()
	}
	next := Status{Mode: Standalone, State: Standalone, Groups: []Group{}}
	if cfg.Mode != "" && cfg.Mode != Standalone {
		next.Mode, next.Role, next.Peer = cfg.Mode, cfg.Role, cfg.Peer
		groups, err := []Group(nil), error(nil)
		if cfg.Groups == 0 {
			err = errNoGroups
		} else {
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			groups, err = m.o.Read(rctx)
			cancel()
		}
		switch {
		case err != nil:
			next.State, next.Error = Unknown, err.Error()
		default:
			next.Groups = groups
			next.State = nodeState(groups)
		}
	}
	m.mu.Lock()
	prev := m.st
	next.Since = prev.Since
	changed := next.State != prev.State
	if changed {
		next.Since = m.o.Now()
	}
	m.st = next
	m.mu.Unlock()
	if changed {
		m.o.Logger.Info("HA state changed", "from", prev.State, "to", next.State, "role", next.Role)
		if m.o.OnChange != nil {
			m.o.OnChange(prev, next)
		}
	}
}

var errNoGroups = errors.New("HA is configured, but the data plane has no virtual routers (VPP's vrrp plugin missing, or the configuration not applied yet)")

func nodeState(groups []Group) string {
	masters := 0
	for _, g := range groups {
		if g.State == "master" {
			masters++
		}
	}
	switch {
	case len(groups) == 0:
		// Configured but nothing in the data plane (no plugin, or not yet applied).
		return Standby
	case masters == len(groups):
		return Active
	case masters == 0:
		return Standby
	}
	return Partial
}
