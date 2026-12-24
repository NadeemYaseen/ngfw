// Package access keeps network access control's runtime state (FW-15, ADR-0112 §2): the
// devices an operator approved and the users logged in at the captive portal. Both are
// operational acts, not configuration: they survive restarts in one JSON file and are never
// overwritten by a configuration push.
package access

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/macmap"
)

// DeviceApproval is a device an operator let in.
type DeviceApproval struct {
	MAC  string `json:"mac"`
	Name string `json:"name,omitempty"`
	// By is the administrator who approved it.
	By string    `json:"by"`
	At time.Time `json:"at"`
	// Expires ends the approval (zero: until revoked).
	Expires time.Time `json:"expires,omitzero"`
}

// PortalSession is a portal login.
type PortalSession struct {
	ID string `json:"id"`
	// MAC is the device's MAC when the appliance knows it (the client is on a connected
	// network); the session then follows the device to new addresses. Without it the session
	// holds Addr only.
	MAC  string     `json:"mac,omitempty"`
	Addr netip.Addr `json:"addr"`
	User string     `json:"user"`
	// Method is how the password was checked: directory or radius.
	Method  string    `json:"method"`
	Since   time.Time `json:"since"`
	Expires time.Time `json:"expires"`
}

// Methods of a session.
const (
	MethodDirectory = authn.MethodDirectory
	MethodRADIUS    = authn.MethodRADIUS
)

type state struct {
	Approvals []DeviceApproval `json:"approvals"`
	Sessions  []PortalSession  `json:"sessions"`
}

// Store holds approvals and sessions, saved to a file on every change.
type Store struct {
	path string
	now  func() time.Time

	mu        sync.Mutex
	approvals map[string]DeviceApproval
	sessions  map[string]PortalSession
	version   uint64
	onChange  func()
}

// Errors of the store.
var (
	ErrBadMAC   = errors.New("access: not a unicast MAC address")
	ErrNotFound = errors.New("access: no such device or session")
)

// MaxEntries bounds approvals and sessions each: the file and the compiled ACLs stay small
// (a site with more devices uses exemptions by network).
const MaxEntries = 4096

// Open loads the store from path (missing: empty). now may be nil.
func Open(path string, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{path: path, now: now, approvals: map[string]DeviceApproval{}, sessions: map[string]PortalSession{}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("access: %s: %w", path, err)
	}
	for _, a := range st.Approvals {
		if m := macmap.Normalize(a.MAC); m != "" {
			a.MAC = m
			s.approvals[m] = a
		}
	}
	for _, x := range st.Sessions {
		if x.ID != "" && x.Addr.IsValid() {
			s.sessions[x.ID] = x
		}
	}
	return s, nil
}

// OnChange sets the function called (outside the lock) after every change: the firewall is
// recompiled at once rather than at the next poll (ADR-0112 §3).
func (s *Store) OnChange(f func()) {
	s.mu.Lock()
	s.onChange = f
	s.mu.Unlock()
}

// changed saves and bumps the version; called with the lock held. It returns the change hook.
func (s *Store) changed() (func(), error) {
	s.version++
	st := state{Approvals: slices.Collect(maps.Values(s.approvals)), Sessions: slices.Collect(maps.Values(s.sessions))}
	slices.SortFunc(st.Approvals, func(a, b DeviceApproval) int { return strings.Compare(a.MAC, b.MAC) })
	slices.SortFunc(st.Sessions, func(a, b PortalSession) int { return strings.Compare(a.ID, b.ID) })
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return s.onChange, err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return s.onChange, err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return s.onChange, err
	}
	return s.onChange, os.Rename(tmp, s.path)
}

func notify(f func()) {
	if f != nil {
		f()
	}
}

// Approve lets a device in (replacing an earlier approval of it).
func (s *Store) Approve(mac, name, by string, expires time.Time) (DeviceApproval, error) {
	m := macmap.Normalize(mac)
	if m == "" {
		return DeviceApproval{}, ErrBadMAC
	}
	s.mu.Lock()
	if _, ok := s.approvals[m]; !ok && len(s.approvals) >= MaxEntries {
		s.mu.Unlock()
		return DeviceApproval{}, fmt.Errorf("access: at most %d approved devices", MaxEntries)
	}
	a := DeviceApproval{MAC: m, Name: strings.TrimSpace(name), By: by, At: s.now().UTC(), Expires: expires.UTC()}
	if expires.IsZero() {
		a.Expires = time.Time{}
	}
	s.approvals[m] = a
	f, err := s.changed()
	s.mu.Unlock()
	notify(f)
	return a, err
}

// Revoke removes a device's approval and ends its portal sessions.
func (s *Store) Revoke(mac string) error {
	m := macmap.Normalize(mac)
	if m == "" {
		return ErrBadMAC
	}
	s.mu.Lock()
	_, found := s.approvals[m]
	delete(s.approvals, m)
	for id, x := range s.sessions {
		if x.MAC == m {
			delete(s.sessions, id)
			found = true
		}
	}
	if !found {
		s.mu.Unlock()
		return ErrNotFound
	}
	f, err := s.changed()
	s.mu.Unlock()
	notify(f)
	return err
}

// Login starts a session, ending any earlier one of the same device (MAC, or address
// without one).
func (s *Store) Login(mac string, addr netip.Addr, user, method string, length time.Duration) (PortalSession, error) {
	var idb [12]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return PortalSession{}, err
	}
	now := s.now().UTC()
	x := PortalSession{ID: hex.EncodeToString(idb[:]), MAC: macmap.Normalize(mac), Addr: addr.Unmap(), User: user, Method: method, Since: now, Expires: now.Add(length)}
	s.mu.Lock()
	for id, o := range s.sessions {
		if (x.MAC != "" && o.MAC == x.MAC) || o.Addr == x.Addr {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) >= MaxEntries {
		s.mu.Unlock()
		return PortalSession{}, fmt.Errorf("access: at most %d portal sessions", MaxEntries)
	}
	s.sessions[x.ID] = x
	f, err := s.changed()
	s.mu.Unlock()
	notify(f)
	return x, err
}

// Logout ends a session by its id.
func (s *Store) Logout(id string) error {
	return s.end(func(x PortalSession) bool { return x.ID == id })
}

// End ends the sessions drop reports true for and returns them; nothing ended is no change.
func (s *Store) End(drop func(PortalSession) bool) []PortalSession {
	s.mu.Lock()
	var ended []PortalSession
	for id, x := range s.sessions {
		if drop(x) {
			ended = append(ended, x)
			delete(s.sessions, id)
		}
	}
	if len(ended) == 0 {
		s.mu.Unlock()
		return nil
	}
	f, _ := s.changed()
	s.mu.Unlock()
	notify(f)
	return ended
}

func (s *Store) end(match func(PortalSession) bool) error {
	if len(s.End(match)) == 0 {
		return ErrNotFound
	}
	return nil
}

// Expire drops approvals and sessions past their expiry and reports whether any was.
func (s *Store) Expire() bool {
	now := s.now()
	s.mu.Lock()
	n := 0
	for m, a := range s.approvals {
		if !a.Expires.IsZero() && !now.Before(a.Expires) {
			delete(s.approvals, m)
			n++
		}
	}
	for id, x := range s.sessions {
		if !now.Before(x.Expires) {
			delete(s.sessions, id)
			n++
		}
	}
	if n == 0 {
		s.mu.Unlock()
		return false
	}
	f, _ := s.changed()
	s.mu.Unlock()
	notify(f)
	return true
}

// Approvals returns the current approvals, by MAC.
func (s *Store) Approvals() []DeviceApproval {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Collect(maps.Values(s.approvals))
	slices.SortFunc(out, func(a, b DeviceApproval) int { return strings.Compare(a.MAC, b.MAC) })
	return out
}

// Sessions returns the current sessions, newest first.
func (s *Store) Sessions() []PortalSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Collect(maps.Values(s.sessions))
	slices.SortFunc(out, func(a, b PortalSession) int { return b.Since.Compare(a.Since) })
	return out
}

// Version changes with every change.
func (s *Store) Version() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// MACs are the MACs of approved devices and sessions: the tracker must follow them.
func (s *Store) MACs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Collect(maps.Keys(s.approvals))
	for _, x := range s.sessions {
		if x.MAC != "" {
			out = append(out, x.MAC)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// sessionAddrs are the addresses a session holds: its device's current ones when the MAC is
// known (never an address the device gave up), else the address it logged in from.
func sessionAddrs(x PortalSession, lookup func(string) []netip.Addr) []netip.Addr {
	if x.MAC == "" {
		return []netip.Addr{x.Addr}
	}
	if lookup == nil {
		return nil
	}
	return lookup(x.MAC)
}

// Authorized returns the addresses of approved and logged-in devices now, sorted; lookup gives
// a MAC's current addresses (the tracker).
func (s *Store) Authorized(lookup func(string) []netip.Addr) []netip.Addr {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []netip.Addr
	if lookup != nil {
		for _, a := range s.approvals {
			if a.Expires.IsZero() || now.Before(a.Expires) {
				out = append(out, lookup(a.MAC)...)
			}
		}
	}
	for _, x := range s.sessions {
		if now.Before(x.Expires) {
			out = append(out, sessionAddrs(x, lookup)...)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// Logins returns the addresses of portal sessions and their users, for the login table
// (ADR-0050).
func (s *Store) Logins(lookup func(string) []netip.Addr) map[netip.Addr]string {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[netip.Addr]string{}
	for _, x := range s.sessions {
		if now.Before(x.Expires) {
			for _, a := range sessionAddrs(x, lookup) {
				out[a] = x.User
			}
		}
	}
	return out
}

// State is what the store says about one client.
type State struct {
	Approved *DeviceApproval
	Session  *PortalSession
}

// Lookup returns the approval and session of the client with mac (may be "") at addr.
func (s *Store) Lookup(mac string, addr netip.Addr) State {
	now := s.now()
	m := macmap.Normalize(mac)
	addr = addr.Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	var st State
	if a, ok := s.approvals[m]; ok && m != "" && (a.Expires.IsZero() || now.Before(a.Expires)) {
		st.Approved = &a
	}
	for _, x := range s.sessions {
		if now.Before(x.Expires) && ((m != "" && x.MAC == m) || (x.MAC == "" && x.Addr == addr)) {
			st.Session = &x
			break
		}
	}
	return st
}
