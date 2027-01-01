// Package radius receives RADIUS accounting (RFC 2866) from Wi-Fi controllers, VPN gateways and
// 802.1X switches, and keeps the table of who is logged in at which address: the identity
// source of user-based firewall rules (ADR-0050). Only accounting is implemented; the appliance
// never authenticates users itself.
package radius

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/logins"
	"github.com/gencore/ngfw/pkg/radacct"
)

// Login is one user logged in at an address.
type Login struct {
	IP      netip.Addr `json:"ip"`
	User    string     `json:"user"`
	Groups  []string   `json:"groups,omitempty"`
	Source  string     `json:"source" jsonschema:"description=The RADIUS client that reported it"`
	Since   time.Time  `json:"since"`
	Expires time.Time  `json:"expires"`
	// own are the groups the source reported (RADIUS Class, Filter-Id); Groups adds the
	// directory's (ADR-0152).
	own []string
}

// Table is the current logins, by address. A login expires when no Start or Interim-Update
// renews it within the session timeout (a missed Stop must not keep a user's rules on an
// address forever).
type Table struct {
	mu     sync.Mutex
	logins map[netip.Addr]Login
	// ended are logins that ended in the last EndedMemory, by address, newest first: flow
	// records arrive after their packets and belong to the user of their time (ADR-0055).
	ended   map[netip.Addr][]Login
	timeout time.Duration
	now     func() time.Time
	version uint64
	// refused counts Starts not recorded because the table was full (MaxLogins).
	refused uint64
	// groupsOf gives the directory groups of a user (ADR-0091, ADR-0152).
	groupsOf func(user string) []string
	history  *History
}

// History is where logins are also recorded for IPDR (ADR-0183 §4).
type History struct {
	Tracker *logins.Tracker
	Device  string
	// Describe completes a login that a source knows only by address and user.
	Describe func(source string, l *logins.Login)
	// Skip is the source that reports its logins to the tracker itself.
	Skip string
}

// SetHistory makes the table record every login in the history; nil stops it.
func (t *Table) SetHistory(h *History) {
	t.mu.Lock()
	t.history = h
	t.mu.Unlock()
}

func (t *Table) hist() *History { t.mu.Lock(); defer t.mu.Unlock(); return t.history }

func (t *Table) timeoutNow() time.Duration { t.mu.Lock(); defer t.mu.Unlock(); return t.timeout }

// SetDirectory sets how the table finds the directory groups of a user: the network user
// directory (ADR-0091) or LDAP (ADR-0152). Every login gets them besides its own; nil: none.
// It must not block: Regroup applies groups learned later.
func (t *Table) SetDirectory(groupsOf func(user string) []string) {
	t.mu.Lock()
	t.groupsOf = groupsOf
	t.mu.Unlock()
}

// MaxLogins bounds the table (SEC-08): a client that holds the shared secret, or a broken one,
// cannot grow the agent's memory without limit. Far above the sessions of one site.
const MaxLogins = 262144

// NewTable creates an empty table; timeout 0 means 12 hours.
func NewTable(timeout time.Duration, now func() time.Time) *Table {
	if timeout <= 0 {
		timeout = 12 * time.Hour
	}
	if now == nil {
		now = time.Now
	}
	return &Table{logins: map[netip.Addr]Login{}, ended: map[netip.Addr][]Login{}, timeout: timeout, now: now}
}

// EndedMemory is how long a login is remembered after it ended, for UserAt.
const EndedMemory = 15 * time.Minute

// end records a login that ended now (Expires becomes the end time). Caller holds mu.
func (t *Table) end(l Login, at time.Time) {
	if at.Before(l.Expires) {
		l.Expires = at
	}
	list := append([]Login{l}, t.ended[l.IP]...)
	keep := list[:0]
	for _, e := range list {
		if at.Sub(e.Expires) < EndedMemory {
			keep = append(keep, e)
		}
	}
	if len(keep) == 0 {
		delete(t.ended, l.IP)
		return
	}
	t.ended[l.IP] = keep
}

// UserAt returns the user logged in at ip at time at: the current login if it began by then,
// else a login that ended within EndedMemory and covered that time; "" if none (ADR-0055).
func (t *Table) UserAt(ip netip.Addr, at time.Time) string {
	ip = ip.Unmap()
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if l, ok := t.logins[ip]; ok {
		if now.Before(l.Expires) {
			if !at.Before(l.Since.Add(-time.Minute)) {
				return l.User
			}
		} else {
			delete(t.logins, ip)
			t.version++
			t.end(l, l.Expires)
		}
	}
	for _, e := range t.ended[ip] {
		if now.Sub(e.Expires) >= EndedMemory {
			break
		}
		if !at.Before(e.Since.Add(-time.Minute)) && at.Before(e.Expires) {
			return e.User
		}
	}
	return ""
}

// Version changes whenever the set of (address, user, groups) changes; expiry is applied first.
func (t *Table) Version() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	return t.version
}

func (t *Table) expire() {
	now := t.now()
	for ip, l := range t.logins {
		if !now.Before(l.Expires) {
			delete(t.logins, ip)
			t.version++
			t.end(l, l.Expires)
		}
	}
	// Ended logins of addresses that never log in again are forgotten too.
	for ip, list := range t.ended {
		if len(list) == 0 || now.Sub(list[0].Expires) >= EndedMemory {
			delete(t.ended, ip)
		}
	}
}

// Refused is how many logins were not recorded because the table was full.
func (t *Table) Refused() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.refused
}

// Logins returns the current logins sorted by address.
func (t *Table) Logins() []Login {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	out := make([]Login, 0, len(t.logins))
	for _, l := range t.logins {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out
}

// Addresses returns the addresses of the logins whose user name or one of whose groups is in
// names (case-insensitive), sorted.
func (t *Table) Addresses(names []string) []netip.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	var out []netip.Addr
	for ip, l := range t.logins {
		if matches(l, names) {
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

func matches(l Login, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(n, l.User) || slices.ContainsFunc(l.Groups, func(g string) bool { return strings.EqualFold(g, n) }) {
			return true
		}
	}
	return false
}

func (t *Table) set(l Login) {
	t.mu.Lock()
	groupsOf := t.groupsOf
	t.mu.Unlock()
	l.own = l.Groups
	l.Groups = withDirectory(l.own, l.User, groupsOf)
	t.mu.Lock()
	defer t.mu.Unlock()
	prev, ok := t.logins[l.IP]
	if !ok && len(t.logins) >= MaxLogins {
		t.refused++
		return
	}
	if ok && prev.User == l.User {
		l.Since = prev.Since
	} else if ok {
		t.end(prev, t.now())
	}
	if !ok || prev.User != l.User || !slices.Equal(prev.Groups, l.Groups) {
		t.version++
	}
	t.logins[l.IP] = l
}

// withDirectory is a login's own groups and the user's directory groups, sorted, without
// duplicates (case-insensitively).
func withDirectory(own []string, user string, groupsOf func(string) []string) []string {
	if groupsOf == nil {
		return own
	}
	dir := groupsOf(user)
	if len(dir) == 0 {
		return own
	}
	out := slices.Clone(own)
	for _, g := range dir {
		if !slices.ContainsFunc(out, func(x string) bool { return strings.EqualFold(x, g) }) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// Regroup looks the directory groups of every login up again: a directory lookup that
// completed after the login started, or a changed directory (ADR-0152).
func (t *Table) Regroup() {
	t.mu.Lock()
	groupsOf := t.groupsOf
	snap := maps.Clone(t.logins)
	t.mu.Unlock()
	next := map[netip.Addr][]string{}
	for ip, l := range snap {
		if g := withDirectory(l.own, l.User, groupsOf); !slices.Equal(g, l.Groups) {
			next[ip] = g
		}
	}
	if len(next) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for ip, g := range next {
		if l, ok := t.logins[ip]; ok && l.User == snap[ip].User {
			l.Groups = g
			t.logins[ip] = l
			t.version++
		}
	}
}

// Users lists the users logged in now, for the directory to keep their groups fresh.
func (t *Table) Users() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, l := range t.logins {
		if k := strings.ToLower(l.User); !seen[k] {
			seen[k] = true
			out = append(out, l.User)
		}
	}
	slices.Sort(out)
	return out
}

func (t *Table) remove(ip netip.Addr, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l, ok := t.logins[ip]; ok && (user == "" || strings.EqualFold(l.User, user)) {
		delete(t.logins, ip)
		t.version++
		t.end(l, t.now())
	}
}

func (t *Table) removeSource(src string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for ip, l := range t.logins {
		if l.Source == src {
			delete(t.logins, ip)
			t.version++
			t.end(l, t.now())
		}
	}
}

// SyncSource makes the logins of one source the given set (address to user): the agent's own
// login sources (IPsec remote access, ADR-0077) report who is connected on every pass. New
// logins start, those still there are renewed, the rest end. User names are cleaned as RADIUS
// ones are.
func (t *Table) SyncSource(source string, want map[netip.Addr]string) {
	now := t.now()
	if h := t.hist(); h != nil && source != h.Skip {
		ls := make([]logins.Login, 0, len(want))
		for ip, user := range want {
			l := logins.Login{User: radacct.Printable([]byte(user)), Addr: ip}
			if h.Describe != nil {
				h.Describe(source, &l)
			}
			ls = append(ls, l)
		}
		h.Tracker.Sync(h.Device, source, "", ls, now)
	}
	for ip, user := range want {
		user = radacct.Printable([]byte(user))
		if !ip.IsValid() || user == "" {
			continue
		}
		t.set(Login{IP: ip.Unmap(), User: user, Source: source, Since: now, Expires: now.Add(t.timeout)})
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for ip, l := range t.logins {
		if _, keep := want[ip]; l.Source == source && !keep {
			delete(t.logins, ip)
			t.version++
			t.end(l, now)
		}
	}
}

// Client is a RADIUS client allowed to send accounting, with its shared secret.
type Client struct {
	Prefix netip.Prefix
	Secret []byte
}

// Errors of Handle; a request that fails is dropped without an answer (RFC 2866 §2).
var (
	ErrUnknownClient = errors.New("radius: request from an unknown client")
	ErrMalformed     = radacct.ErrMalformed
	ErrAuthenticator = radacct.ErrAuthenticator
)

// Handle processes one Accounting-Request from src and returns the Accounting-Response to send.
func (t *Table) Handle(pkt []byte, src netip.Addr, clients []Client) ([]byte, error) {
	var secret []byte
	for _, c := range clients {
		if c.Prefix.Contains(src.Unmap()) {
			secret = c.Secret
			break
		}
	}
	if secret == nil {
		return nil, ErrUnknownClient
	}
	r, err := radacct.Decode(pkt, secret)
	if err != nil {
		return nil, err
	}
	source := src.Unmap().String()
	now := t.now()
	switch r.Status {
	case radacct.Start, radacct.Interim:
		if r.Addr.IsValid() && r.User != "" {
			t.set(Login{IP: r.Addr, User: r.User, Groups: r.Groups, Source: source, Since: now, Expires: now.Add(t.timeoutNow())})
		}
	case radacct.Stop:
		if r.Addr.IsValid() {
			t.remove(r.Addr, r.User)
		}
	case radacct.On, radacct.Off:
		t.removeSource(source)
	}
	if h := t.hist(); h != nil {
		nas := source
		if r.NASID != "" {
			nas = r.NASID
		} else if r.NASAddr.IsValid() {
			nas = r.NASAddr.String()
		}
		r.Track(h.Tracker, h.Device, "radius", nas, now)
	}
	return radacct.Response(pkt, secret), nil
}
