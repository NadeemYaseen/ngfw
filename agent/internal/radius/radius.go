// Package radius receives RADIUS accounting (RFC 2866) from Wi-Fi controllers, VPN gateways and
// 802.1X switches, and keeps the table of who is logged in at which address: the identity
// source of user-based firewall rules (ADR-0050). Only accounting is implemented; the appliance
// never authenticates users itself.
package radius

import (
	"crypto/md5" //nolint:gosec // RFC 2866 defines the authenticators with MD5
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// RADIUS codes and attributes used here.
const (
	codeAccountingRequest  = 4
	codeAccountingResponse = 5

	attrUserName        = 1
	attrFramedIPAddress = 8
	attrFilterID        = 11
	attrClass           = 25
	attrAcctStatusType  = 40
	attrAcctSessionID   = 44

	statusStart   = 1
	statusStop    = 2
	statusInterim = 3
	statusOn      = 7 // Accounting-On: the client restarted; its sessions are gone
	statusOff     = 8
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
}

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
	for ip, user := range want {
		user = printable([]byte(user))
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
	ErrMalformed     = errors.New("radius: malformed packet")
	ErrAuthenticator = errors.New("radius: wrong request authenticator (shared secret mismatch)")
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
	if len(pkt) < 20 || pkt[0] != codeAccountingRequest {
		return nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(pkt[2:4]))
	if n < 20 || n > len(pkt) || n > 4096 {
		return nil, ErrMalformed
	}
	pkt = pkt[:n]
	// Request Authenticator = MD5(Code+Identifier+Length+16 zero octets+Attributes+Secret).
	h := md5.New() //nolint:gosec // RFC 2866
	h.Write(pkt[:4])
	h.Write(make([]byte, 16))
	h.Write(pkt[20:])
	h.Write(secret)
	if subtle.ConstantTimeCompare(h.Sum(nil), pkt[4:20]) != 1 {
		return nil, ErrAuthenticator
	}
	attrs, err := parseAttrs(pkt[20:])
	if err != nil {
		return nil, err
	}
	status := uint32(0)
	if v := attrs[attrAcctStatusType]; len(v) > 0 && len(v[0]) == 4 {
		status = binary.BigEndian.Uint32(v[0])
	}
	source := src.Unmap().String()
	var ip netip.Addr
	if v := attrs[attrFramedIPAddress]; len(v) > 0 && len(v[0]) == 4 {
		ip = netip.AddrFrom4([4]byte(v[0]))
	}
	user := ""
	if v := attrs[attrUserName]; len(v) > 0 {
		user = printable(v[0])
	}
	switch status {
	case statusStart, statusInterim:
		if ip.IsValid() && user != "" {
			var groups []string
			for _, a := range []byte{attrClass, attrFilterID} {
				for _, v := range attrs[a] {
					if g := printable(v); g != "" && !slices.Contains(groups, g) {
						groups = append(groups, g)
					}
				}
			}
			slices.Sort(groups)
			now := t.now()
			t.set(Login{IP: ip, User: user, Groups: groups, Source: source, Since: now, Expires: now.Add(t.timeout)})
		}
	case statusStop:
		if ip.IsValid() {
			t.remove(ip, user)
		}
	case statusOn, statusOff:
		t.removeSource(source)
	}
	// Response Authenticator = MD5(Code+Identifier+Length+RequestAuth+Attributes+Secret).
	resp := make([]byte, 20)
	resp[0], resp[1] = codeAccountingResponse, pkt[1]
	binary.BigEndian.PutUint16(resp[2:4], 20)
	h = md5.New() //nolint:gosec // RFC 2866
	h.Write(resp[:4])
	h.Write(pkt[4:20])
	h.Write(secret)
	copy(resp[4:20], h.Sum(nil))
	return resp, nil
}

// printable is an attribute as text: valid UTF-8 without control characters, trimmed. User and
// group names reach logs, the UI and rule matching; a client cannot put escape sequences there.
func printable(b []byte) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return -1
		}
		return r
	}, string(b)))
}

func parseAttrs(b []byte) (map[byte][][]byte, error) {
	out := map[byte][][]byte{}
	for len(b) > 0 {
		if len(b) < 2 || int(b[1]) < 2 || int(b[1]) > len(b) {
			return nil, fmt.Errorf("%w: attribute overruns the packet", ErrMalformed)
		}
		out[b[0]] = append(out[b[0]], b[2:b[1]])
		b = b[b[1]:]
	}
	return out, nil
}
