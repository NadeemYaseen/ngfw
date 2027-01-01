// Package logins turns what access servers, VPNs, the portal and the DHCP server report about
// users into the login history of IPDR (ADR-0183 §4): one row of gencore.logins per login,
// rewritten while it lasts. The appliance and Gencore Central both use it.
package logins

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/ipdr"
)

// Login is one login as its source reports it.
type Login struct {
	// Session is the source's identifier of the login ("": the user and address identify it).
	Session  string
	User     string
	MAC      string
	Addr     netip.Addr
	Prefix6  string
	PD6      string
	NASPort  string
	Profile  string
	Hostname string
	// Start is when the login began, zero when the source does not say.
	Start time.Time
	In    uint64 // bytes from the subscriber
	Out   uint64 // bytes to the subscriber
}

type key struct{ device, source, nas, id string }

type open struct {
	Login
	id       string
	exact    bool
	start    time.Time
	seen     time.Time
	emitted  time.Time
	restored bool // from the database, not reported since
}

type address struct {
	device, source, nas string
	addr                netip.Addr
}

type place struct {
	device string
	addr   netip.Addr
}

// Options configure a Tracker.
type Options struct {
	// Push stores a row; it must not block.
	Push func(ipdr.LoginRow)
	// Refresh is how often an unchanged login's row is rewritten (default 5 minutes).
	Refresh time.Duration
	// Max bounds the logins followed at a time (default 262144).
	Max int
	// Forget drops a login that was not confirmed for this long (default 35 days): its source
	// never reports updates, and its end was lost.
	Forget time.Duration
	Now    func() time.Time
}

// Tracker follows the logins that last.
type Tracker struct {
	o Options

	mu     sync.Mutex
	open   map[key]*open
	byAddr map[address]key
	named  map[place]key     // the latest login with a user at each address
	synced map[key]time.Time // last snapshot of a source (id empty)
	// held rows wait until the logins that were open before a restart are known.
	holding bool
	refused uint64
}

// New creates a tracker. Until Restore is called nothing is written, so that a login that was
// open before a restart goes on in its row instead of starting a second one.
func New(o Options) *Tracker {
	if o.Refresh <= 0 {
		o.Refresh = 5 * time.Minute
	}
	if o.Max <= 0 {
		o.Max = 262144
	}
	if o.Forget <= 0 {
		o.Forget = 35 * 24 * time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Tracker{o: o, open: map[key]*open{}, byAddr: map[address]key{}, named: map[place]key{}, synced: map[key]time.Time{}, holding: true}
}

func identify(l *Login) string {
	if l.Session != "" {
		return l.Session
	}
	if l.User == "" {
		return l.MAC + "@" + l.Addr.String()
	}
	return l.User + "@" + l.Addr.String()
}

func clean(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func normalize(l Login) Login {
	l.User, l.Session, l.NASPort, l.Profile, l.Hostname = clean(l.User, 253), clean(l.Session, 253), clean(l.NASPort, 128), clean(l.Profile, 128), clean(l.Hostname, 253)
	if m := ipdr.NormalizeMAC(l.MAC); m != "" {
		l.MAC = m
	} else {
		l.MAC = ""
	}
	l.Addr = l.Addr.Unmap()
	return l
}

func (l *Login) usable() bool {
	return (l.User != "" || l.MAC != "") && ((l.Addr.IsValid() && !l.Addr.IsUnspecified()) || l.Prefix6 != "" || l.PD6 != "")
}

// Confirm records that a login began or lasts at time at.
func (t *Tracker) Confirm(device, source, nas string, l Login, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.confirm(device, source, nas, normalize(l), at, false)
}

func (t *Tracker) confirm(device, source, nas string, l Login, at time.Time, watched bool) {
	if !l.usable() {
		return
	}
	k := key{device, source, nas, identify(&l)}
	o := t.open[k]
	// A router that restarted may use a session id again.
	if o != nil && (o.User != l.User || (l.Addr.IsValid() && o.Addr.IsValid() && l.Addr != o.Addr) || (!l.Start.IsZero() && o.exact && l.Start.Sub(o.start) > time.Hour)) {
		t.close(k, o, o.seen, "replaced")
		o = nil
	}
	if o == nil {
		if len(t.open) >= t.o.Max {
			t.refused++
			return
		}
		o = &open{Login: l, id: k.id, start: l.Start, exact: !l.Start.IsZero(), seen: at}
		if o.start.IsZero() || o.start.After(at) {
			o.start, o.exact = at, watched
		}
		o.start = o.start.Truncate(time.Millisecond)
		if l.Addr.IsValid() {
			a := address{device, source, nas, l.Addr}
			if pk, ok := t.byAddr[a]; ok {
				if p := t.open[pk]; p != nil {
					// The address has a new user: the previous login's end was not reported.
					end := o.start
					if end.Before(p.seen) {
						end = p.seen
					}
					t.close(pk, p, end, "address reused")
				}
			}
			t.index(k, o)
		}
		t.open[k] = o
		t.emit(k, o, time.Time{}, "")
		return
	}
	had := o.Addr.IsValid()
	changed := o.merge(l)
	o.restored = false
	if !had && o.Addr.IsValid() {
		t.index(k, o)
	}
	if at.After(o.seen) {
		o.seen = at
	}
	if changed || t.o.Now().Sub(o.emitted) >= t.o.Refresh {
		t.emit(k, o, time.Time{}, "")
	}
}

func (t *Tracker) index(k key, o *open) {
	t.byAddr[address{k.device, k.source, k.nas, o.Addr}] = k
	if o.User != "" {
		t.named[place{k.device, o.Addr}] = k
	}
}

// merge takes over what a later report adds; true when more than the counters changed.
func (o *open) merge(l Login) bool {
	ch := false
	up := func(dst *string, v string) {
		if v != "" && v != *dst {
			*dst, ch = v, true
		}
	}
	up(&o.MAC, l.MAC)
	up(&o.Prefix6, l.Prefix6)
	up(&o.PD6, l.PD6)
	up(&o.NASPort, l.NASPort)
	up(&o.Profile, l.Profile)
	up(&o.Hostname, l.Hostname)
	if !o.Addr.IsValid() && l.Addr.IsValid() {
		o.Addr, ch = l.Addr, true
	}
	if l.In > o.In {
		o.In = l.In
	}
	if l.Out > o.Out {
		o.Out = l.Out
	}
	return ch
}

// End records that a login ended at time at.
func (t *Tracker) End(device, source, nas string, l Login, at time.Time, cause string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	l = normalize(l)
	if !l.usable() && l.Session == "" {
		return
	}
	k := key{device, source, nas, identify(&l)}
	o := t.open[k]
	if o == nil {
		// The start was missed: the whole login is known from its end.
		if !l.usable() {
			return
		}
		o = &open{Login: l, id: k.id, start: l.Start, seen: at}
		if o.start.IsZero() || o.start.After(at) {
			o.start = at
		}
	}
	o.merge(l)
	t.close(k, o, at, cause)
}

// EndAll ends every login a source and access server reported: it restarted.
func (t *Tracker) EndAll(device, source, nas string, at time.Time, cause string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, o := range t.open {
		if k.device == device && k.source == source && k.nas == nas {
			t.close(k, o, at, cause)
		}
	}
}

// Sync records the complete list of a source's logins at time at: those not in it have ended.
func (t *Tracker) Sync(device, source, nas string, ls []Login, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sk := key{device, source, nas, ""}
	// A start seen between two snapshots close together is known well enough.
	watched := at.Sub(t.synced[sk]) < 2*time.Minute
	t.synced[sk] = at
	have := make(map[string]bool, len(ls))
	for _, l := range ls {
		l = normalize(l)
		if !l.usable() {
			continue
		}
		have[identify(&l)] = true
		t.confirm(device, source, nas, l, at, watched)
	}
	for k, o := range t.open {
		if k.device == device && k.source == source && k.nas == nas && !have[k.id] {
			end := at
			if o.restored || !watched {
				end = o.seen // it ended while nobody looked
			}
			t.close(k, o, end, "")
		}
	}
}

func (t *Tracker) close(k key, o *open, at time.Time, cause string) {
	delete(t.open, k)
	a := address{k.device, k.source, k.nas, o.Addr}
	if t.byAddr[a] == k {
		delete(t.byAddr, a)
	}
	if p := (place{k.device, o.Addr}); t.named[p] == k {
		delete(t.named, p)
	}
	if at.Before(o.start) {
		at = o.start
	}
	if at.After(o.seen) {
		o.seen = at
	}
	if at.Unix() <= 0 {
		at = time.Unix(1, 0)
	}
	t.emit(k, o, at, cause)
}

func (t *Tracker) emit(k key, o *open, stop time.Time, cause string) {
	if t.holding && stop.IsZero() {
		return // written by Restore
	}
	o.emitted = t.o.Now()
	r := ipdr.LoginRow{DeviceID: k.device, LoginID: o.id, User: o.User, MAC: o.MAC, Addr: ipdr.IP6(o.Addr), Prefix6: o.Prefix6, PD6: o.PD6, Source: k.source, NAS: k.nas, NASPort: o.NASPort,
		Profile: o.Profile, Hostname: o.Hostname, StartTS: ipdr.Stamp(o.start), StopTS: ipdr.Open, LastSeen: ipdr.Stamp(o.seen), StopCause: clean(cause, 64), BytesIn: o.In, BytesOut: o.Out, UpdatedAt: ipdr.Stamp(o.emitted)}
	if o.exact {
		r.StartExact = 1
	}
	if !stop.IsZero() {
		r.StopTS = ipdr.Stamp(stop)
	}
	t.o.Push(r)
}

// Restore takes over the logins that were open when the previous run stopped, as OpenSQL
// returns them, and starts writing. Call it once, with nil when they cannot be read.
func (t *Tracker) Restore(rows []OpenRow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.holding = false
	for _, r := range rows {
		addr, _ := netip.ParseAddr(r.Addr)
		addr = addr.Unmap()
		if addr.IsUnspecified() {
			addr = netip.Addr{}
		}
		k := key{r.DeviceID, r.Source, r.NAS, r.LoginID}
		start, seen := time.UnixMilli(r.Start), time.UnixMilli(r.Seen)
		if o := t.open[k]; o != nil {
			if o.User == r.User && o.Addr == addr && (!o.exact || o.start.Sub(start).Abs() < time.Minute) {
				o.start, o.exact = start, r.StartExact == 1
				continue
			}
			// The same id, another login: the old one ended.
			t.emit(k, &open{Login: Login{User: r.User, MAC: r.MAC, Addr: addr}, id: r.LoginID, start: start, exact: r.StartExact == 1, seen: seen}, seen, "replaced")
			continue
		}
		if len(t.open) >= t.o.Max {
			break
		}
		t.open[k] = &open{Login: Login{User: r.User, MAC: r.MAC, Addr: addr, Prefix6: r.Prefix6, PD6: r.PD6, NASPort: r.NASPort, Profile: r.Profile, Hostname: r.Hostname, In: r.BytesIn, Out: r.BytesOut},
			id: r.LoginID, start: start, exact: r.StartExact == 1, seen: seen, emitted: t.o.Now(), restored: true}
		if addr.IsValid() {
			if _, ok := t.byAddr[address{r.DeviceID, r.Source, r.NAS, addr}]; !ok {
				t.index(k, t.open[k])
			}
		}
	}
	for k, o := range t.open {
		if !o.restored {
			t.emit(k, o, time.Time{}, "")
		}
	}
}

// Touch confirms the logins of sources that report every change at once: what they have not
// reported has not changed. Call it every minute or more often.
func (t *Tracker) Touch(device string, sources ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.o.Now()
	for _, s := range sources {
		t.synced[key{device, s, "", ""}] = now
	}
	for k, o := range t.open {
		if k.device == device && slices.Contains(sources, k.source) && !o.restored {
			o.seen = now
			if now.Sub(o.emitted) >= t.o.Refresh {
				t.emit(k, o, time.Time{}, "")
			}
		}
	}
}

// EndRestored ends the logins of a source that were open before a restart and were not reported
// since, at the time they were last seen.
func (t *Tracker) EndRestored(device, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, o := range t.open {
		if k.device == device && k.source == source && o.restored {
			t.close(k, o, o.seen, "")
		}
	}
}

// Snapshot returns the open logins in the form Restore takes.
func (t *Tracker) Snapshot() []OpenRow {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]OpenRow, 0, len(t.open))
	for k, o := range t.open {
		r := OpenRow{DeviceID: k.device, LoginID: o.id, User: o.User, MAC: o.MAC, Addr: ipdr.IP6(o.Addr), Prefix6: o.Prefix6, PD6: o.PD6, Source: k.source, NAS: k.nas, NASPort: o.NASPort,
			Profile: o.Profile, Hostname: o.Hostname, Start: o.start.UnixMilli(), Seen: o.seen.UnixMilli(), BytesIn: o.In, BytesOut: o.Out}
		if o.exact {
			r.StartExact = 1
		}
		out = append(out, r)
	}
	return out
}

// OpenRow is an open login in the database.
type OpenRow struct {
	DeviceID   string `json:"device_id"`
	LoginID    string `json:"login_id"`
	User       string `json:"user"`
	MAC        string `json:"mac"`
	Addr       string `json:"a"`
	Prefix6    string `json:"prefix6"`
	PD6        string `json:"pd6"`
	Source     string `json:"source"`
	NAS        string `json:"nas"`
	NASPort    string `json:"nas_port"`
	Profile    string `json:"profile"`
	Hostname   string `json:"hostname"`
	Start      int64  `json:"start"`
	Seen       int64  `json:"seen"`
	StartExact uint8  `json:"start_exact"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
}

// OpenSQL reads the open logins of the sources or devices in {ids:Array(String)}.
const OpenSQL = `SELECT toString(device_id) AS device_id, login_id, user, mac, IPv6NumToString(addr) AS a, prefix6, pd6, toString(source) AS source, toString(nas) AS nas, nas_port,
  toString(profile) AS profile, hostname, toUnixTimestamp64Milli(start_ts) AS start, toUnixTimestamp64Milli(last_seen) AS seen, start_exact, bytes_in, bytes_out
FROM logins FINAL WHERE device_id IN {ids:Array(String)} AND stop_ts = toDateTime64(0, 3, 'UTC') AND last_seen > now64(3) - INTERVAL 35 DAY LIMIT 300000`

// Maintain forgets logins whose end was lost. Call it now and then.
func (t *Tracker) Maintain() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.o.Now()
	for k, o := range t.open {
		if now.Sub(o.seen) > t.o.Forget {
			t.close(k, o, o.seen, "no longer reported")
		}
	}
}

// Open counts the logins that last; Refused those not recorded because there were too many.
func (t *Tracker) Open() (n int, refused uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.open), t.refused
}

// UserAt is the user who last logged in at an address of a device ("": none, or the login began
// after at).
func (t *Tracker) UserAt(device string, addr netip.Addr, at time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if o := t.open[t.named[place{device, addr.Unmap()}]]; o != nil && !at.Before(o.start.Add(-time.Minute)) {
		return o.User
	}
	return ""
}
