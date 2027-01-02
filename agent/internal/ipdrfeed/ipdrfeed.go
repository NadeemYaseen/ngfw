// Package ipdrfeed writes the records IPDR needs besides the NAT log (ADR-0183): the login
// history, the deterministic NAT mappings with the time each was in force, and the periods in
// which NAT events may be missing.
package ipdrfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/ipfixseq"
	"github.com/gencore/ngfw/pkg/logins"
	"github.com/gencore/ngfw/pkg/policy"
)

// Mapping is a deterministic NAT mapping in force, with its rule's name.
type Mapping struct {
	policy.CGNATMapping
	Rule string
}

// Span is a past mapping (from the audit log, for the time before this feed existed).
type Span struct {
	Mapping
	From, To time.Time // To zero: still in force
}

// Options configure the feed.
type Options struct {
	Device string
	// Dir keeps the state across restarts.
	Dir string
	// Restore reads the logins open in the database; nil: the state file is used.
	Restore func(ctx context.Context) ([]logins.OpenRow, error)
	// Leases returns the DHCP server's leases; an error leaves the previous ones.
	Leases func(ctx context.Context) ([]logins.Login, error)
	// Mappings returns what the data plane maps now; an error means it cannot be asked.
	Mappings func(ctx context.Context) ([]Mapping, error)
	// Activity tells when flows and NAT events last came, and how many NAT events there were.
	Activity func() (flow, nat time.Time, nats uint64)
	Lost     *ipfixseq.Detector
	// Booted is when the running data plane started; an error means it cannot be asked.
	Booted func() (time.Time, error)
	Log    *slog.Logger
	Now    func() time.Time
	// Every is the pass's interval (default 30 s).
	Every time.Duration
}

// state is kept in ipdr-feed.json.
type state struct {
	// Alive is when the feed last ran; a hole since then is a gap.
	Alive    time.Time       `json:"alive"`
	Mappings map[string]kept `json:"mappings"`
	// Booted is the start of the data plane last seen, and Seen when that was.
	Booted time.Time `json:"booted"`
	Seen   time.Time `json:"seen"`
	// Backfilled is set once the mappings before the feed's first run are recorded.
	Backfilled bool                 `json:"backfilled"`
	rows       map[string]time.Time // last refresh of a mapping's row
}

type kept struct {
	Inside  netip.Prefix `json:"inside"`
	Outside netip.Prefix `json:"outside"`
	Rule    string       `json:"rule"`
	Start   time.Time    `json:"start"`
}

// Feed is a telemetry.Source.
type Feed struct {
	o       Options
	Tracker *logins.Tracker

	mu       sync.Mutex
	push     func(table string, row any)
	waiting  []queued // rows before Run has the tables
	st       state
	leases   map[netip.Addr]logins.Login
	silent   bool // NAT events stopped while flows went on
	silentAt time.Time
}

type queued struct {
	table string
	row   any
}

const (
	refreshMapping = 6 * time.Hour
	silence        = 30 * time.Minute
	maxWaiting     = 100000
)

// onChange are the sources that report a login's begin and end only.
var onChange = []string{"pppoe", "portal", "openvpn", "ipsec"}

// New creates the feed. Its Tracker takes logins at once.
func New(o Options) *Feed {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Every <= 0 {
		o.Every = 30 * time.Second
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	f := &Feed{o: o, leases: map[netip.Addr]logins.Login{}}
	f.Tracker = logins.New(logins.Options{Now: o.Now, Push: func(r ipdr.LoginRow) { f.emit("logins", r) }})
	f.st.Mappings, f.st.rows = map[string]kept{}, map[string]time.Time{}
	b, err := os.ReadFile(f.file("ipdr-feed.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &f.st); err != nil {
			o.Log.Warn("IPDR feed state unreadable; starting anew", "err", err)
		}
		if f.st.Mappings == nil {
			f.st.Mappings = map[string]kept{}
		}
	case !errors.Is(err, os.ErrNotExist):
		o.Log.Warn("IPDR feed state unreadable; starting anew", "err", err)
	}
	return f
}

func (f *Feed) file(name string) string { return filepath.Join(f.o.Dir, name) }

// NeedsBackfill is true until Backfill was called with the mappings of earlier times, which
// the audit log has.
func (f *Feed) NeedsBackfill() bool { f.mu.Lock(); defer f.mu.Unlock(); return !f.st.Backfilled }

func (f *Feed) emit(table string, row any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.emitLocked(table, row)
}

func (f *Feed) emitLocked(table string, row any) {
	if f.push == nil {
		if len(f.waiting) < maxWaiting {
			f.waiting = append(f.waiting, queued{table, row})
		}
		return
	}
	f.push(table, row)
}

// Name implements telemetry.Source.
func (f *Feed) Name() string { return "ipdr" }

// Run implements telemetry.Source.
func (f *Feed) Run(ctx context.Context, p *telemetry.Pipeline) error {
	// Few rows, all evidence: the oldest wait on disk, none is dropped for being new.
	tables := map[string]*telemetry.Table{}
	for _, t := range []string{"logins", "nat_mappings", "ipdr_gaps"} {
		tb, err := p.Table(t, telemetry.Policy{MaxRows: 5000, MaxBytes: 2 << 20, FlushEvery: 5 * time.Second})
		if err != nil {
			return err
		}
		tables[t] = tb
	}
	f.mu.Lock()
	f.push = func(t string, row any) {
		if err := tables[t].Push(row); err != nil {
			f.o.Log.Warn("IPDR record dropped", "table", t, "err", err)
		}
	}
	w := f.waiting
	f.waiting = nil
	for _, q := range w {
		f.push(q.table, q.row)
	}
	alive := f.st.Alive
	f.mu.Unlock()
	now := f.o.Now()
	if !alive.IsZero() && now.Sub(alive) > 3*time.Minute {
		f.emit("ipdr_gaps", ipdr.GapRow{DeviceID: f.o.Device, Kind: ipdr.GapNotCollecting, StartTS: ipdr.Stamp(alive), EndTS: ipdr.Stamp(now), Detail: "the appliance's service was not running"})
	}
	f.restore(ctx)
	started := f.o.Now()
	ended := false
	t := time.NewTicker(f.o.Every)
	defer t.Stop()
	for n := 0; ; n++ {
		f.pass(ctx)
		// Logins not reported again after the restart have ended.
		if !ended && f.o.Now().Sub(started) > 2*time.Minute {
			for _, s := range onChange {
				f.Tracker.EndRestored(f.o.Device, s)
			}
			ended = true
		}
		if ended {
			f.Tracker.Touch(f.o.Device, onChange...)
		}
		if n%10 == 9 {
			f.Tracker.Maintain()
			f.saveLogins()
		}
		select {
		case <-ctx.Done():
			f.saveLogins()
			f.saveState()
			return nil
		case <-t.C:
		}
	}
}

// restore continues the logins that were open before the restart.
func (f *Feed) restore(ctx context.Context) {
	if f.o.Restore != nil {
		for try := range 12 {
			rows, err := f.o.Restore(ctx)
			if err == nil {
				f.Tracker.Restore(rows)
				return
			}
			if try == 0 {
				f.o.Log.Info("waiting for the database to continue the login history", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}
	var rows []logins.OpenRow
	if b, err := os.ReadFile(f.file("ipdr-logins.json")); err == nil {
		if err := json.Unmarshal(b, &rows); err != nil {
			f.o.Log.Warn("IPDR login state unreadable", "err", err)
		}
	}
	f.Tracker.Restore(rows)
}

func (f *Feed) pass(ctx context.Context) {
	now := f.o.Now()
	if f.o.Leases != nil {
		if ls, err := f.o.Leases(ctx); err == nil {
			m := make(map[netip.Addr]logins.Login, len(ls))
			for _, l := range ls {
				m[l.Addr] = l
			}
			f.mu.Lock()
			f.leases = m
			f.mu.Unlock()
			f.Tracker.Sync(f.o.Device, "dhcp", "", ls, now)
		}
	}
	if f.o.Mappings != nil {
		if ms, err := f.o.Mappings(ctx); err == nil {
			f.syncMappings(ms, now)
		}
	}
	if f.o.Booted != nil {
		if at, err := f.o.Booted(); err == nil {
			f.restarted(at, now)
		}
	}
	if f.o.Lost != nil {
		for _, l := range f.o.Lost.Take(now) {
			what := "messages"
			if l.Records {
				what = "records"
			}
			f.emit("ipdr_gaps", ipdr.GapRow{DeviceID: f.o.Device, Kind: ipdr.GapLost, StartTS: ipdr.Stamp(l.Start), EndTS: ipdr.Stamp(l.End), Lost: l.Lost,
				Detail: fmt.Sprintf("%d NAT event %s from %s did not arrive", l.Lost, what, l.Exporter)})
			f.o.Log.Warn("NAT events were lost", "exporter", l.Exporter, "lost", l.Lost, "unit", what)
		}
	}
	f.watch(now)
	f.saveState()
}

// restarted records that the data plane started anew: its translations of before ended unlogged.
func (f *Feed) restarted(at, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if at.Equal(f.st.Booted) {
		f.st.Seen = now
		return
	}
	seen := f.st.Seen
	f.st.Booted, f.st.Seen = at, now
	end := at
	if at.After(now) || at.Before(seen) {
		// The clock was wrong when it started. Translations may have begun since, so only those
		// of before the previous one was last seen are known to have ended.
		if end = seen; seen.IsZero() {
			return
		}
	}
	if seen.IsZero() {
		seen = end
	}
	f.emitLocked("ipdr_gaps", ipdr.GapRow{DeviceID: f.o.Device, Kind: ipdr.Restarted, StartTS: ipdr.Stamp(seen), EndTS: ipdr.Stamp(end), Detail: "the data plane started anew"})
}

// watch notices NAT events that stop while traffic goes on.
func (f *Feed) watch(now time.Time) {
	if f.o.Activity == nil {
		return
	}
	flow, nat, n := f.o.Activity()
	stopped := n >= 100 && now.Sub(flow) < 5*time.Minute && now.Sub(nat) > silence
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case stopped && !f.silent:
		f.silent, f.silentAt = true, nat
	case !stopped && f.silent && now.Sub(nat) < silence:
		f.silent = false
		f.emitLocked("ipdr_gaps", ipdr.GapRow{DeviceID: f.o.Device, Kind: ipdr.GapNotCollecting, StartTS: ipdr.Stamp(f.silentAt), EndTS: ipdr.Stamp(nat), Detail: "no NAT events came while there was traffic"})
	}
}

// Health fails while NAT events have stopped although there is traffic.
func (f *Feed) Health(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.silent {
		return fmt.Errorf("no NAT event since %s although there is traffic: the NAT log may be incomplete", f.silentAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// Describe completes a login known only by address and user with the DHCP lease's device.
func (f *Feed) Describe(_ string, l *logins.Login) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if x, ok := f.leases[l.Addr.Unmap()]; ok {
		l.MAC, l.Hostname = x.MAC, x.Hostname
	}
}

// ---- mappings

func mappingID(m policy.CGNATMapping) string { return m.Inside.String() + ">" + m.Outside.String() }

func (f *Feed) row(k kept, stop, now time.Time) ipdr.MappingRow {
	in, out := ipdr.PrefixRange(k.Inside), ipdr.PrefixRange(k.Outside)
	m := policy.CGNATMapping{Inside: k.Inside, Outside: k.Outside}
	r := ipdr.MappingRow{DeviceID: f.o.Device, Name: k.Rule, HostFirst: ipdr.IP6(in.First), HostLast: ipdr.IP6(in.Last), PublicRanges: ipdr.FormatRanges([]ipdr.Range{out}),
		PortFirst: policy.CGNATFirstPort, PortLast: 65535, BlockSize: uint16(m.Ports()), StartTS: ipdr.Stamp(k.Start), StopTS: ipdr.Open, UpdatedAt: ipdr.Stamp(now)} // #nosec G115 -- at most 64512
	if r.Name == "" {
		r.Name = mappingID(m)
	}
	if !stop.IsZero() {
		r.StopTS = ipdr.Stamp(stop)
	}
	return r
}

// Changed notes the moment the data plane added or removed a mapping. It may be called with
// the renderer's lock held, so it asks nobody: an added mapping's row is written with its rule's
// name by the next pass.
func (f *Feed) Changed(add bool, m policy.CGNATMapping) {
	now := f.o.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.change(add, Mapping{CGNATMapping: m}, now)
}

func (f *Feed) change(add bool, m Mapping, now time.Time) {
	id := mappingID(m.CGNATMapping)
	k, ok := f.st.Mappings[id]
	switch {
	case add && !ok:
		f.st.Mappings[id] = kept{m.Inside, m.Outside, m.Rule, now}
	case !add && ok:
		delete(f.st.Mappings, id)
		delete(f.st.rows, id)
		f.emitLocked("nat_mappings", f.row(k, now, now))
	}
}

func (f *Feed) syncMappings(ms []Mapping, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	have := map[string]bool{}
	for _, m := range ms {
		id := mappingID(m.CGNATMapping)
		have[id] = true
		f.change(true, m, now)
		k := f.st.Mappings[id]
		if k.Rule == "" {
			k.Rule = m.Rule
			f.st.Mappings[id] = k
		}
		if now.Sub(f.st.rows[id]) > refreshMapping {
			f.st.rows[id] = now
			f.emitLocked("nat_mappings", f.row(k, time.Time{}, now))
		}
	}
	for id, k := range f.st.Mappings {
		if !have[id] {
			f.change(false, Mapping{policy.CGNATMapping{Inside: k.Inside, Outside: k.Outside}, k.Rule}, now)
		}
	}
}

// Backfill records the mappings of the time before the feed existed.
func (f *Feed) Backfill(spans []Span) {
	now := f.o.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.st.Backfilled = true
	for _, s := range spans {
		k := kept{s.Inside, s.Outside, s.Rule, s.From}
		id := mappingID(s.CGNATMapping)
		if s.To.IsZero() {
			if old, ok := f.st.Mappings[id]; ok {
				if old.Start.Equal(s.From) {
					continue
				}
				// The row written at the start of this run began when it was first seen.
				f.emitLocked("nat_mappings", f.row(old, old.Start, now.Add(time.Millisecond)))
			}
			f.st.Mappings[id], f.st.rows[id] = k, now
		}
		f.emitLocked("nat_mappings", f.row(k, s.To, now))
	}
}

// ---- state

func (f *Feed) saveState() {
	f.mu.Lock()
	f.st.Alive = f.o.Now()
	b, err := json.Marshal(f.st)
	f.mu.Unlock()
	f.write("ipdr-feed.json", b, err)
}

func (f *Feed) saveLogins() {
	if f.o.Restore != nil {
		return // the database holds them
	}
	b, err := json.Marshal(f.Tracker.Snapshot())
	f.write("ipdr-logins.json", b, err)
}

func (f *Feed) write(name string, b []byte, err error) {
	if err == nil {
		tmp := f.file(name + ".tmp")
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, f.file(name))
		}
	}
	if err != nil {
		f.o.Log.Warn("IPDR feed state not saved", "file", name, "err", err)
	}
}
