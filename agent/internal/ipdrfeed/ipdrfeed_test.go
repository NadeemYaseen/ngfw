package ipdrfeed

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/ipfixseq"
	"github.com/gencore/ngfw/pkg/logins"
	"github.com/gencore/ngfw/pkg/policy"
)

type sink struct {
	mu   sync.Mutex
	rows map[string][]map[string]any
}

func (s *sink) Write(_ context.Context, table string, rows []byte, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range strings.Split(strings.TrimSpace(string(rows)), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			return err
		}
		s.rows[table] = append(s.rows[table], m)
	}
	return nil
}
func (s *sink) Ping(context.Context) error { return nil }

func mapping(in, out string) Mapping {
	return Mapping{policy.CGNATMapping{Inside: netip.MustParsePrefix(in), Outside: netip.MustParsePrefix(out)}, "cgnat"}
}

// run runs the feed until stop says so, and returns what it stored.
func run(t *testing.T, f *Feed, until func(s *sink) bool) *sink {
	t.Helper()
	s := &sink{rows: map[string][]map[string]any{}}
	p, err := telemetry.New(telemetry.Options{Sink: s, DeviceID: "d"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = p.Run(ctx) }()
	go func() { defer wg.Done(); _ = f.Run(ctx, p) }()
	for range 1000 {
		s.mu.Lock()
		ok := until(s)
		s.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	return s
}

func TestFeed(t *testing.T) {
	dir := t.TempDir()
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	lost := ipfixseq.New()
	for i, seq := range []uint32{1, 2, 9} {
		lost.Message("vpp", 3, seq, 1, true, clock.Add(-time.Minute+time.Duration(i)*time.Second))
	}
	o := Options{Device: "d", Dir: dir, Now: now, Every: 5 * time.Millisecond, Lost: lost,
		Leases: func(context.Context) ([]logins.Login, error) {
			return []logins.Login{{MAC: "02:00:00:00:00:01", Addr: netip.MustParseAddr("10.0.0.5"), Hostname: "tv"}}, nil
		},
		Mappings: func(context.Context) ([]Mapping, error) {
			return []Mapping{mapping("100.64.0.0/24", "203.0.113.0/28")}, nil
		}}
	f := New(o)
	if !f.NeedsBackfill() {
		t.Fatal("not a first run")
	}
	f.Tracker.Confirm("d", "pppoe", "", logins.Login{Session: "1", User: "alice", Addr: netip.MustParseAddr("100.64.0.1"), Start: clock}, clock)
	s := run(t, f, func(s *sink) bool {
		return len(s.rows["logins"]) >= 2 && len(s.rows["nat_mappings"]) >= 1 && len(s.rows["ipdr_gaps"]) >= 1
	})
	if m := s.rows["nat_mappings"]; len(m) != 1 || m[0]["public_ranges"] != "203.0.113.0-203.0.113.15" || m[0]["host_last"] != "::ffff:100.64.0.255" || m[0]["block_size"] != 4032.0 {
		t.Errorf("mappings: %v", m)
	}
	if g := s.rows["ipdr_gaps"]; len(g) != 1 || g[0]["lost"] != 6.0 {
		t.Errorf("gaps: %v", g)
	}
	l := logins.Login{User: "x", Addr: netip.MustParseAddr("10.0.0.5")}
	if f.Describe("portal", &l); l.Hostname != "tv" {
		t.Errorf("%+v", l)
	}
	f.Backfill([]Span{{mapping("100.64.0.0/24", "203.0.113.0/28"), clock.Add(-time.Hour), time.Time{}}, {mapping("100.65.0.0/24", "203.0.113.0/28"), clock.Add(-3 * time.Hour), clock.Add(-time.Hour)}})
	f.saveState()
	if f = New(o); f.NeedsBackfill() || len(f.st.Mappings) != 1 || !f.st.Mappings["100.64.0.0/24>203.0.113.0/28"].Start.Equal(clock.Add(-time.Hour)) {
		t.Errorf("backfill: %+v", f.st)
	}

	// A restart an hour later: the gap is recorded, the logins go on, the mapping changed.
	mu.Lock()
	clock = clock.Add(time.Hour)
	mu.Unlock()
	o.Mappings = func(context.Context) ([]Mapping, error) {
		return []Mapping{mapping("100.64.0.0/24", "203.0.113.16/28")}, nil
	}
	f = New(o)
	s = run(t, f, func(s *sink) bool { return len(s.rows["nat_mappings"]) >= 2 && len(s.rows["ipdr_gaps"]) >= 1 })
	if g := s.rows["ipdr_gaps"]; len(g) != 1 || g[0]["kind"] != "not_collecting" || g[0]["start_ts"] != "2027-01-01 00:00:00.000" {
		t.Errorf("gaps: %v", g)
	}
	if n, _ := f.Tracker.Open(); n != 2 {
		t.Errorf("%d logins after the restart", n)
	}
	stopped := 0
	for _, m := range s.rows["nat_mappings"] {
		if m["stop_ts"] == "2027-01-01 01:00:00.000" && m["start_ts"] == "2026-12-31 23:00:00.000" {
			stopped++
		}
	}
	if stopped != 1 {
		t.Errorf("mappings: %v", s.rows["nat_mappings"])
	}
}

func TestSilence(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	flow, nat, n := now, now, uint64(1000)
	f := New(Options{Device: "d", Dir: t.TempDir(), Now: func() time.Time { return now }, Activity: func() (time.Time, time.Time, uint64) { return flow, nat, n }})
	step := func(d time.Duration, events bool) error {
		now = now.Add(d)
		flow = now
		if events {
			nat = now
		}
		f.pass(t.Context())
		return f.Health(t.Context())
	}
	if step(20*time.Minute, false) != nil {
		t.Error("too early")
	}
	if step(20*time.Minute, false) == nil {
		t.Error("the silence went unnoticed")
	}
	if step(time.Minute, true) != nil || len(f.waiting) != 1 || f.waiting[0].table != "ipdr_gaps" {
		t.Errorf("recovery: %+v", f.waiting)
	}
	n = 3 // an appliance that does next to no NAT
	if step(2*time.Hour, false) != nil {
		t.Error("alarm without NAT")
	}
}

func TestDataPlaneRestarts(t *testing.T) {
	dir, t0 := t.TempDir(), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	f := New(Options{Device: "d", Dir: dir})
	step := func(boot, now time.Duration) string {
		t.Helper()
		f.waiting = nil
		f.restarted(t0.Add(boot), t0.Add(now))
		f.saveState()
		f = New(f.o) // the agent's own restart must not look like one of the data plane
		f.waiting = nil
		f.restarted(t0.Add(boot), t0.Add(now))
		if len(f.waiting) != 0 {
			t.Fatalf("recorded twice: %+v", f.waiting)
		}
		return f.st.Seen.Format(time.TimeOnly)
	}
	row := func(boot, now time.Duration) (string, string) {
		f.waiting = nil
		f.restarted(t0.Add(boot), t0.Add(now))
		if len(f.waiting) != 1 {
			return "", ""
		}
		r := f.waiting[0].row.(ipdr.GapRow)
		if f.waiting[0].table != "ipdr_gaps" || r.Kind != ipdr.Restarted {
			t.Errorf("%+v", r)
		}
		return r.StartTS[11:19], r.EndTS[11:19]
	}
	if s, e := row(time.Minute, 2*time.Minute); s != "00:01:00" || e != "00:01:00" {
		t.Errorf("first seen: %s %s", s, e)
	}
	if got := step(time.Minute, 10*time.Minute); got != "00:10:00" {
		t.Errorf("unchanged: %s", got)
	}
	if s, e := row(12*time.Minute, 13*time.Minute); s != "00:10:00" || e != "00:12:00" {
		t.Errorf("restart: %s %s", s, e)
	}
	// A clock that was ahead or behind when it started.
	if s, e := row(5*time.Hour, 20*time.Minute); s != "00:13:00" || e != "00:13:00" {
		t.Errorf("clock ahead: %s %s", s, e)
	}
	if s, e := row(-time.Hour, 30*time.Minute); s != "00:20:00" || e != "00:20:00" {
		t.Errorf("clock behind: %s %s", s, e)
	}
	f = New(Options{Device: "d", Dir: t.TempDir()})
	if s, _ := row(time.Hour, time.Minute); s != "" {
		t.Errorf("first seen with the clock ahead: %s", s)
	}
}
