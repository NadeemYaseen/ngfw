package wanmon

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var (
	gw     = netip.MustParseAddr("192.0.2.254")
	t0     = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	lost   = round{sent: 2, best: -1}
	good   = round{sent: 2, received: 2, rtt: 40 * time.Millisecond, best: 15 * time.Millisecond}
	halved = round{sent: 2, received: 1, rtt: 15 * time.Millisecond, best: 15 * time.Millisecond}
)

func TestSettingsDefaults(t *testing.T) {
	s := settingsOf(Link{Name: "isp1", Dev: "eth2", Source: netip.MustParseAddr("192.0.2.1"), Gateway: gw})
	if s.interval != 500*time.Millisecond || s.downAfter != 4 || s.upAfter != 10 || s.maxLoss != 40 || s.maxLatency != 800*time.Millisecond {
		t.Fatalf("defaults: %+v", s)
	}
	if len(s.targets) != 2 || s.targets[0] != gw || s.targets[1] != DefaultTarget || !s.probed {
		t.Fatalf("default targets: %v probed %t", s.targets, s.probed)
	}
	s = settingsOf(Link{Name: "isp2", Dev: "eth3", Monitor: appconfig.WANMonitor{Targets: []string{"9.9.9.9", "2001:db8::1"}, IntervalMS: 1000}})
	if len(s.targets) != 1 || s.targets[0].String() != "9.9.9.9" || s.interval != time.Second || s.probed {
		t.Fatalf("configured: %+v", s)
	}
}

// ADR-0073 §2: down after down_after lost rounds, or loss or latency over the window; up after
// up_after good rounds.
func TestTracker(t *testing.T) {
	s := settingsOf(Link{Gateway: gw})
	tr := tracker{up: true, since: t0}
	now := t0
	step := func(r round) bool { now = now.Add(s.interval); return tr.add(s, r, now) }

	// Three lost rounds do not take it down; a good one resets the count.
	for range 3 {
		if step(lost) {
			t.Fatal("down after 3 lost rounds")
		}
	}
	step(good)
	for i := range 4 {
		if changed := step(lost); changed != (i == 3) {
			t.Fatalf("lost round %d: changed %t", i+1, changed)
		}
	}
	if tr.up || !strings.Contains(tr.reason, "4 probe rounds lost") || tr.since != now {
		t.Fatalf("after 4 lost rounds: %+v", tr)
	}
	// Up after 10 good rounds in a row; a lost or slow round restarts the count.
	for range 9 {
		if step(good) {
			t.Fatal("up too early")
		}
	}
	step(round{sent: 2, received: 2, rtt: 2 * time.Second, best: time.Second})
	for i := range 10 {
		if changed := step(good); changed != (i == 9) {
			t.Fatalf("good round %d: changed %t", i+1, changed)
		}
	}
	if !tr.up || tr.reason != "" {
		t.Fatalf("after 10 good rounds: %+v", tr)
	}

	// Half the probes lost (one target down, the other answering): no round is lost, but the
	// window's loss (50%) exceeds 40% once the window is full.
	for i := range window {
		if changed := step(halved); changed != (i == window-1) {
			t.Fatalf("half-lost round %d: changed %t", i+1, changed)
		}
	}
	if tr.up || !strings.Contains(tr.reason, "50% of the probes lost") {
		t.Fatalf("loss: %+v", tr)
	}

	// Slow answers: the window's average round trip over 800 ms.
	tr = tracker{up: true}
	slow := round{sent: 2, received: 2, rtt: 1800 * time.Millisecond, best: 850 * time.Millisecond}
	for range window {
		step(slow)
	}
	if tr.up || !strings.Contains(tr.reason, "round trip 900 ms") {
		t.Fatalf("latency: %+v", tr)
	}
}

// fakeProber answers each round from a shared switch.
type fakeProber struct {
	answer *atomic.Bool
	closed *atomic.Int32
}

func (f fakeProber) Round(_ context.Context, targets []netip.Addr, _ time.Duration) []time.Duration {
	out := make([]time.Duration, len(targets))
	for i := range out {
		out[i] = -1
		if f.answer.Load() {
			out[i] = 10 * time.Millisecond
		}
	}
	return out
}

func (f fakeProber) Close() error { f.closed.Add(1); return nil }

func TestMonitor(t *testing.T) {
	var answer atomic.Bool
	var closed, opened atomic.Int32
	answer.Store(true)
	var mu sync.Mutex
	links := []Link{
		{Name: "isp1", Dev: "eth2", Source: netip.MustParseAddr("192.0.2.1"), Gateway: gw, Monitor: appconfig.WANMonitor{IntervalMS: 100, DownAfter: 2, UpAfter: 2}},
		{Name: "isp2", Dev: "eth3"}, // no lease yet
	}
	changes := make(chan Status, 10)
	m := New(Options{
		Links:    func() []Link { mu.Lock(); defer mu.Unlock(); return append([]Link(nil), links...) },
		Prober:   func(Link) (Prober, error) { opened.Add(1); return fakeProber{&answer, &closed}, nil },
		OnChange: func(s Status) { changes <- s },
		Poll:     20 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	wait := func(up bool) Status {
		t.Helper()
		select {
		case s := <-changes:
			if s.Up != up || s.Name != "isp1" {
				t.Fatalf("change %+v, want isp1 up=%t", s, up)
			}
			return s
		case <-time.After(3 * time.Second):
			t.Fatalf("no change to up=%t; status %+v", up, m.Status())
		}
		return Status{}
	}

	time.Sleep(150 * time.Millisecond)
	st := m.Status()
	if len(st) != 2 || !st[0].Up || !st[0].Probing || st[1].Probing || !strings.Contains(st[1].Reason, "no address") || !m.Healthy("isp2") || !m.Healthy("unknown") {
		t.Fatalf("start: %+v", st)
	}
	answer.Store(false)
	if s := wait(false); !strings.Contains(s.Reason, "2 probe rounds lost") || m.Healthy("isp1") {
		t.Fatalf("down: %+v", s)
	}
	// A new address (lease renewed) restarts the probes but keeps the state.
	mu.Lock()
	links[0].Source = netip.MustParseAddr("192.0.2.9")
	mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if m.Healthy("isp1") || opened.Load() != 2 || closed.Load() != 1 {
		t.Fatalf("after a new address: healthy %t opened %d closed %d", m.Healthy("isp1"), opened.Load(), closed.Load())
	}
	answer.Store(true)
	wait(true)
	// A removed link stops being probed.
	mu.Lock()
	links = links[1:]
	mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if len(m.Status()) != 1 || closed.Load() != 2 {
		t.Fatalf("after removal: %+v closed %d", m.Status(), closed.Load())
	}
	cancel()
	<-done
}

// staleProber never gets an answer and says its interface is gone, as the ICMP prober does
// after a VPP restart recreated the linux-cp interface it was bound to (ENODEV).
type staleProber struct{ closed *atomic.Int32 }

func (staleProber) Round(_ context.Context, targets []netip.Addr, _ time.Duration) []time.Duration {
	out := make([]time.Duration, len(targets))
	for i := range out {
		out[i] = -1
	}
	return out
}
func (s staleProber) Close() error { s.closed.Add(1); return nil }
func (staleProber) Stale() bool    { return true }

// TestMonitorReopensStaleProber reproduces the chaos test's VPP restart (2026-12-24): the WAN
// link went down and stayed down, because its prober kept the socket bound to the deleted
// interface. A stale prober is closed and opened again, and the link comes back up.
func TestMonitorReopensStaleProber(t *testing.T) {
	var answer atomic.Bool
	var closed, opened atomic.Int32
	answer.Store(true)
	changes := make(chan Status, 10)
	m := New(Options{
		Links: func() []Link {
			return []Link{{Name: "isp1", Dev: "wan", Source: netip.MustParseAddr("192.0.2.1"), Gateway: gw, Monitor: appconfig.WANMonitor{IntervalMS: 100, DownAfter: 2, UpAfter: 2}}}
		},
		Prober: func(Link) (Prober, error) {
			if opened.Add(1) == 2 { // the first prober works; the second is opened on the old interface
				return staleProber{&closed}, nil
			}
			return fakeProber{&answer, &closed}, nil
		},
		OnChange: func(s Status) { changes <- s },
		Poll:     20 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(150 * time.Millisecond)
	// The interface is recreated: from now on the first prober's answers stop, and the prober it
	// is replaced with must be opened again.
	answer.Store(false)
	select {
	case s := <-changes:
		if s.Up {
			t.Fatalf("change %+v, want down", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("link never went down")
	}
	// Swap the working prober for the stale one by restarting the link's probe loop.
	m.mu.Lock()
	l := m.links["isp1"]
	m.mu.Unlock()
	l.cancel()
	<-l.done
	m.mu.Lock()
	l.s.dev = "" // forces Sync to start a new loop: it opens prober 2 (stale), then prober 3
	m.mu.Unlock()
	answer.Store(true)
	select {
	case s := <-changes:
		if !s.Up {
			t.Fatalf("change %+v, want up", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("link stayed down with a stale prober: opened %d closed %d", opened.Load(), closed.Load())
	}
	if opened.Load() < 3 {
		t.Fatalf("opened %d probers, want the stale one reopened", opened.Load())
	}
}
