// Package wanmon checks the health of the multi-WAN links (DP-18, ADR-0073 §2): each link is
// probed with ICMP echo through the link itself, and a link that loses its probes, or whose
// loss or latency exceeds its limits, is reported down until it answers well again.
package wanmon

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// DefaultTarget is probed besides the gateway when a link names no targets.
var DefaultTarget = netip.MustParseAddr("1.1.1.1")

// window is the number of rounds loss and latency are judged over.
const window = 20

// Link is one link to probe.
type Link struct {
	Name string
	// Dev is the link's interface in the data-plane namespace (its linux-cp host name).
	Dev string
	// Source and Gateway: the link is probed only with both (a DHCP link before its lease is
	// down anyway, by the renderer).
	Source, Gateway netip.Addr
	Monitor         appconfig.WANMonitor
}

// settings are a link's monitor settings with the defaults applied.
type settings struct {
	targets            []netip.Addr
	interval           time.Duration
	downAfter, upAfter int
	maxLoss            int
	maxLatency         time.Duration
	dev                string
	source, gateway    netip.Addr
	probed             bool
}

func settingsOf(l Link) settings {
	m := l.Monitor
	s := settings{interval: 500 * time.Millisecond, downAfter: 4, upAfter: 10, maxLoss: 40, maxLatency: 800 * time.Millisecond,
		dev: l.Dev, source: l.Source, gateway: l.Gateway, probed: l.Source.IsValid() && l.Gateway.IsValid() && l.Dev != ""}
	if m.IntervalMS > 0 {
		s.interval = time.Duration(m.IntervalMS) * time.Millisecond
	}
	if m.DownAfter > 0 {
		s.downAfter = m.DownAfter
	}
	if m.UpAfter > 0 {
		s.upAfter = m.UpAfter
	}
	if m.MaxLossPercent > 0 {
		s.maxLoss = m.MaxLossPercent
	}
	if m.MaxLatencyMS > 0 {
		s.maxLatency = time.Duration(m.MaxLatencyMS) * time.Millisecond
	}
	for _, t := range m.Targets {
		if a, err := netip.ParseAddr(t); err == nil && a.Is4() {
			s.targets = append(s.targets, a)
		}
	}
	if len(s.targets) == 0 {
		if l.Gateway.Is4() {
			s.targets = append(s.targets, l.Gateway)
		}
		s.targets = append(s.targets, DefaultTarget)
	}
	return s
}

// same: a running probe loop can go on with s (the state carries over either way).
func (s settings) same(o settings) bool {
	return s.interval == o.interval && s.downAfter == o.downAfter && s.upAfter == o.upAfter && s.maxLoss == o.maxLoss &&
		s.maxLatency == o.maxLatency && s.dev == o.dev && s.source == o.source && s.gateway == o.gateway &&
		s.probed == o.probed && slices.Equal(s.targets, o.targets)
}

// Reopener is a Prober that can tell it no longer works and must be opened again: its socket
// is bound to an interface that was deleted and created anew (QA-05 chaos test on the lab,
// 2026-12-24: after VPP was restarted, the WAN link stayed down for ever, every echo failing
// with ENODEV on the old linux-cp interface).
type Reopener interface {
	Stale() bool
}

// Prober sends one round of probes: an echo to each target, answered within timeout or lost.
type Prober interface {
	// Round returns each target's round trip, or a negative duration for a lost probe.
	Round(ctx context.Context, targets []netip.Addr, timeout time.Duration) []time.Duration
	Close() error
}

// Status is a link's health.
type Status struct {
	Name string `json:"name"`
	// Up: healthy. A link starts up: the appliance does not hold traffic back at start-up
	// until each link has proven itself.
	Up bool `json:"up"`
	// Since: when the link went up or down (or the monitor started).
	Since time.Time `json:"since"`
	// Probing: the link has an address and a gateway and is being probed.
	Probing bool `json:"probing"`
	// Reason is why the link is down ("" when up).
	Reason  string   `json:"reason,omitempty"`
	Targets []string `json:"targets"`
	// LossPercent and LatencyMS are over the last 20 rounds (-1: no rounds yet, or no answer
	// for the latency).
	LossPercent int `json:"loss_percent"`
	LatencyMS   int `json:"latency_ms"`
}

// round is one probe round's result.
type round struct {
	sent, received int
	rtt            time.Duration // sum over the received probes
	best           time.Duration // lowest round trip (when received > 0)
}

// tracker is a link's state machine (ADR-0073 §2).
type tracker struct {
	up               bool
	since            time.Time
	reason           string
	lostRun, goodRun int
	rounds           []round
}

// add judges one round and reports whether the link changed state.
func (t *tracker) add(s settings, r round, now time.Time) bool {
	if !t.up {
		if r.received > 0 && r.best <= s.maxLatency {
			t.goodRun++
		} else {
			t.goodRun = 0
		}
		if t.goodRun < s.upAfter {
			return false
		}
		t.up, t.since, t.reason, t.goodRun, t.lostRun, t.rounds = true, now, "", 0, 0, nil
		return true
	}
	if r.received == 0 {
		t.lostRun++
	} else {
		t.lostRun = 0
	}
	t.rounds = append(t.rounds, r)
	if len(t.rounds) > window {
		t.rounds = t.rounds[len(t.rounds)-window:]
	}
	loss, latency := t.quality()
	switch {
	case t.lostRun >= s.downAfter:
		t.reason = fmt.Sprintf("%d probe rounds lost in a row", t.lostRun)
	case len(t.rounds) == window && loss > s.maxLoss:
		t.reason = fmt.Sprintf("%d%% of the probes lost over the last %d rounds (limit %d%%)", loss, window, s.maxLoss)
	case len(t.rounds) == window && latency > s.maxLatency:
		t.reason = fmt.Sprintf("round trip %d ms over the last %d rounds (limit %d ms)", latency.Milliseconds(), window, s.maxLatency.Milliseconds())
	default:
		return false
	}
	t.up, t.since, t.goodRun, t.lostRun, t.rounds = false, now, 0, 0, nil
	return true
}

// quality is the loss in percent and the average round trip over the window (-1: none).
func (t *tracker) quality() (int, time.Duration) {
	var sent, received int
	var rtt time.Duration
	for _, r := range t.rounds {
		sent, received, rtt = sent+r.sent, received+r.received, rtt+r.rtt
	}
	loss, latency := -1, time.Duration(-1)
	if sent > 0 {
		loss = (sent - received) * 100 / sent
	}
	if received > 0 {
		latency = rtt / time.Duration(received)
	}
	return loss, latency
}

// Options wire a Monitor.
type Options struct {
	// Links returns the links to probe (the renderer's last applied links); polled every second.
	Links func() []Link
	// Prober opens a link's prober (NewICMPProber in production).
	Prober func(l Link) (Prober, error)
	// OnChange is called when a link goes down or up, from the link's probe loop (which waits
	// for it).
	OnChange func(Status)
	Logger   *slog.Logger
	// Now is the clock (time.Now by default); Poll how often Links is read (default 1 s).
	Now  func() time.Time
	Poll time.Duration
}

// Monitor probes the links.
type Monitor struct {
	o     Options
	log   *slog.Logger
	mu    sync.Mutex
	links map[string]*link
}

type link struct {
	s      settings
	t      tracker
	cancel context.CancelFunc
	done   chan struct{}
	err    string // the prober could not be opened
}

// New creates a monitor; Run starts it.
func New(o Options) *Monitor {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	return &Monitor{o: o, log: o.Logger.With("component", "wanmon"), links: map[string]*link{}}
}

// Run follows the configured links until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.o.Poll)
	defer t.Stop()
	for {
		m.Sync(ctx)
		select {
		case <-ctx.Done():
			m.mu.Lock()
			for _, l := range m.links {
				l.cancel()
			}
			ls := slices.Collect(maps.Values(m.links))
			m.mu.Unlock()
			for _, l := range ls {
				<-l.done
			}
			return
		case <-t.C:
		}
	}
}

// Sync starts, restarts and stops probe loops to match Links. A link keeps its state when its
// settings change (a DHCP lease renewed with a new address).
func (m *Monitor) Sync(ctx context.Context) {
	want := map[string]settings{}
	for _, l := range m.o.Links() {
		want[l.Name] = settingsOf(l)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, l := range m.links {
		if s, ok := want[name]; !ok || !s.same(l.s) {
			l.cancel()
			m.mu.Unlock()
			<-l.done
			m.mu.Lock()
			if !ok {
				delete(m.links, name)
			}
		}
	}
	for name, s := range want {
		l, ok := m.links[name]
		if ok && l.s.same(s) {
			continue
		}
		if !ok {
			l = &link{t: tracker{up: true, since: m.o.Now()}}
			m.links[name] = l
		}
		l.s, l.err = s, ""
		lctx, cancel := context.WithCancel(ctx)
		l.cancel, l.done = cancel, make(chan struct{})
		if !s.probed {
			close(l.done)
			continue
		}
		go m.probe(lctx, name, l)
	}
}

func (m *Monitor) probe(ctx context.Context, name string, l *link) {
	defer close(l.done)
	s := l.s
	p, err := m.o.Prober(Link{Name: name, Dev: s.dev, Source: s.source, Gateway: s.gateway})
	if err != nil {
		m.mu.Lock()
		l.err = err.Error()
		m.mu.Unlock()
		m.log.Warn("cannot probe a WAN link; its health is not checked", "link", name, "err", err)
		return
	}
	defer func() {
		if p != nil {
			_ = p.Close()
		}
	}()
	t := time.NewTicker(s.interval)
	defer t.Stop()
	timeout := min(s.interval, 2*time.Second)
	for {
		var rtts []time.Duration
		if p != nil {
			rtts = p.Round(ctx, s.targets, timeout)
		} else { // reopening failed: the round is lost
			rtts = make([]time.Duration, len(s.targets))
			for i := range rtts {
				rtts[i] = -1
			}
		}
		if ctx.Err() != nil {
			return
		}
		if r, ok := p.(Reopener); p == nil || ok && r.Stale() {
			if p != nil {
				_ = p.Close()
				m.log.Info("WAN link's interface was recreated; opening its prober again", "link", name)
			}
			if p, err = m.o.Prober(Link{Name: name, Dev: s.dev, Source: s.source, Gateway: s.gateway}); err != nil {
				p = nil // tried again next round
			}
		}
		r := round{sent: len(rtts), best: -1}
		for _, d := range rtts {
			if d >= 0 {
				r.received++
				r.rtt += d
				if r.best < 0 || d < r.best {
					r.best = d
				}
			}
		}
		m.mu.Lock()
		changed := l.t.add(s, r, m.o.Now())
		st := m.status(name, l)
		m.mu.Unlock()
		if changed {
			if st.Up {
				m.log.Info("WAN link up", "link", name)
			} else {
				m.log.Warn("WAN link down", "link", name, "reason", st.Reason)
			}
			if m.o.OnChange != nil {
				m.o.OnChange(st)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Monitor) status(name string, l *link) Status {
	loss, latency := l.t.quality()
	st := Status{Name: name, Up: l.t.up, Since: l.t.since, Probing: l.s.probed && l.err == "", Reason: l.t.reason,
		LossPercent: loss, LatencyMS: -1}
	if latency >= 0 {
		st.LatencyMS = int(latency.Milliseconds())
	}
	for _, a := range l.s.targets {
		st.Targets = append(st.Targets, a.String())
	}
	switch {
	case l.err != "":
		st.Reason = "not probed: " + l.err
	case !l.s.probed:
		st.Reason = "not probed: no address or gateway yet"
	}
	return st
}

// Healthy reports whether a link is up; a link the monitor does not know is.
func (m *Monitor) Healthy(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.links[name]
	return !ok || l.t.up
}

// Status returns every link's health, by name.
func (m *Monitor) Status() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.links))
	for name, l := range m.links {
		out = append(out, m.status(name, l))
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return out
}
