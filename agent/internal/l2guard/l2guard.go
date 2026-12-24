// Package l2guard raises alerts for ARP/ND spoofing, address conflicts and loops on the
// appliance's networks (FW-14, ADR-0103). It polls what the data plane already knows: the
// neighbor (ARP and ND) table, the ARP input's counter of packets that claim one of the
// appliance's own addresses, each port's received broadcast packets and the bridges' MAC move
// counter. It detects:
//
//   - mac_changed: an address now answers from another MAC (warning);
//   - flip_flop: an address goes back to the MAC it had shortly before, so two hosts answer for
//     it: active spoofing or two hosts with one address (critical);
//   - gateway_changed: a gateway or protected address changed MAC (critical);
//   - lease_conflict: a host uses an address that a DHCP lease gives to another MAC (warning);
//   - own_address: a host sends ARP with one of the appliance's own addresses, the gateway of its
//     LAN: gateway impersonation (critical);
//   - broadcast_storm: a port receives more broadcast than the storm threshold (critical);
//   - mac_flapping: bridged MACs move between ports faster than the threshold (critical).
//
// Alerts are held down per kind and object for Hold, so an ongoing storm or spoof is reported
// again every few minutes, not every poll. Alerts go to ClickHouse (l2_events), the event
// stream, syslog and mail through OnAlert.
package l2guard

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// The alert kinds.
const (
	KindMACChanged     = "mac_changed"
	KindFlipFlop       = "flip_flop"
	KindGatewayChanged = "gateway_changed"
	KindLeaseConflict  = "lease_conflict"
	KindOwnAddress     = "own_address"
	KindStorm          = "broadcast_storm"
	KindMACFlapping    = "mac_flapping"
)

// Severities.
const (
	Critical = "critical"
	Warning  = "warning"
)

// The VPP error counters read (summed over threads).
const (
	// CounterOwnAddress counts ARP packets whose sender address is one of the appliance's own.
	CounterOwnAddress = "/err/arp-reply/l3_src_address_is_local"
	// CounterMACMoves counts MACs learned on a bridge port other than the one they were on.
	CounterMACMoves = "/err/l2-learn/L2 mac moves"
)

// Defaults.
const (
	DefaultStormPPS = 2000
	DefaultMACMoves = 20
)

// Neighbor is one entry of the data plane's neighbor table.
type Neighbor struct {
	Interface string
	Addr      netip.Addr
	MAC       string
}

// Port is one data port's received broadcast counter.
type Port struct {
	Name        string
	RxBroadcast uint64
}

// Alert is one detection.
type Alert struct {
	TS        time.Time `json:"ts"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	Interface string    `json:"interface,omitempty"`
	Addr      string    `json:"addr,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	PrevMAC   string    `json:"prev_mac,omitempty"`
	// Rate is packets (storm) or moves (flapping) per second; for own_address the packets seen.
	Rate uint64 `json:"rate,omitempty"`
	Text string `json:"text"`
}

// Row mirrors gencore.l2_events.
type Row struct {
	TS        string `json:"ts"`
	DeviceID  string `json:"device_id"`
	Kind      string `json:"kind"`
	Severity  string `json:"severity"`
	Interface string `json:"interface"`
	Addr      string `json:"addr"`
	MAC       string `json:"mac"`
	PrevMAC   string `json:"prev_mac"`
	Rate      uint64 `json:"rate"`
	Text      string `json:"text"`
}

// Options wire the guard.
type Options struct {
	// Neighbors reads the dynamic entries of the neighbor table.
	Neighbors func(ctx context.Context) ([]Neighbor, error)
	// Ports reads the data ports' broadcast counters; optional.
	Ports func(ctx context.Context) ([]Port, error)
	// Errors reads CounterOwnAddress and CounterMACMoves; optional.
	Errors func(ctx context.Context) (map[string]uint64, error)
	// LeaseMAC returns the MAC that an active DHCP lease gives a; optional.
	LeaseMAC func(a netip.Addr) (string, bool)
	// Gateways returns gateways learned at run time (a DHCP lease's router); optional. The
	// configured ones are read from Config.
	Gateways func() []netip.Addr
	// Config is the running configuration (thresholds, protected addresses, gateways).
	Config func() *appconfig.Config
	// Internal are the appliance's own links between VPP and the host (the flow-export TAP):
	// their host ends get a new random MAC whenever VPP restarts, which is not spoofing
	// (QA-05 chaos test, 2026-12-24: every VPP restart raised mac_changed for 169.254.255.2).
	Internal []netip.Prefix
	// OnAlert receives every alert (events, syslog, mail); optional.
	OnAlert func(Alert)
	// Interval between polls (default 2 s); Hold between repeats of one alert (default 5 min);
	// FlipWindow is how recent the previous MAC must be for a change back to be a flip-flop
	// (default 10 min).
	Interval, Hold, FlipWindow time.Duration
	Logger                     *slog.Logger
	Registerer                 prometheus.Registerer
	Now                        func() time.Time
}

// Guard is the detector; it is a telemetry.Source.
type Guard struct {
	o   Options
	log *slog.Logger

	mu sync.Mutex
	// per address: the current MAC, and the one before with when it changed.
	addrs map[netip.Addr]*addrState
	// last alert per kind and object, for the hold-down.
	last map[string]time.Time
	// previous counter readings (have* are false before the first one).
	have, haveOwn, haveMoves bool
	prevAt                   time.Time
	prevOwn, prevMoves       uint64
	prevPorts                map[string]uint64
	recent                   []Alert

	alerts *prometheus.CounterVec
	polls  *prometheus.CounterVec
}

type addrState struct {
	iface   string
	mac     string
	prevMAC string
	changed time.Time
	seen    time.Time
}

// recentMax bounds the in-memory list of recent alerts (Recent).
const recentMax = 200

// New creates a guard.
func New(o Options) *Guard {
	if o.Interval <= 0 {
		o.Interval = 2 * time.Second
	}
	if o.Hold <= 0 {
		o.Hold = 5 * time.Minute
	}
	if o.FlipWindow <= 0 {
		o.FlipWindow = 10 * time.Minute
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	g := &Guard{o: o, log: o.Logger.With("component", "l2guard"), addrs: map[netip.Addr]*addrState{}, last: map[string]time.Time{}}
	g.alerts = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_l2guard_alerts_total", Help: "L2 guard alerts (ARP spoofing, conflicts, loops) by kind."}, []string{"kind"})
	g.polls = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_l2guard_polls_total", Help: "L2 guard polls by result (ok, error)."}, []string{"result"})
	if o.Registerer != nil {
		o.Registerer.MustRegister(g.alerts, g.polls)
	}
	return g
}

// Name implements telemetry.Source.
func (g *Guard) Name() string { return "l2guard" }

// Run implements telemetry.Source.
func (g *Guard) Run(ctx context.Context, p *telemetry.Pipeline) error {
	t, err := p.Table("l2_events", telemetry.Policy{MaxRows: 2000, FlushEvery: 2 * time.Second})
	if err != nil {
		return err
	}
	tick := time.NewTicker(g.o.Interval)
	defer tick.Stop()
	for {
		for _, a := range g.Poll(ctx) {
			_ = t.Push(RowOf(a, p.DeviceID()))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// RowOf is the l2_events row of an alert.
func RowOf(a Alert, device string) Row {
	return Row{TS: a.TS.UTC().Format("2006-01-02 15:04:05.000"), DeviceID: device, Kind: a.Kind, Severity: a.Severity,
		Interface: a.Interface, Addr: a.Addr, MAC: a.MAC, PrevMAC: a.PrevMAC, Rate: a.Rate, Text: a.Text}
}

// Recent returns the latest alerts, newest first.
func (g *Guard) Recent() []Alert {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Alert, len(g.recent))
	for i, a := range g.recent {
		out[len(g.recent)-1-i] = a
	}
	return out
}

// StormPorts are the data ports whose broadcast the guard counts: all but those directly in a
// zone that source NAT leads out of (the ISP side, whose broadcast is not the LAN's).
func StormPorts(cfg *appconfig.Config, ports []string) []string {
	outside := map[string]bool{}
	if cfg != nil && cfg.Policy != nil {
		zones := map[string]bool{}
		for _, r := range cfg.Policy.NATRules {
			if r.Enabled && r.Type == policy.NATSource && r.Match.ToZone != "" && r.Match.ToZone != policy.AnyZone {
				zones[r.Match.ToZone] = true
			}
		}
		for _, z := range cfg.Policy.Zones {
			if zones[z.Name] {
				for _, i := range z.Interfaces {
					outside[i] = true
				}
			}
		}
	}
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		if !outside[p] {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// settings are the thresholds and protected addresses of the running config.
type settings struct {
	disabled  bool
	stormPPS  uint64
	macMoves  uint64
	protected map[netip.Addr]bool
}

func (g *Guard) settings() settings {
	s := settings{stormPPS: DefaultStormPPS, macMoves: DefaultMACMoves, protected: map[netip.Addr]bool{}}
	var cfg *appconfig.Config
	if g.o.Config != nil {
		cfg = g.o.Config()
	}
	add := func(v string) {
		if a, err := netip.ParseAddr(v); err == nil {
			s.protected[a.Unmap()] = true
		}
	}
	if cfg != nil {
		l := cfg.Security.L2Guard
		s.disabled = l.Disabled
		if l.StormPPS > 0 {
			s.stormPPS = uint64(l.StormPPS)
		}
		if l.MACMoves > 0 {
			s.macMoves = uint64(l.MACMoves)
		}
		for _, a := range l.Protected {
			add(a)
		}
		for _, r := range cfg.Network.StaticRoutes {
			add(r.NextHop)
		}
		for _, w := range cfg.Network.MultiWAN.Links {
			add(w.Gateway)
		}
	}
	if g.o.Gateways != nil {
		for _, a := range g.o.Gateways() {
			s.protected[a.Unmap()] = true
		}
	}
	return s
}

// Poll reads the data plane once and returns the new alerts (exported for tests); they are also
// passed to OnAlert.
func (g *Guard) Poll(ctx context.Context) []Alert {
	s := g.settings()
	if s.disabled {
		g.mu.Lock()
		g.have, g.haveOwn, g.haveMoves = false, false, false // baselines restart when turned on again
		g.mu.Unlock()
		return nil
	}
	now := g.o.Now()
	ns, err := g.o.Neighbors(ctx)
	if err != nil {
		g.polls.WithLabelValues("error").Inc()
		g.log.Debug("neighbor table", "err", err)
		return nil
	}
	var errs map[string]uint64
	if g.o.Errors != nil {
		if errs, err = g.o.Errors(ctx); err != nil {
			g.log.Debug("error counters", "err", err)
		}
	}
	var ports []Port
	if g.o.Ports != nil {
		if ports, err = g.o.Ports(ctx); err != nil {
			g.log.Debug("port counters", "err", err)
		}
	}
	g.polls.WithLabelValues("ok").Inc()

	g.mu.Lock()
	var out []Alert
	emit := func(a Alert, object string) {
		key := a.Kind + "|" + object
		if t, ok := g.last[key]; ok && now.Sub(t) < g.o.Hold {
			return
		}
		g.last[key] = now
		a.TS = now
		out = append(out, a)
	}
	g.neighbors(ns, s, now, emit)
	g.counters(errs, ports, s, now, emit)
	for k, t := range g.last {
		if now.Sub(t) > g.o.Hold {
			delete(g.last, k)
		}
	}
	g.recent = append(g.recent, out...)
	if n := len(g.recent); n > recentMax {
		g.recent = append(g.recent[:0], g.recent[n-recentMax:]...)
	}
	g.mu.Unlock()

	for _, a := range out {
		g.alerts.WithLabelValues(a.Kind).Inc()
		g.log.Warn("l2 alert", "kind", a.Kind, "severity", a.Severity, "interface", a.Interface, "addr", a.Addr, "mac", a.MAC, "prev_mac", a.PrevMAC, "rate", a.Rate)
		if g.o.OnAlert != nil {
			g.o.OnAlert(a)
		}
	}
	return out
}

// neighbors compares the table with the addresses' previous MACs and the DHCP leases.
func (g *Guard) neighbors(ns []Neighbor, s settings, now time.Time, emit func(Alert, string)) {
	for _, n := range ns {
		a := n.Addr.Unmap()
		hw, err := net.ParseMAC(n.MAC)
		if err != nil || !a.IsValid() || a.IsMulticast() || a.IsUnspecified() {
			continue
		}
		mac := hw.String()
		if mac == "00:00:00:00:00:00" {
			continue // incomplete entry
		}
		if slices.ContainsFunc(g.o.Internal, func(p netip.Prefix) bool { return p.Contains(a) }) {
			continue
		}
		st, had := g.addrs[a]
		if !had {
			st = &addrState{iface: n.Interface, mac: mac}
			g.addrs[a] = st
		}
		st.seen = now
		if had && st.mac != mac {
			old := st.mac
			flip := st.prevMAC == mac && now.Sub(st.changed) < g.o.FlipWindow
			st.prevMAC, st.mac, st.changed, st.iface = old, mac, now, n.Interface
			switch {
			case s.protected[a]:
				emit(Alert{Kind: KindGatewayChanged, Severity: Critical, Interface: n.Interface, Addr: a.String(), MAC: mac, PrevMAC: old,
					Text: fmt.Sprintf("gateway or protected address %s moved from %s to %s: possible ARP spoofing (man in the middle)", a, old, mac)}, a.String())
			case flip:
				emit(Alert{Kind: KindFlipFlop, Severity: Critical, Interface: n.Interface, Addr: a.String(), MAC: mac, PrevMAC: old,
					Text: fmt.Sprintf("%s alternates between %s and %s: two hosts answer for it (ARP spoofing or an address conflict)", a, old, mac)}, a.String())
			default:
				emit(Alert{Kind: KindMACChanged, Severity: Warning, Interface: n.Interface, Addr: a.String(), MAC: mac, PrevMAC: old,
					Text: fmt.Sprintf("%s moved from %s to %s", a, old, mac)}, a.String())
			}
		}
		if g.o.LeaseMAC != nil {
			if lm, ok := g.o.LeaseMAC(a); ok && lm != "" && lm != mac {
				emit(Alert{Kind: KindLeaseConflict, Severity: Warning, Interface: n.Interface, Addr: a.String(), MAC: mac, PrevMAC: lm,
					Text: fmt.Sprintf("%s is used by %s but leased to %s: a static address conflicts with DHCP, or a host spoofs it", a, mac, lm)}, a.String()+"|"+mac)
			}
		}
	}
	// Forget addresses not seen for the flip window: a flip-flop needs a recent previous MAC.
	for a, st := range g.addrs {
		if now.Sub(st.seen) > g.o.FlipWindow {
			delete(g.addrs, a)
		}
	}
}

// counters turns counter deltas into alerts; the first reading is the baseline. A claim of the
// appliance's address is reported on any increase; rates (storms, MAC moves) are measured over
// at least rateMin, so polls close together do not turn a few packets into a high rate.
func (g *Guard) counters(errs map[string]uint64, ports []Port, s settings, now time.Time, emit func(Alert, string)) {
	delta := func(now, before uint64) uint64 {
		if now < before {
			return 0 // counters cleared (VPP restarted)
		}
		return now - before
	}
	if own, ok := errs[CounterOwnAddress]; ok {
		if g.haveOwn {
			if d := delta(own, g.prevOwn); d > 0 {
				emit(Alert{Kind: KindOwnAddress, Severity: Critical, Rate: d,
					Text: fmt.Sprintf("%d ARP packet(s) claimed one of the appliance's own addresses: a host impersonates the gateway", d)}, "")
			}
		}
		g.prevOwn, g.haveOwn = own, true
	}
	if g.have && now.Sub(g.prevAt) < rateMin {
		return
	}
	cur := map[string]uint64{}
	for _, p := range ports {
		cur[p.Name] = p.RxBroadcast
	}
	moves, haveMoves := errs[CounterMACMoves]
	if g.have {
		secs := now.Sub(g.prevAt).Seconds()
		if d := delta(moves, g.prevMoves); haveMoves && g.haveMoves && float64(d)/secs >= float64(s.macMoves) {
			rate := uint64(float64(d)/secs + 0.5)
			emit(Alert{Kind: KindMACFlapping, Severity: Critical, Rate: rate,
				Text: fmt.Sprintf("bridged MACs move between ports %d times a second: a loop between bridge ports", rate)}, "")
		}
		names := make([]string, 0, len(cur))
		for name := range cur {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			before, ok := g.prevPorts[name]
			if !ok {
				continue
			}
			if r := float64(delta(cur[name], before)) / secs; r >= float64(s.stormPPS) {
				emit(Alert{Kind: KindStorm, Severity: Critical, Interface: name, Rate: uint64(r + 0.5),
					Text: fmt.Sprintf("%s receives %.0f broadcast packets a second: a broadcast storm, usually a loop", name, r)}, name)
			}
		}
	}
	g.prevMoves, g.haveMoves = moves, haveMoves
	g.prevPorts, g.prevAt, g.have = cur, now, true
}

// rateMin is the shortest interval a rate is measured over.
const rateMin = time.Second
