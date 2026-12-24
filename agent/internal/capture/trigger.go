package capture

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/eve"
)

// VPP is gdpi's alert-triggered capture.
type VPP interface {
	CaptureFlow(ctx context.Context, proto uint8, src, dst netip.Addr, sport, dport uint16) (found, captured bool, windowPackets uint32, session uint64, err error)
}

// Trigger defaults (ADR-0060 §3: rate-limited as alert blocking is).
const (
	TriggerRate   = 20
	TriggerBurst  = 100
	triggerQueue  = 1000
	triggerMemory = 10 * time.Minute
)

// TriggerOptions configures a Trigger.
type TriggerOptions struct {
	VPP func() VPP // nil while VPP is down
	// Enabled reports whether a capture profile captures on alerts; alerts are ignored otherwise.
	Enabled    func() bool
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	Now        func() time.Time
}

// TriggerStats are the trigger's counters since the agent started.
type TriggerStats struct {
	Alerts     uint64 `json:"alerts"`         // alerts sent to gdpi
	Captured   uint64 `json:"captured"`       // flows whose capture an alert started
	NotFound   uint64 `json:"not_found"`      // flows gdpi does not track
	NoProfile  uint64 `json:"no_profile"`     // flows whose rule has no capture profile
	Duplicates uint64 `json:"duplicates"`     // alerts for flows already sent
	Dropped    uint64 `json:"dropped"`        // queue full
	Errors     uint64 `json:"errors"`         // gdpi calls that failed
	Window     uint64 `json:"window_packets"` // packets written from the pre-alert window
}

type flowAlert struct {
	proto     uint8
	src, dst  netip.Addr
	sport     uint16
	dport     uint16
	sid       uint32
	signature string
}

type tkey struct {
	proto uint8
	a, b  netip.AddrPort
}

// Trigger asks gdpi to capture the flows IDS alerts name (profiles with on_alert_only).
type Trigger struct {
	o     TriggerOptions
	log   *slog.Logger
	queue chan flowAlert

	mu     sync.Mutex
	stats  TriggerStats
	seen   map[tkey]time.Time
	tokens float64
	last   time.Time

	mCaptured prometheus.Counter
}

// NewTrigger returns a trigger; it does nothing until Run.
func NewTrigger(o TriggerOptions) *Trigger {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	t := &Trigger{o: o, log: o.Logger.With("component", "capture-trigger"), queue: make(chan flowAlert, triggerQueue),
		seen: map[tkey]time.Time{}, tokens: TriggerBurst}
	t.mCaptured = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_capture_alert_flows_total",
		Help: "Flows whose capture an IDS alert started (ADR-0060)"})
	if o.Registerer != nil {
		if err := o.Registerer.Register(t.mCaptured); err != nil {
			t.log.Warn("metric not registered", "err", err)
		}
	}
	return t
}

// OnAlert queues an alert from the EVE consumer. It never blocks.
func (t *Trigger) OnAlert(ev *eve.Event) {
	if ev == nil || ev.Alert == nil || t.o.Enabled == nil || !t.o.Enabled() {
		return
	}
	src, err1 := netip.ParseAddr(ev.SrcIP)
	dst, err2 := netip.ParseAddr(ev.DestIP)
	if err1 != nil || err2 != nil {
		return
	}
	a := flowAlert{src: src.Unmap(), dst: dst.Unmap(), sid: ev.Alert.SignatureID, signature: ev.Alert.Signature}
	if a.src.Is4() != a.dst.Is4() {
		return
	}
	switch strings.ToUpper(ev.Proto) {
	case "TCP":
		a.proto, a.sport, a.dport = 6, ev.SrcPort, ev.DestPort
	case "UDP":
		a.proto, a.sport, a.dport = 17, ev.SrcPort, ev.DestPort
	case "ICMP":
		a.proto = 1
	case "IPV6-ICMP", "ICMPV6":
		a.proto = 58
	default:
		return
	}
	select {
	case t.queue <- a:
	default:
		t.mu.Lock()
		t.stats.Dropped++
		t.mu.Unlock()
	}
}

// Run handles queued alerts until ctx ends.
func (t *Trigger) Run(ctx context.Context) error {
	gc := time.NewTicker(time.Minute)
	defer gc.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case a := <-t.queue:
			if err := t.wait(ctx); err != nil {
				return nil
			}
			t.handle(ctx, a)
		case <-gc.C:
			now := t.o.Now()
			t.mu.Lock()
			for k, at := range t.seen {
				if now.Sub(at) >= triggerMemory {
					delete(t.seen, k)
				}
			}
			t.mu.Unlock()
		}
	}
}

func (t *Trigger) wait(ctx context.Context) error {
	for {
		now := t.o.Now()
		if !t.last.IsZero() {
			t.tokens = min(TriggerBurst, t.tokens+now.Sub(t.last).Seconds()*TriggerRate)
		}
		t.last = now
		if t.tokens >= 1 {
			t.tokens--
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration((1 - t.tokens) / TriggerRate * float64(time.Second))):
		}
	}
}

func (t *Trigger) handle(ctx context.Context, a flowAlert) {
	x, y := netip.AddrPortFrom(a.src, a.sport), netip.AddrPortFrom(a.dst, a.dport)
	if x.Compare(y) > 0 {
		x, y = y, x
	}
	k := tkey{a.proto, x, y}
	now := t.o.Now()
	t.mu.Lock()
	if at, ok := t.seen[k]; ok && now.Sub(at) < triggerMemory {
		t.stats.Duplicates++
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	var vpp VPP
	if t.o.VPP != nil {
		vpp = t.o.VPP()
	}
	if vpp == nil {
		t.mu.Lock()
		t.stats.Errors++
		t.mu.Unlock()
		return
	}
	found, captured, window, session, err := vpp.CaptureFlow(ctx, a.proto, a.src, a.dst, a.sport, a.dport)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.stats.Errors++
		t.log.Warn("capture flow failed", "err", err)
		return
	}
	t.seen[k] = now
	t.stats.Alerts++
	switch {
	case !found:
		t.stats.NotFound++
	case !captured:
		t.stats.NoProfile++
	default:
		t.stats.Captured++
		t.stats.Window += uint64(window)
		t.mCaptured.Inc()
		t.log.Info("capture started by alert", "session", session, "src", x, "dst", y, "sid", a.sid,
			"signature", a.signature, "window_packets", window)
	}
}

// Stats returns the counters.
func (t *Trigger) Stats() TriggerStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stats
}
