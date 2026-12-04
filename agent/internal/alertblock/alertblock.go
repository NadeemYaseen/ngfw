// Package alertblock turns IDS alerts into blocks in the data plane (IDS-12, ADR-0054).
//
// In copy mode Suricata can only alert. For an alert that an IPS profile's block policy matches,
// the blocker asks gdpi to drop the rest of the flow and, when the profile says so, blocks the
// alert's source or destination address for a while. The agent owns the address list: it expires
// entries, keeps them across restarts and re-applies them to VPP.
package alertblock

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/eve"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// VPP is the data plane, as gdpi offers blocking.
type VPP interface {
	FlowBlock(ctx context.Context, proto uint8, src, dst netip.Addr, sport, dport uint16, mask uint64) (found, blocked bool, profile uint8, err error)
	AddrBlock(ctx context.Context, a netip.Addr, add bool) error
	AddrBlocks(ctx context.Context) ([]netip.Addr, error)
	OwnAddresses(ctx context.Context) ([]netip.Addr, error)
}

// Defaults (ADR-0054 §5).
const (
	DefaultRate      = 20  // gdpi calls per second
	DefaultBurst     = 100 // calls in a burst
	queueSize        = 1000
	reconcileEvery   = 30 * time.Second
	flowMemory       = 10 * time.Minute // a flow decided once is not sent again for this long
	maxRecent        = 200              // flow blocks kept for the list
	ownAddressMaxAge = time.Minute
)

// Options configures a Blocker.
type Options struct {
	// VPP returns the connected data plane, nil while VPP is down.
	VPP func() VPP
	// Config returns the running configuration.
	Config func() *appconfig.Config
	// StateFile keeps the address blocks across agent restarts.
	StateFile  string
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	Now        func() time.Time
	Rate       float64 // calls per second; 0 = DefaultRate
	Burst      int     // 0 = DefaultBurst
}

// AuditFunc records a block or an unblock in the audit log.
type AuditFunc func(action, target string, detail any)

// Address is one blocked address.
type Address struct {
	Addr      netip.Addr `json:"addr"`
	Since     time.Time  `json:"since"`
	Until     time.Time  `json:"until"`
	Profile   string     `json:"profile"`
	Signature string     `json:"signature"`
	SID       uint32     `json:"sid"`
	Peer      string     `json:"peer,omitempty"` // the other address of the alert
}

// Flow is one flow an alert blocked.
type Flow struct {
	At        time.Time `json:"at"`
	Proto     string    `json:"proto"`
	Src       string    `json:"src"`
	Dst       string    `json:"dst"`
	Profile   string    `json:"profile"`
	Signature string    `json:"signature"`
	SID       uint32    `json:"sid"`
	Severity  uint8     `json:"severity"`
}

// Stats are the blocker's counters since the agent started.
type Stats struct {
	Considered   uint64 `json:"considered"`    // alerts a profile's block policy matched
	FlowsBlocked uint64 `json:"flows_blocked"` // flows gdpi blocked
	NotFound     uint64 `json:"not_found"`     // flows gdpi does not track (not a DPI interface, ended)
	OtherProfile uint64 `json:"other_profile"` // the flow's profile does not block on this alert
	Duplicates   uint64 `json:"duplicates"`    // alerts for flows already decided
	Exceptions   uint64 `json:"exceptions"`    // alerts with an endpoint in block_exceptions
	Dropped      uint64 `json:"dropped"`       // alerts not handled: queue full
	Errors       uint64 `json:"errors"`        // gdpi calls that failed
}

type alert struct {
	proto      uint8
	protoName  string
	src, dst   netip.Addr
	sport      uint16
	dport      uint16
	severity   uint8
	category   string
	signature  string
	sid        uint32
	receivedAt time.Time
}

type flowKey struct {
	proto uint8
	a, b  netip.AddrPort
}

func keyOf(a alert) flowKey {
	x, y := netip.AddrPortFrom(a.src, a.sport), netip.AddrPortFrom(a.dst, a.dport)
	if x.Compare(y) > 0 {
		x, y = y, x
	}
	return flowKey{a.proto, x, y}
}

// Blocker is the alert-driven blocker. OnAlert is safe to call from any goroutine.
type Blocker struct {
	o     Options
	log   *slog.Logger
	queue chan alert

	mu      sync.Mutex
	auditFn AuditFunc
	addrs   map[netip.Addr]*Address
	recent  []Flow
	seen    map[flowKey]time.Time
	stats   Stats
	own     []netip.Addr
	ownAt   time.Time
	applied map[netip.Addr]bool // what VPP holds, as far as the blocker knows

	tokens float64
	last   time.Time

	mFlows, mAddrs, mErrors, mDropped prometheus.Counter
	mActive                           prometheus.Gauge
}

// New returns a blocker; it loads the state file and does nothing until Run.
func New(o Options) *Blocker {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rate <= 0 {
		o.Rate = DefaultRate
	}
	if o.Burst <= 0 {
		o.Burst = DefaultBurst
	}
	b := &Blocker{o: o, log: o.Logger.With("component", "alertblock"), queue: make(chan alert, queueSize),
		addrs: map[netip.Addr]*Address{}, seen: map[flowKey]time.Time{}, applied: map[netip.Addr]bool{}, tokens: float64(o.Burst)}
	b.mFlows = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_alertblock_flows_blocked_total", Help: "Flows blocked in the data plane because of an IDS alert (ADR-0054)"})
	b.mAddrs = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_alertblock_addresses_blocked_total", Help: "Addresses blocked because of an IDS alert (ADR-0054)"})
	b.mErrors = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_alertblock_errors_total", Help: "Data-plane blocking calls that failed"})
	b.mDropped = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_alertblock_dropped_total", Help: "Alerts not considered for blocking because the queue was full"})
	b.mActive = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_alertblock_addresses", Help: "Addresses blocked now"})
	if o.Registerer != nil {
		for _, c := range []prometheus.Collector{b.mFlows, b.mAddrs, b.mErrors, b.mDropped, b.mActive} {
			if err := o.Registerer.Register(c); err != nil {
				b.log.Warn("metric not registered", "err", err)
			}
		}
	}
	b.load()
	return b
}

// SetAudit sets where blocks and unblocks are recorded.
func (b *Blocker) SetAudit(f AuditFunc) {
	b.mu.Lock()
	b.auditFn = f
	b.mu.Unlock()
}

func (b *Blocker) record(action, target string, detail any) {
	b.mu.Lock()
	f := b.auditFn
	b.mu.Unlock()
	if f != nil {
		f(action, target, detail)
	}
}

// OnAlert queues an alert from the EVE consumer. It never blocks.
func (b *Blocker) OnAlert(ev *eve.Event) {
	if ev == nil || ev.Alert == nil {
		return
	}
	a, ok := parse(ev)
	if !ok {
		return
	}
	a.receivedAt = b.o.Now()
	select {
	case b.queue <- a:
	default:
		b.mu.Lock()
		b.stats.Dropped++
		b.mu.Unlock()
		b.mDropped.Inc()
	}
}

func parse(ev *eve.Event) (alert, bool) {
	src, err1 := netip.ParseAddr(ev.SrcIP)
	dst, err2 := netip.ParseAddr(ev.DestIP)
	if err1 != nil || err2 != nil {
		return alert{}, false
	}
	src, dst = src.Unmap(), dst.Unmap()
	if !src.Is4() || !dst.Is4() {
		return alert{}, false // gdpi tracks IPv4 flows only (ADR-0054 §6)
	}
	a := alert{src: src, dst: dst, protoName: ev.Proto, severity: ev.Alert.Severity, category: ev.Alert.Category,
		signature: ev.Alert.Signature, sid: ev.Alert.SignatureID}
	switch strings.ToUpper(ev.Proto) {
	case "TCP":
		a.proto, a.sport, a.dport = 6, ev.SrcPort, ev.DestPort
	case "UDP":
		a.proto, a.sport, a.dport = 17, ev.SrcPort, ev.DestPort
	case "ICMP":
		a.proto = 1 // gdpi keys ICMP flows without ports
	default:
		return alert{}, false
	}
	return a, true
}

// policy is what the running configuration says about blocking.
type policy struct {
	profiles   []appconfig.IPSProfile
	exceptions []netip.Prefix
}

func (b *Blocker) policy() policy {
	var p policy
	c := b.o.Config()
	if c == nil {
		return p
	}
	p.profiles = c.Security.IPSProfiles
	if len(p.profiles) > appconfig.MaxIPSProfiles {
		p.profiles = p.profiles[:appconfig.MaxIPSProfiles]
	}
	for _, s := range c.Security.BlockExceptions {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			p.exceptions = append(p.exceptions, pfx.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			p.exceptions = append(p.exceptions, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return p
}

// Mask returns the profiles whose block policy matches an alert: bit n is profile n.
func Mask(profiles []appconfig.IPSProfile, severity uint8, category string) uint64 {
	var m uint64
	for i, p := range profiles {
		if i >= appconfig.MaxIPSProfiles {
			break
		}
		bl := p.Block
		if bl.OnSeverity <= 0 || severity == 0 || int(severity) > bl.OnSeverity {
			continue
		}
		if len(bl.Categories) > 0 && !slices.ContainsFunc(bl.Categories, func(c string) bool { return strings.EqualFold(c, category) }) {
			continue
		}
		m |= 1 << uint(i)
	}
	return m
}

func (p policy) excepted(a netip.Addr) bool {
	for _, e := range p.exceptions {
		if e.Contains(a) {
			return true
		}
	}
	return false
}

// Run handles queued alerts and keeps the address list applied until ctx ends.
func (b *Blocker) Run(ctx context.Context) error {
	t := time.NewTicker(reconcileEvery)
	defer t.Stop()
	b.reconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case a := <-b.queue:
			if err := b.wait(ctx); err != nil {
				return nil
			}
			b.handle(ctx, a)
		case <-t.C:
			b.reconcile(ctx)
		}
	}
}

// wait takes a token from the rate limiter, sleeping until one is there.
func (b *Blocker) wait(ctx context.Context) error {
	for {
		now := b.o.Now()
		if !b.last.IsZero() {
			b.tokens = min(float64(b.o.Burst), b.tokens+now.Sub(b.last).Seconds()*b.o.Rate)
		}
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			return nil
		}
		d := time.Duration((1 - b.tokens) / b.o.Rate * float64(time.Second))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
}

func (b *Blocker) handle(ctx context.Context, a alert) {
	p := b.policy()
	mask := Mask(p.profiles, a.severity, a.category)
	if mask == 0 {
		return
	}
	now := b.o.Now()
	b.mu.Lock()
	b.stats.Considered++
	if p.excepted(a.src) || p.excepted(a.dst) {
		b.stats.Exceptions++
		b.mu.Unlock()
		return
	}
	k := keyOf(a)
	if t, ok := b.seen[k]; ok && now.Sub(t) < flowMemory {
		b.stats.Duplicates++
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	vpp := b.vpp()
	if vpp == nil {
		b.countError()
		return
	}
	found, blocked, prof, err := vpp.FlowBlock(ctx, a.proto, a.src, a.dst, a.sport, a.dport, mask)
	if err != nil {
		b.countError()
		b.log.Warn("flow block failed", "err", err)
		return
	}
	b.mu.Lock()
	b.seen[k] = now
	switch {
	case !found:
		b.stats.NotFound++
	case !blocked:
		b.stats.OtherProfile++
	}
	b.mu.Unlock()
	if !blocked || int(prof) >= len(p.profiles) || mask&(1<<uint(prof)) == 0 {
		return // blocked before, by application control or an address, or not this profile
	}
	profile := p.profiles[prof]
	f := Flow{At: now.UTC(), Proto: a.protoName, Src: netip.AddrPortFrom(a.src, a.sport).String(), Dst: netip.AddrPortFrom(a.dst, a.dport).String(),
		Profile: profile.Name, Signature: a.signature, SID: a.sid, Severity: a.severity}
	b.mu.Lock()
	b.stats.FlowsBlocked++
	b.recent = append(b.recent, f)
	if len(b.recent) > maxRecent {
		b.recent = slices.Delete(b.recent, 0, len(b.recent)-maxRecent)
	}
	b.mu.Unlock()
	b.mFlows.Inc()
	b.log.Info("flow blocked by alert", "proto", f.Proto, "src", f.Src, "dst", f.Dst, "profile", f.Profile, "sid", a.sid, "signature", a.signature)
	b.record("ids.block_flow", f.Src+" → "+f.Dst, f)

	var targets []netip.Addr
	switch profile.Block.Address {
	case "source":
		targets = []netip.Addr{a.src}
	case "destination":
		targets = []netip.Addr{a.dst}
	case "both":
		targets = []netip.Addr{a.src, a.dst}
	}
	minutes := profile.Block.AddressMinutes
	if minutes <= 0 {
		minutes = appconfig.DefaultBlockMinutes
	}
	own := b.ownAddresses(ctx, vpp)
	for _, t := range targets {
		peer := a.dst
		if t == a.dst {
			peer = a.src
		}
		if !t.IsGlobalUnicast() || slices.Contains(own, t) {
			continue
		}
		b.blockAddr(ctx, vpp, Address{Addr: t, Since: now.UTC(), Until: now.Add(time.Duration(minutes) * time.Minute).UTC(),
			Profile: profile.Name, Signature: a.signature, SID: a.sid, Peer: peer.String()})
	}
	b.gc(now)
}

func (b *Blocker) blockAddr(ctx context.Context, vpp VPP, e Address) {
	b.mu.Lock()
	old, had := b.addrs[e.Addr]
	if had && !e.Until.After(old.Until) {
		b.mu.Unlock()
		return
	}
	if had {
		e.Since = old.Since
	}
	b.addrs[e.Addr] = &e
	n := len(b.addrs)
	b.mu.Unlock()
	b.mActive.Set(float64(n))
	b.save()
	if !had {
		b.mAddrs.Inc()
		b.log.Info("address blocked by alert", "addr", e.Addr, "until", e.Until, "profile", e.Profile, "sid", e.SID)
		b.record("ids.block_address", e.Addr.String(), e)
	}
	if err := vpp.AddrBlock(ctx, e.Addr, true); err != nil {
		b.countError()
		b.log.Warn("address block failed; retried at the next reconcile", "addr", e.Addr, "err", err)
		return
	}
	b.mu.Lock()
	b.applied[e.Addr] = true
	b.mu.Unlock()
}

func (b *Blocker) countError() {
	b.mu.Lock()
	b.stats.Errors++
	b.mu.Unlock()
	b.mErrors.Inc()
}

func (b *Blocker) vpp() VPP {
	if b.o.VPP == nil {
		return nil
	}
	return b.o.VPP()
}

func (b *Blocker) ownAddresses(ctx context.Context, vpp VPP) []netip.Addr {
	now := b.o.Now()
	b.mu.Lock()
	if b.own != nil && now.Sub(b.ownAt) < ownAddressMaxAge {
		own := b.own
		b.mu.Unlock()
		return own
	}
	b.mu.Unlock()
	own, err := vpp.OwnAddresses(ctx)
	if err != nil {
		b.log.Warn("cannot read the appliance's addresses; no address is blocked", "err", err)
		return nil
	}
	if own == nil {
		own = []netip.Addr{}
	}
	b.mu.Lock()
	b.own, b.ownAt = own, now
	b.mu.Unlock()
	return own
}

// gc forgets decided flows after flowMemory.
func (b *Blocker) gc(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.seen) < 1024 {
		return
	}
	for k, t := range b.seen {
		if now.Sub(t) >= flowMemory {
			delete(b.seen, k)
		}
	}
}

// reconcile expires address blocks and makes VPP's list the blocker's.
func (b *Blocker) reconcile(ctx context.Context) {
	now := b.o.Now()
	b.gc(now)
	var expired []Address
	b.mu.Lock()
	for a, e := range b.addrs {
		if !now.Before(e.Until) {
			expired = append(expired, *e)
			delete(b.addrs, a)
		}
	}
	want := map[netip.Addr]bool{}
	for a := range b.addrs {
		want[a] = true
	}
	n := len(b.addrs)
	b.mu.Unlock()
	b.mActive.Set(float64(n))
	for _, e := range expired {
		b.log.Info("address block expired", "addr", e.Addr)
		b.record("ids.unblock_address", e.Addr.String(), map[string]any{"reason": "expired", "since": e.Since, "profile": e.Profile})
	}
	if len(expired) > 0 {
		b.save()
	}
	vpp := b.vpp()
	if vpp == nil {
		return
	}
	have, err := vpp.AddrBlocks(ctx)
	if err != nil {
		b.log.Debug("cannot read gdpi's blocked addresses", "err", err)
		return
	}
	applied := map[netip.Addr]bool{}
	for _, a := range have {
		if want[a] {
			applied[a] = true
			continue
		}
		if err := vpp.AddrBlock(ctx, a, false); err != nil {
			b.countError()
			b.log.Warn("cannot remove a blocked address", "addr", a, "err", err)
		}
	}
	for a := range want {
		if applied[a] {
			continue
		}
		if err := vpp.AddrBlock(ctx, a, true); err != nil {
			b.countError()
			b.log.Warn("cannot apply a blocked address", "addr", a, "err", err)
			continue
		}
		applied[a] = true
	}
	b.mu.Lock()
	b.applied = applied
	b.mu.Unlock()
}

// ErrNotBlocked is returned by Unblock for an address that is not blocked.
var ErrNotBlocked = errors.New("address is not blocked")

// Unblock removes an address block before it expires.
func (b *Blocker) Unblock(ctx context.Context, a netip.Addr) error {
	a = a.Unmap()
	b.mu.Lock()
	_, ok := b.addrs[a]
	if ok {
		delete(b.addrs, a)
		delete(b.applied, a)
	}
	n := len(b.addrs)
	b.mu.Unlock()
	if !ok {
		return ErrNotBlocked
	}
	b.mActive.Set(float64(n))
	b.save()
	b.log.Info("address unblocked", "addr", a)
	if vpp := b.vpp(); vpp != nil {
		if err := vpp.AddrBlock(ctx, a, false); err != nil {
			b.countError()
			return err // the next reconcile removes it
		}
	}
	return nil
}

// Snapshot is the blocker's state for the API.
type Snapshot struct {
	Addresses []Address `json:"addresses"`
	Flows     []Flow    `json:"flows"`
	Stats     Stats     `json:"stats"`
}

// Snapshot returns the blocked addresses (soonest expiry first), the latest flow blocks (newest
// first) and the counters.
func (b *Blocker) Snapshot() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := Snapshot{Addresses: make([]Address, 0, len(b.addrs)), Flows: make([]Flow, 0, len(b.recent)), Stats: b.stats}
	for _, e := range b.addrs {
		s.Addresses = append(s.Addresses, *e)
	}
	slices.SortFunc(s.Addresses, func(x, y Address) int {
		if c := x.Until.Compare(y.Until); c != 0 {
			return c
		}
		return x.Addr.Compare(y.Addr)
	})
	for i := len(b.recent) - 1; i >= 0; i-- {
		s.Flows = append(s.Flows, b.recent[i])
	}
	return s
}

type stateFile struct {
	Addresses []Address `json:"addresses"`
	Flows     []Flow    `json:"flows,omitempty"`
}

func (b *Blocker) load() {
	if b.o.StateFile == "" {
		return
	}
	raw, err := os.ReadFile(b.o.StateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			b.log.Warn("cannot read the blocker's state; starting empty", "err", err)
		}
		return
	}
	var st stateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		b.log.Warn("blocker state unreadable; starting empty", "err", err)
		return
	}
	for _, e := range st.Addresses {
		if e.Addr.IsValid() {
			b.addrs[e.Addr] = &e
		}
	}
	b.recent = st.Flows
	b.mActive.Set(float64(len(b.addrs)))
}

func (b *Blocker) save() {
	if b.o.StateFile == "" {
		return
	}
	b.mu.Lock()
	st := stateFile{Addresses: make([]Address, 0, len(b.addrs)), Flows: slices.Clone(b.recent)}
	for _, e := range b.addrs {
		st.Addresses = append(st.Addresses, *e)
	}
	b.mu.Unlock()
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := b.o.StateFile + ".tmp"
	if err := os.MkdirAll(filepath.Dir(b.o.StateFile), 0o750); err == nil {
		if err = os.WriteFile(tmp, raw, 0o640); err == nil {
			err = os.Rename(tmp, b.o.StateFile)
		}
		if err != nil {
			b.log.Warn("cannot save the blocker's state", "err", err)
		}
	}
}
