// Package alertblock turns IDS alerts into blocks in the data plane (IDS-12, ADR-0054), and
// holds the operator's manual blocks of clients and users (ADR-0067).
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
	// Logins returns where users are logged in now (RADIUS accounting, ADR-0050), for user
	// blocks; nil: user blocks match no address.
	Logins func() map[string][]netip.Addr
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
	// Manual blocks (ADR-0067): set by an operator; Until zero means until unblocked.
	Manual bool   `json:"manual,omitempty"`
	Reason string `json:"reason,omitempty"`
	By     string `json:"by,omitempty"`
}

// UserBlock is an operator's block of a user (ADR-0067): every address the user is logged in at
// (identity sources) is blocked, including addresses of later logins.
type UserBlock struct {
	User      string       `json:"user"`
	Since     time.Time    `json:"since"`
	Until     time.Time    `json:"until,omitempty" jsonschema:"description=Zero: until unblocked"`
	Reason    string       `json:"reason,omitempty"`
	By        string       `json:"by,omitempty"`
	Addresses []netip.Addr `json:"addresses" jsonschema:"description=Where the user is logged in now"`
}

// expired: a block with an end that has passed.
func expired(until, now time.Time) bool { return !until.IsZero() && !now.Before(until) }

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
	// dropped: a drop rule matched TLS inspection's decrypted copy (ADR-0182 §4). The copy was
	// inspected after the fact, so the real flow is ended whatever the block policy says.
	dropped bool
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
	users   map[string]*UserBlock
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
		addrs: map[netip.Addr]*Address{}, users: map[string]*UserBlock{}, seen: map[flowKey]time.Time{}, applied: map[netip.Addr]bool{}, tokens: float64(o.Burst)}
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
	if src.Is4() != dst.Is4() {
		return alert{}, false
	}
	a := alert{src: src, dst: dst, protoName: ev.Proto, severity: ev.Alert.Severity, category: ev.Alert.Category,
		signature: ev.Alert.Signature, sid: ev.Alert.SignatureID, dropped: ev.Decrypted && ev.Alert.Action == "blocked"}
	switch strings.ToUpper(ev.Proto) {
	case "TCP":
		a.proto, a.sport, a.dport = 6, ev.SrcPort, ev.DestPort
	case "UDP":
		a.proto, a.sport, a.dport = 17, ev.SrcPort, ev.DestPort
	case "ICMP":
		a.proto = 1 // gdpi keys ICMP flows without ports
	case "IPV6-ICMP", "ICMPV6":
		a.proto = 58 // the same for ICMPv6 (ADR-0098)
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
	policyMask := Mask(p.profiles, a.severity, a.category)
	mask := policyMask
	if a.dropped {
		mask = ^uint64(0) // whichever profile the flow has
	}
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
	if policyMask&(1<<uint(prof)) == 0 {
		b.gc(now)
		return // a drop on the decrypted copy: the flow only; addresses follow the block policy
	}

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
	if had && (old.Manual || !e.Until.After(old.Until)) {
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
	var expiredAddrs []Address
	b.mu.Lock()
	for a, e := range b.addrs {
		if expired(e.Until, now) {
			expiredAddrs = append(expiredAddrs, *e)
			delete(b.addrs, a)
		}
	}
	var expiredUsers []UserBlock
	for u, e := range b.users {
		if expired(e.Until, now) {
			expiredUsers = append(expiredUsers, *e)
			delete(b.users, u)
		}
	}
	want := map[netip.Addr]bool{}
	for a := range b.addrs {
		want[a] = true
	}
	n := len(b.addrs)
	b.mu.Unlock()
	for _, a := range b.userAddrs() {
		want[a] = true
	}
	for _, e := range expiredUsers {
		b.log.Info("user block expired", "user", e.User)
		b.record("security.unblock_user", e.User, map[string]any{"reason": "expired", "since": e.Since})
	}
	b.mActive.Set(float64(n))
	for _, e := range expiredAddrs {
		b.log.Info("address block expired", "addr", e.Addr)
		action := "ids.unblock_address"
		if e.Manual {
			action = "security.unblock_address"
		}
		b.record(action, e.Addr.String(), map[string]any{"reason": "expired", "since": e.Since, "profile": e.Profile})
	}
	if len(expiredAddrs) > 0 || len(expiredUsers) > 0 {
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

// ErrOwnAddress refuses a manual block of one of the appliance's own addresses.
var ErrOwnAddress = errors.New("the address is the appliance's own")

// Block blocks an address by hand (ADR-0067): all its traffic through the data plane is
// dropped, open connections included, whatever the policy allows, until unblocked or until
// (zero: no end). It replaces an alert's block of the address.
func (b *Blocker) Block(ctx context.Context, a netip.Addr, until time.Time, reason, by string) error {
	a = a.Unmap()
	if !a.IsGlobalUnicast() {
		return errors.New("only a unicast address can be blocked")
	}
	vpp := b.vpp()
	if vpp != nil && slices.Contains(b.ownAddresses(ctx, vpp), a) {
		return ErrOwnAddress
	}
	now := b.o.Now().UTC()
	e := &Address{Addr: a, Since: now, Until: until.UTC(), Profile: "manual", Manual: true, Reason: reason, By: by}
	if until.IsZero() {
		e.Until = time.Time{}
	}
	b.mu.Lock()
	if old, ok := b.addrs[a]; ok && old.Manual {
		e.Since = old.Since
	}
	b.addrs[a] = e
	n := len(b.addrs)
	b.mu.Unlock()
	b.mActive.Set(float64(n))
	b.save()
	b.log.Info("address blocked by hand", "addr", a, "until", e.Until, "by", by)
	b.record("security.block_address", a.String(), e)
	return b.apply(ctx, a)
}

// BlockUser blocks every address the user is logged in at, now and at later logins (applied
// within the reconcile interval), until unblocked or until (zero: no end).
func (b *Blocker) BlockUser(ctx context.Context, user string, until time.Time, reason, by string) error {
	if user == "" {
		return errors.New("a user name is required")
	}
	now := b.o.Now().UTC()
	e := &UserBlock{User: user, Since: now, Until: until.UTC(), Reason: reason, By: by}
	if until.IsZero() {
		e.Until = time.Time{}
	}
	b.mu.Lock()
	if old, ok := b.users[user]; ok {
		e.Since = old.Since
	}
	b.users[user] = e
	b.mu.Unlock()
	b.save()
	b.log.Info("user blocked by hand", "user", user, "until", e.Until, "by", by)
	b.record("security.block_user", user, e)
	for _, a := range b.loginsOf(user) {
		if err := b.apply(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

// UnblockUser removes a user block; the user's addresses pass again unless blocked otherwise.
func (b *Blocker) UnblockUser(ctx context.Context, user string) error {
	b.mu.Lock()
	_, ok := b.users[user]
	delete(b.users, user)
	b.mu.Unlock()
	if !ok {
		return ErrNotBlocked
	}
	b.save()
	b.log.Info("user unblocked", "user", user)
	b.reconcile(ctx)
	return nil
}

// apply adds an address to gdpi's list now (the reconcile retries on failure).
func (b *Blocker) apply(ctx context.Context, a netip.Addr) error {
	vpp := b.vpp()
	if vpp == nil {
		return nil // applied when VPP is back
	}
	if err := vpp.AddrBlock(ctx, a, true); err != nil {
		b.countError()
		return err
	}
	b.mu.Lock()
	b.applied[a] = true
	b.mu.Unlock()
	return nil
}

// loginsOf returns where the user is logged in now, without the appliance's own.
func (b *Blocker) loginsOf(user string) []netip.Addr {
	if b.o.Logins == nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range b.o.Logins()[user] {
		if a = a.Unmap(); a.IsGlobalUnicast() {
			out = append(out, a)
		}
	}
	return out
}

// userAddrs returns the addresses of every blocked user.
func (b *Blocker) userAddrs() []netip.Addr {
	b.mu.Lock()
	users := make([]string, 0, len(b.users))
	for u := range b.users {
		users = append(users, u)
	}
	b.mu.Unlock()
	var out []netip.Addr
	for _, u := range users {
		out = append(out, b.loginsOf(u)...)
	}
	return out
}

// Snapshot is the blocker's state for the API.
type Snapshot struct {
	Addresses []Address   `json:"addresses"`
	Users     []UserBlock `json:"users"`
	Flows     []Flow      `json:"flows"`
	Stats     Stats       `json:"stats"`
}

// Snapshot returns the blocked addresses (soonest expiry first), the latest flow blocks (newest
// first) and the counters.
func (b *Blocker) Snapshot() Snapshot {
	b.mu.Lock()
	s := Snapshot{Addresses: make([]Address, 0, len(b.addrs)), Users: make([]UserBlock, 0, len(b.users)), Flows: make([]Flow, 0, len(b.recent)), Stats: b.stats}
	for _, e := range b.addrs {
		s.Addresses = append(s.Addresses, *e)
	}
	// Manual blocks first (newest first), then alert blocks by soonest expiry.
	slices.SortFunc(s.Addresses, func(x, y Address) int {
		if x.Manual != y.Manual {
			if x.Manual {
				return -1
			}
			return 1
		}
		if x.Manual {
			if c := y.Since.Compare(x.Since); c != 0 {
				return c
			}
		} else if c := x.Until.Compare(y.Until); c != 0 {
			return c
		}
		return x.Addr.Compare(y.Addr)
	})
	for _, u := range b.users {
		s.Users = append(s.Users, *u)
	}
	slices.SortFunc(s.Users, func(x, y UserBlock) int { return strings.Compare(x.User, y.User) })
	for i := len(b.recent) - 1; i >= 0; i-- {
		s.Flows = append(s.Flows, b.recent[i])
	}
	b.mu.Unlock()
	if logins := b.o.Logins; logins != nil {
		now := logins()
		for i := range s.Users {
			s.Users[i].Addresses = append([]netip.Addr{}, now[s.Users[i].User]...)
		}
	}
	for i := range s.Users {
		if s.Users[i].Addresses == nil {
			s.Users[i].Addresses = []netip.Addr{}
		}
	}
	return s
}

type stateFile struct {
	Addresses []Address   `json:"addresses"`
	Users     []UserBlock `json:"users,omitempty"`
	Flows     []Flow      `json:"flows,omitempty"`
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
	for _, u := range st.Users {
		if u.User != "" {
			b.users[u.User] = &u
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
	for _, u := range b.users {
		st.Users = append(st.Users, UserBlock{User: u.User, Since: u.Since, Until: u.Until, Reason: u.Reason, By: u.By})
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
