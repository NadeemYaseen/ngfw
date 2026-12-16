// Package radv sends IPv6 router advertisements on the LAN (DP-06, ADR-0074): the appliance
// announces itself as the clients' IPv6 router, the interface's prefixes for SLAAC (RFC 4862)
// and its DNS servers (RFC 8106). VPP forwards; the advertisements leave from the interface's
// linux-cp device in the data-plane namespace, and VPP punts router solicitations to it.
package radv

import (
	"context"
	"encoding/binary"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Interface is one advertising interface.
type Interface struct {
	// Dev is the interface's device in the data-plane namespace.
	Dev string
	// MTU is announced when not 0.
	MTU      uint32
	Prefixes []Prefix
	DNS      []netip.Addr
	Domains  []string
	// Preference is "low", "medium" (default) or "high" (RFC 4191).
	Preference string
	// Interval is MaxRtrAdvInterval (default 600 s).
	Interval time.Duration
	// Managed (M flag) sends clients to DHCPv6 for addresses; OtherConfig (O flag) for other
	// settings such as DNS (RFC 4861 §4.2, ADR-0078).
	Managed, OtherConfig bool
}

// Prefix is an advertised prefix; Autonomous lets clients form addresses in it (SLAAC).
type Prefix struct {
	Prefix     netip.Prefix
	Autonomous bool
}

// Lifetimes of advertised prefixes (radvd's defaults: short enough that a renumbered prefix
// leaves clients within a day).
const (
	PrefixValid     = 24 * time.Hour
	PrefixPreferred = 4 * time.Hour
)

// Protocol constants (RFC 4861 §10).
const (
	maxInitialInterval = 16 * time.Second
	maxInitialAdverts  = 3
	minDelayBetweenRAs = 3 * time.Second
	maxRADelay         = 500 * time.Millisecond
	finalAdverts       = 3
)

const defaultInterval = 600 * time.Second

func (it Interface) interval() time.Duration {
	if it.Interval <= 0 {
		return defaultInterval
	}
	return it.Interval
}

// minInterval is MinRtrAdvInterval: 0.33 × the maximum, at least 3 s (RFC 4861 §6.2.1).
func (it Interface) minInterval() time.Duration {
	return max(it.interval()*33/100, 3*time.Second)
}

// routerLifetime is AdvDefaultLifetime: 3 × the interval, at most 9000 s.
func (it Interface) routerLifetime() time.Duration {
	return min(3*it.interval(), 9000*time.Second)
}

// Marshal builds the advertisement (ICMPv6 type 134; the kernel fills the checksum). A ceasing
// advertisement has router lifetime 0 and deprecates the prefixes; withdrawn prefixes are
// carried with zero lifetimes (RFC 4862 §5.5.3: clients keep them at most 2 h more).
func (it Interface) Marshal(mac net.HardwareAddr, ceasing bool, withdrawn []Prefix) []byte {
	b := make([]byte, 16, 128)
	b[0] = 134
	b[4] = 64 // current hop limit
	switch it.Preference {
	case "high":
		b[5] = 0x01 << 3
	case "low":
		b[5] = 0x03 << 3
	}
	if it.Managed {
		b[5] |= 0x80
	}
	if it.OtherConfig || it.Managed {
		b[5] |= 0x40
	}
	if !ceasing {
		binary.BigEndian.PutUint16(b[6:], uint16(it.routerLifetime()/time.Second))
	}
	// Reachable time and retransmit timer 0: unspecified.
	if len(mac) == 6 {
		b = append(b, 1, 1)
		b = append(b, mac...)
	}
	if it.MTU > 0 {
		b = append(b, 5, 1, 0, 0)
		b = binary.BigEndian.AppendUint32(b, it.MTU)
	}
	prefix := func(p Prefix, valid, preferred time.Duration) {
		b = append(b, 3, 4, byte(p.Prefix.Bits()))
		flags := byte(0x80) // on-link
		if p.Autonomous {
			flags |= 0x40
		}
		b = append(b, flags)
		b = binary.BigEndian.AppendUint32(b, uint32(valid/time.Second))
		b = binary.BigEndian.AppendUint32(b, uint32(preferred/time.Second))
		b = append(b, 0, 0, 0, 0)
		a := p.Prefix.Masked().Addr().As16()
		b = append(b, a[:]...)
	}
	for _, p := range it.Prefixes {
		if ceasing {
			prefix(p, PrefixValid, 0)
		} else {
			prefix(p, PrefixValid, PrefixPreferred)
		}
	}
	for _, p := range withdrawn {
		prefix(p, 0, 0)
	}
	life := uint32(it.routerLifetime() / time.Second)
	if ceasing {
		life = 0
	}
	if len(it.DNS) > 0 {
		b = append(b, 25, byte(1+2*len(it.DNS)), 0, 0)
		b = binary.BigEndian.AppendUint32(b, life)
		for _, a := range it.DNS {
			x := a.As16()
			b = append(b, x[:]...)
		}
	}
	if len(it.Domains) > 0 {
		var names []byte
		for _, d := range it.Domains {
			for l := range strings.SplitSeq(strings.TrimSuffix(d, "."), ".") {
				names = append(names, byte(len(l)))
				names = append(names, l...)
			}
			names = append(names, 0)
		}
		for (8+len(names))%8 != 0 {
			names = append(names, 0)
		}
		b = append(b, 31, byte((8+len(names))/8), 0, 0)
		b = binary.BigEndian.AppendUint32(b, life)
		b = append(b, names...)
	}
	return b
}

// Conn is an interface's ICMPv6 socket.
type Conn interface {
	// Solicitations delivers a value for each router solicitation received; closed with the conn.
	Solicitations() <-chan struct{}
	// Send multicasts an advertisement to all nodes.
	Send(b []byte) error
	// MAC is the device's link-layer address.
	MAC() net.HardwareAddr
	Close() error
}

// Options configure a Server.
type Options struct {
	// Interfaces returns the wanted advertising interfaces (polled).
	Interfaces func() []Interface
	// Open opens an interface's socket.
	Open   func(dev string) (Conn, error)
	Logger *slog.Logger
	// Poll is how often Interfaces is read (default 1 s).
	Poll time.Duration
	// MinDelay overrides minDelayBetweenRAs (tests).
	MinDelay time.Duration
}

// Server runs one advertising loop per interface.
type Server struct {
	o  Options
	mu sync.Mutex
	// running loops by device.
	loops map[string]*loop
}

type loop struct {
	it     Interface
	conn   Conn
	cancel context.CancelFunc
	done   chan struct{}
	// sent counts the advertisements sent.
	sent atomic.Int64
}

// New returns a server; Run starts it.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	if o.MinDelay == 0 {
		o.MinDelay = minDelayBetweenRAs
	}
	return &Server{o: o, loops: map[string]*loop{}}
}

// Run syncs the loops to Interfaces until ctx ends. The loops then stop without ceasing: an
// agent restart must not take the clients' router away.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.o.Poll)
	defer t.Stop()
	for {
		s.Sync(ctx)
		select {
		case <-ctx.Done():
			s.mu.Lock()
			for dev, l := range s.loops {
				l.cancel()
				<-l.done
				_ = l.conn.Close()
				delete(s.loops, dev)
			}
			s.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

// Sync starts, restarts and stops loops to match Interfaces. A stopped interface sends its
// final advertisements (router lifetime 0); a changed one starts over with its initial
// advertisements, carrying the prefixes it no longer has with zero lifetimes.
func (s *Server) Sync(ctx context.Context) {
	want := map[string]Interface{}
	if s.o.Interfaces != nil {
		for _, it := range s.o.Interfaces() {
			want[it.Dev] = it
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for dev, l := range s.loops {
		w, ok := want[dev]
		if ok && reflect.DeepEqual(w, l.it) {
			continue
		}
		l.cancel()
		<-l.done
		if !ok {
			s.cease(l)
			_ = l.conn.Close()
			delete(s.loops, dev)
			s.o.Logger.Info("IPv6 router advertisements stopped", "interface", dev)
			continue
		}
		var gone []Prefix
		for _, p := range l.it.Prefixes {
			if !slices.ContainsFunc(w.Prefixes, func(x Prefix) bool { return x.Prefix == p.Prefix }) {
				gone = append(gone, p)
			}
		}
		s.start(ctx, w, l.conn, gone)
	}
	for dev, w := range want {
		if _, ok := s.loops[dev]; ok {
			continue
		}
		c, err := s.o.Open(dev)
		if err != nil {
			s.o.Logger.Warn("cannot send IPv6 router advertisements", "interface", dev, "err", err)
			continue
		}
		s.o.Logger.Info("IPv6 router advertisements started", "interface", dev, "prefixes", len(w.Prefixes), "dns", len(w.DNS))
		s.start(ctx, w, c, nil)
	}
}

func (s *Server) start(ctx context.Context, it Interface, c Conn, withdrawn []Prefix) {
	lctx, cancel := context.WithCancel(ctx)
	l := &loop{it: it, conn: c, cancel: cancel, done: make(chan struct{})}
	s.loops[it.Dev] = l
	go s.run(lctx, l, withdrawn)
}

func (s *Server) cease(l *loop) {
	b := l.it.Marshal(l.conn.MAC(), true, nil)
	for i := range finalAdverts {
		if i > 0 {
			time.Sleep(min(s.o.MinDelay, 100*time.Millisecond))
		}
		if err := l.conn.Send(b); err != nil {
			s.o.Logger.Debug("final router advertisement", "interface", l.it.Dev, "err", err)
		}
	}
}

// run sends the unsolicited advertisements (the first few quickly) and answers solicitations,
// no closer together than MinDelay (RFC 4861 §6.2.4 and §6.2.6).
func (s *Server) run(ctx context.Context, l *loop, withdrawn []Prefix) {
	defer close(l.done)
	var last time.Time
	send := func() {
		var w []Prefix
		if l.sent.Load() < maxInitialAdverts {
			w = withdrawn
		}
		if err := l.conn.Send(l.it.Marshal(l.conn.MAC(), false, w)); err != nil {
			s.o.Logger.Debug("router advertisement", "interface", l.it.Dev, "err", err)
		}
		l.sent.Add(1)
		last = time.Now()
	}
	next := func() time.Duration {
		lo, hi := l.it.minInterval(), l.it.interval()
		d := lo + time.Duration(rand.Int64N(int64(hi-lo)+1))
		if l.sent.Load() < maxInitialAdverts {
			d = min(d, maxInitialInterval)
		}
		return d
	}
	timer := time.NewTimer(0) // the first advertisement at once
	defer timer.Stop()
	var answer <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			send()
			timer.Reset(next())
		case _, ok := <-l.conn.Solicitations():
			if !ok {
				return
			}
			if answer != nil {
				continue // already scheduled
			}
			d := time.Duration(rand.Int64N(int64(maxRADelay)))
			if wait := time.Until(last.Add(s.o.MinDelay)); wait > d {
				d = wait
			}
			answer = time.After(d)
		case <-answer:
			answer = nil
			send()
		}
	}
}

// Sent reports how many advertisements each interface's current loop has sent (status, tests).
func (s *Server) Sent() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for dev, l := range s.loops {
		out[dev] = int(l.sent.Load())
	}
	return out
}
