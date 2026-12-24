// Package macmap tracks which addresses each MAC address holds, for MAC address objects
// (FW-13, ADR-0072). Two sources feed it: the data plane's neighbor table (ARP and IPv6 ND: what
// the device uses on the wire now) and the DHCP server's leases (what it was given, also while
// it is quiet). An address belongs to one MAC at a time: when the neighbor table shows it with
// another MAC, it moves at once, so a rule never keeps following an address its device gave up.
package macmap

import (
	"context"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Binding is one source's statement that a MAC holds an address. Until is the end of a DHCP
// lease (zero for neighbor entries, which hold while they are in the table).
type Binding struct {
	MAC   string
	Addr  netip.Addr
	Until time.Time
}

// Options configure a tracker.
type Options struct {
	// Neighbors returns the data plane's neighbor table; nil: no data plane.
	Neighbors func(ctx context.Context) ([]Binding, error)
	// Leases returns the active DHCP leases; nil: no DHCP server.
	Leases func(ctx context.Context) ([]Binding, error)
	// LeaseEvery is how often leases are read (default 10 s); neighbors are read on every
	// Refresh.
	LeaseEvery time.Duration
	// Keep is how long an address stays with its MAC after no source shows it any more and no
	// other MAC took it (default 2 min): a neighbor entry being refreshed or a lease being
	// renewed must not open and close the rules in between.
	Keep   time.Duration
	Now    func() time.Time
	Logger *slog.Logger
}

type owner struct {
	mac  string
	seen time.Time
	wire bool // from the neighbor table (wins over a lease)
}

// Tracker holds the address bindings of all MACs seen.
type Tracker struct {
	o        Options
	log      *slog.Logger
	mu       sync.RWMutex
	owners   map[netip.Addr]owner
	byMAC    map[string][]netip.Addr
	leases   []Binding
	leasesAt time.Time
}

// New creates a tracker.
func New(o Options) *Tracker {
	if o.LeaseEvery <= 0 {
		o.LeaseEvery = 10 * time.Second
	}
	if o.Keep <= 0 {
		o.Keep = 2 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Tracker{o: o, log: o.Logger.With("component", "macmap"), owners: map[netip.Addr]owner{}, byMAC: map[string][]netip.Addr{}}
}

// Normalize returns the canonical form of a unicast Ethernet MAC address (lower case, colons),
// or "" when s is not one.
func Normalize(s string) string {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 == 1 || slices.Equal(hw, make(net.HardwareAddr, 6)) {
		return ""
	}
	return hw.String()
}

// usable: addresses a rule can match a client by (not link-local, multicast or unspecified).
func usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified() && !a.IsLoopback()
}

// Lookup returns the addresses mac holds now, sorted; nil when it holds none.
func (t *Tracker) Lookup(mac string) []netip.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Clone(t.byMAC[Normalize(mac)])
}

// Refresh reads the sources and reports whether the addresses of any of the given MACs changed
// (the firewall must then be recompiled). A source that fails keeps its previous answer: a
// data-plane restart must not empty every MAC object.
func (t *Tracker) Refresh(ctx context.Context, macs []string) bool {
	now := t.o.Now()
	var neigh []Binding
	neighOK := false
	if t.o.Neighbors != nil {
		var err error
		if neigh, err = t.o.Neighbors(ctx); err != nil {
			t.log.Debug("reading the neighbor table failed", "err", err)
		} else {
			neighOK = true
		}
	}
	if t.o.Leases != nil && now.Sub(t.leasesAt) >= t.o.LeaseEvery {
		if ls, err := t.o.Leases(ctx); err != nil {
			t.log.Debug("reading DHCP leases failed", "err", err)
		} else {
			t.leases, t.leasesAt = ls, now
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	before := map[string][]netip.Addr{}
	for _, m := range macs {
		if n := Normalize(m); n != "" {
			before[n] = t.byMAC[n]
		}
	}
	onWire := map[netip.Addr]bool{}
	if neighOK {
		for _, b := range neigh {
			mac, a := Normalize(b.MAC), b.Addr.Unmap()
			if mac == "" || !usable(a) {
				continue
			}
			t.owners[a] = owner{mac: mac, seen: now, wire: true}
			onWire[a] = true
		}
	} else {
		// Without a fresh table (the data plane restarting) the previous neighbor owners
		// stand until it answers again.
		for a, o := range t.owners {
			if o.wire {
				o.seen = now
				t.owners[a] = o
				onWire[a] = true
			}
		}
	}
	for _, b := range t.leases {
		mac, a := Normalize(b.MAC), b.Addr.Unmap()
		if mac == "" || !usable(a) || onWire[a] || (!b.Until.IsZero() && now.After(b.Until)) {
			continue
		}
		t.owners[a] = owner{mac: mac, seen: now}
	}
	for a, o := range t.owners {
		if now.Sub(o.seen) > t.o.Keep {
			delete(t.owners, a)
		}
	}
	t.byMAC = map[string][]netip.Addr{}
	for a, o := range t.owners {
		t.byMAC[o.mac] = append(t.byMAC[o.mac], a)
	}
	for m := range t.byMAC {
		slices.SortFunc(t.byMAC[m], netip.Addr.Compare)
	}
	changed := false
	for _, m := range slices.Sorted(maps.Keys(before)) {
		if !slices.Equal(before[m], t.byMAC[m]) {
			t.log.Info("device addresses changed", "mac", m, "before", before[m], "now", t.byMAC[m])
			changed = true
		}
	}
	return changed
}

// MACOf returns the MAC that holds addr now; "" when none is known.
func (t *Tracker) MACOf(addr netip.Addr) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.owners[addr.Unmap()].mac
}

// Devices returns every MAC seen with the addresses it holds now.
func (t *Tracker) Devices() map[string][]netip.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string][]netip.Addr, len(t.byMAC))
	for m, as := range t.byMAC {
		out[m] = slices.Clone(as)
	}
	return out
}
