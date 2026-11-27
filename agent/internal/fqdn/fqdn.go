// Package fqdn resolves the host names of FQDN address objects for the firewall (FW-04,
// ADR-0043). Addresses are kept for a while after a name stops returning them, because CDNs
// rotate answers and a connection opened to an older answer must keep matching its rule.
package fqdn

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Resolver looks names up (net.DefaultResolver in production).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Cache holds the addresses of each name with when they were last seen.
type Cache struct {
	res    Resolver
	keep   time.Duration
	now    func() time.Time
	log    *slog.Logger
	mu     sync.Mutex
	names  map[string]map[netip.Addr]time.Time
	failed map[string]time.Time
}

// Options configure a cache.
type Options struct {
	Resolver Resolver
	// Keep is how long an address stays after its name last returned it (default 15 min).
	Keep   time.Duration
	Now    func() time.Time
	Logger *slog.Logger
}

// New creates a cache.
func New(o Options) *Cache {
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Keep <= 0 {
		o.Keep = 15 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Cache{res: o.Resolver, keep: o.Keep, now: o.Now, log: o.Logger.With("component", "fqdn"),
		names: map[string]map[netip.Addr]time.Time{}, failed: map[string]time.Time{}}
}

// Lookup returns the current addresses of name, sorted. A name never resolved is resolved now
// (a commit naming a new host gets its addresses at once); a failure is retried after a minute.
func (c *Cache) Lookup(name string) []netip.Addr {
	c.mu.Lock()
	_, known := c.names[name]
	failedAt, failed := c.failed[name]
	c.mu.Unlock()
	if !known && (!failed || c.now().Sub(failedAt) > time.Minute) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c.resolve(ctx, name)
		cancel()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.addrs(name)
}

func (c *Cache) addrs(name string) []netip.Addr {
	out := make([]netip.Addr, 0, len(c.names[name]))
	for a := range c.names[name] {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// resolve looks name up and merges the answer; it reports whether the address set changed.
func (c *Cache) resolve(ctx context.Context, name string) bool {
	ips, err := c.res.LookupNetIP(ctx, "ip", name)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.addrs(name)
	set := c.names[name]
	if err != nil {
		c.failed[name] = now
		c.log.Debug("lookup failed", "name", name, "err", err)
	} else {
		delete(c.failed, name)
		if set == nil {
			set = map[netip.Addr]time.Time{}
			c.names[name] = set
		}
		for _, ip := range ips {
			set[ip.Unmap()] = now
		}
	}
	for a, seen := range set {
		if now.Sub(seen) > c.keep {
			delete(set, a)
		}
	}
	return !slices.Equal(before, c.addrs(name))
}

// Refresh resolves every name, forgets names no longer used, and reports whether any address
// set changed (the firewall must then be recompiled).
func (c *Cache) Refresh(ctx context.Context, names []string) bool {
	changed := false
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if c.resolve(lctx, n) {
			changed = true
		}
		cancel()
	}
	c.mu.Lock()
	for n := range c.names {
		if !want[n] {
			delete(c.names, n)
			delete(c.failed, n)
		}
	}
	c.mu.Unlock()
	return changed
}
