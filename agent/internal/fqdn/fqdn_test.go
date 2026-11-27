package fqdn

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"
)

type fakeResolver struct {
	answers map[string][]netip.Addr
	calls   int
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.calls++
	a, ok := f.answers[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return a, nil
}

func TestCache(t *testing.T) {
	ip := netip.MustParseAddr
	res := &fakeResolver{answers: map[string][]netip.Addr{"cdn.example.com": {ip("203.0.113.1")}}}
	now := time.Unix(1_800_000_000, 0)
	c := New(Options{Resolver: res, Keep: 10 * time.Minute, Now: func() time.Time { return now }, Logger: slog.New(slog.DiscardHandler)})

	// First lookup resolves synchronously.
	if got := c.Lookup("cdn.example.com"); len(got) != 1 || got[0] != ip("203.0.113.1") {
		t.Fatalf("lookup = %v", got)
	}
	// A rotated answer adds the new address and keeps the old one for Keep.
	res.answers["cdn.example.com"] = []netip.Addr{ip("203.0.113.2")}
	now = now.Add(time.Minute)
	if !c.Refresh(context.Background(), []string{"cdn.example.com"}) {
		t.Fatal("rotation not reported as a change")
	}
	if got := c.Lookup("cdn.example.com"); len(got) != 2 {
		t.Fatalf("after rotation = %v", got)
	}
	// Same answer: no change.
	if c.Refresh(context.Background(), []string{"cdn.example.com"}) {
		t.Fatal("unchanged answer reported as a change")
	}
	// After Keep, the old address expires.
	now = now.Add(11 * time.Minute)
	if !c.Refresh(context.Background(), []string{"cdn.example.com"}) {
		t.Fatal("expiry not reported")
	}
	if got := c.Lookup("cdn.example.com"); len(got) != 1 || got[0] != ip("203.0.113.2") {
		t.Fatalf("after expiry = %v", got)
	}
	// A failing name is not retried on every lookup.
	calls := res.calls
	c.Lookup("nope.example.com")
	c.Lookup("nope.example.com")
	if res.calls != calls+1 {
		t.Fatalf("failed name looked up %d times", res.calls-calls)
	}
	// Names no longer used are forgotten.
	c.Refresh(context.Background(), nil)
	if len(c.names) != 0 {
		t.Fatalf("names kept: %v", c.names)
	}
}
