package vpprender

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

// TestAggregate (FW-02): siblings merge into their parent, again up the tree; the result covers
// the same addresses, with no prefix inside another and no sibling pair left.
func TestAggregate(t *testing.T) {
	pp := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	for _, c := range []struct{ in, want []netip.Prefix }{
		{pp("10.0.0.0/25", "10.0.0.128/25"), pp("10.0.0.0/24")},
		{pp("10.0.0.128/26", "10.0.0.0/25", "10.0.0.192/26"), pp("10.0.0.0/24")},
		{pp("10.0.1.0/24", "10.0.2.0/24"), pp("10.0.1.0/24", "10.0.2.0/24")}, // adjacent, not siblings
		{pp("10.0.0.0/24", "10.0.0.5/32", "10.0.1.0/24"), pp("10.0.0.0/23")},
		{pp("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"), pp("0.0.0.0/0", "::/0")},
		{pp("2001:db8::/49", "2001:db8:0:8000::/49", "192.0.2.1/32"), pp("192.0.2.1/32", "2001:db8::/48")},
	} {
		if got := aggregate(c.in); !slices.Equal(got, c.want) {
			t.Errorf("aggregate(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	// Random sets in 10.0.0.0/16: every address is covered exactly when it was.
	rng := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		var in []netip.Prefix
		for range 1 + rng.IntN(40) {
			bits := 18 + rng.IntN(15)
			a := netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(256)), byte(rng.IntN(256))})
			in = append(in, netip.PrefixFrom(a, bits).Masked())
		}
		out := aggregate(slices.Clone(in))
		covered := func(ps []netip.Prefix, a netip.Addr) bool {
			return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
		}
		for range 2000 {
			a := netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(256)), byte(rng.IntN(256))})
			if covered(in, a) != covered(out, a) {
				t.Fatalf("%s: %t before, %t after\nin %v\nout %v", a, covered(in, a), covered(out, a), in, out)
			}
		}
		for i := 1; i < len(out); i++ {
			if p := netip.PrefixFrom(out[i].Addr(), out[i].Bits()-1).Masked(); out[i-1].Bits() == out[i].Bits() && p.Contains(out[i-1].Addr()) {
				t.Fatalf("siblings left: %s %s", out[i-1], out[i])
			}
		}
	}
}
