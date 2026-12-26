package vpprender

import (
	"net/netip"
	"slices"
)

// Prefix-set arithmetic for zone address sets (ADR-0027 §2). Sets are slices of masked,
// same-or-mixed-family prefixes; results are sorted and contain no overlaps.

var (
	all4 = netip.MustParsePrefix("0.0.0.0/0")
	all6 = netip.MustParsePrefix("::/0")
)

// contains reports whether p covers q entirely.
func contains(p, q netip.Prefix) bool {
	return p.Addr().Is4() == q.Addr().Is4() && p.Bits() <= q.Bits() && p.Contains(q.Addr())
}

// halves splits p into its two children.
func halves(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	lo := netip.PrefixFrom(p.Addr(), bits).Masked()
	b := lo.Addr().AsSlice()
	idx := (bits - 1) / 8
	b[idx] |= 0x80 >> ((bits - 1) % 8)
	hiAddr, _ := netip.AddrFromSlice(b)
	return lo, netip.PrefixFrom(hiAddr, bits)
}

// subtract returns p minus every prefix in qs, as disjoint CIDRs.
func subtract(p netip.Prefix, qs []netip.Prefix) []netip.Prefix {
	for _, q := range qs {
		if contains(q, p) {
			return nil
		}
	}
	var inside []netip.Prefix
	for _, q := range qs {
		if contains(p, q) {
			inside = append(inside, q)
		}
	}
	if len(inside) == 0 {
		return []netip.Prefix{p}
	}
	lo, hi := halves(p)
	return append(subtract(lo, inside), subtract(hi, inside)...)
}

// intersect returns the addresses in both sets.
func intersect(a, b []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range a {
		for _, y := range b {
			switch {
			case contains(x, y):
				out = append(out, y)
			case contains(y, x):
				out = append(out, x)
			}
		}
	}
	return normalise(out)
}

// normalise sorts, removes duplicates and prefixes covered by others.
func normalise(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	for i, p := range ps {
		ps[i] = p.Masked()
	}
	sortPrefixes(ps)
	// Sorted by address, shorter first: the prefixes kept are disjoint and in order, so only the
	// last one kept can contain the next (O(n log n); country objects have tens of thousands).
	out := ps[:0]
	for _, p := range ps {
		if len(out) > 0 && contains(out[len(out)-1], p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// aggregate is normalise, then each pair of sibling prefixes merged into their parent, again
// until none is left (10.0.0.0/25 and 10.0.0.128/25 become 10.0.0.0/24): the fewest prefixes
// that cover the same addresses. The ACL entries of a rule are its sources × destinations, so
// this is where large zone sets, ranges and country objects shrink (FW-02).
func aggregate(ps []netip.Prefix) []netip.Prefix {
	ps = normalise(ps)
	out := ps[:0]
	for _, p := range ps {
		out = append(out, p)
		// Sorted and disjoint: a sibling pair is always the last two kept.
		for len(out) >= 2 {
			a, b := out[len(out)-2], out[len(out)-1]
			if a.Bits() != b.Bits() || a.Bits() == 0 || a.Addr().Is4() != b.Addr().Is4() {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if lo, hi := halves(parent); lo != a || hi != b {
				break
			}
			out = append(out[:len(out)-2], parent)
		}
	}
	return out
}

// rangePrefixes converts an inclusive address range into CIDRs.
func rangePrefixes(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for lo.Compare(hi) <= 0 {
		bits := lo.BitLen()
		// The largest aligned block starting at lo that does not pass hi.
		for bits > 0 {
			p := netip.PrefixFrom(lo, bits-1).Masked()
			if p.Addr() != lo || lastAddr(p).Compare(hi) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(lo, bits)
		out = append(out, p)
		next := lastAddr(p).Next()
		if !next.IsValid() || next.Compare(lo) <= 0 {
			break // wrapped past the end of the address space
		}
		lo = next
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
