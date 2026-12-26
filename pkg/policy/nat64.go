package policy

import "net/netip"

// NAT64WellKnownPrefix is RFC 6052's well-known prefix, a NAT64 rule's prefix when match.dst
// is empty.
var NAT64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// NAT64Prefix is the prefix of the policy's first enabled NAT64 rule (FW-03): its match.dst
// object's one IPv6 prefix, or the well-known prefix. ok is false without an enabled NAT64 rule
// or when match.dst is not one IPv6 prefix (the data plane refuses that rule).
func (p *Policy) NAT64Prefix() (prefix netip.Prefix, ok bool) {
	if p == nil {
		return netip.Prefix{}, false
	}
	for _, r := range p.NATRules {
		if !r.Enabled || r.Type != NAT64 {
			continue
		}
		if r.Match.Dst == "" {
			return NAT64WellKnownPrefix, true
		}
		for _, o := range p.AddressObjects {
			if o.Name != r.Match.Dst {
				continue
			}
			if o.Type != AddressPrefix || len(o.Values) != 1 {
				return netip.Prefix{}, false
			}
			pf, err := netip.ParsePrefix(o.Values[0])
			if err != nil || !pf.Addr().Is6() || pf.Addr().Is4In6() {
				return netip.Prefix{}, false
			}
			return pf.Masked(), true
		}
		return netip.Prefix{}, false
	}
	return netip.Prefix{}, false
}
