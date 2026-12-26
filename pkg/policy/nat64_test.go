package policy

import "testing"

func TestNAT64Prefix(t *testing.T) {
	p := &Policy{NATRules: []NATRule{{Name: "off", Type: NAT64}}}
	if _, ok := p.NAT64Prefix(); ok {
		t.Fatal("a disabled rule has a prefix")
	}
	p.NATRules = append(p.NATRules, NATRule{Name: "n64", Enabled: true, Type: NAT64})
	if pf, ok := p.NAT64Prefix(); !ok || pf != NAT64WellKnownPrefix {
		t.Fatalf("default: %v %t", pf, ok)
	}
	p.AddressObjects = []AddressObject{{Name: "nsp", Type: AddressPrefix, Values: []string{"2001:db8:64::1/96"}}, {Name: "v4", Type: AddressPrefix, Values: []string{"10.0.0.0/8"}}}
	p.NATRules[1].Match.Dst = "nsp"
	if pf, ok := p.NAT64Prefix(); !ok || pf.String() != "2001:db8:64::/96" {
		t.Fatalf("nsp: %v %t", pf, ok)
	}
	p.NATRules[1].Match.Dst = "v4"
	if _, ok := p.NAT64Prefix(); ok {
		t.Fatal("an IPv4 object is a NAT64 prefix")
	}
}
