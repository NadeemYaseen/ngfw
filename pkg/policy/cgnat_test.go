package policy

import (
	"net/netip"
	"strings"
	"testing"
)

// withCGNAT adds a cgnat rule from the lan zone to the wan zone to the example policy.
func withCGNAT(t *testing.T, inside, pool string, o *CGNATOptions) *Policy {
	t.Helper()
	p := loadExample(t)
	p.AddressObjects = append(p.AddressObjects,
		AddressObject{Name: "subscribers", Type: AddressPrefix, Values: []string{inside}},
		AddressObject{Name: "cgn-pool", Type: AddressPrefix, Values: []string{pool}})
	p.NATRules = append(p.NATRules, NATRule{ID: "6f2d3e1c-0b5a-4c3e-9d7f-1a2b3c4d5e6f", Name: "cgnat", Enabled: true, Type: NATCGNAT,
		Match: NATMatch{FromZone: "lan", ToZone: "wan", Src: "subscribers"}, Translate: NATTranslate{Pool: "cgn-pool"}, CGNAT: o})
	return p
}

func TestCGNATValid(t *testing.T) {
	p := withCGNAT(t, "100.64.0.0/22", "198.51.100.0/26", &CGNATOptions{PortsPerSubscriber: 4032, SessionLimit: 500})
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
}

func TestCGNATInvalid(t *testing.T) {
	cases := []struct {
		name, in, pool string
		o              *CGNATOptions
		mut            func(p *Policy)
		want           string
	}{
		{"pool larger than subscribers", "100.64.0.0/24", "198.51.100.0/23", nil, nil, "more addresses than the subscriber prefix"},
		{"ratio too high", "100.64.0.0/14", "198.51.100.0/30", nil, nil, "at most 1024 share an address"},
		{"too many subscribers", "100.64.0.0/16", "198.51.100.0/24", nil, nil, "at most 16384"},
		{"wrong block size", "100.64.0.0/22", "198.51.100.0/26", &CGNATOptions{PortsPerSubscriber: 2016}, nil, "that needs a /27 pool"},
		{"impossible block size", "100.64.0.0/22", "198.51.100.0/26", &CGNATOptions{PortsPerSubscriber: 1000}, nil, "possible: 64512 divided"},
		{"session limit", "100.64.0.0/22", "198.51.100.0/26", &CGNATOptions{SessionLimit: 2000}, nil, "session_limit 2000 is above 1000"},
		{"overlap", "100.64.0.0/22", "100.64.0.0/26", nil, nil, "overlaps the subscriber prefix"},
		{"ipv6 subscribers", "fd00::/120", "198.51.100.0/26", nil, nil, "one IPv4 prefix (the subscribers)"},
		{"any zone", "100.64.0.0/22", "198.51.100.0/26", nil, func(p *Policy) { p.NATRules[len(p.NATRules)-1].Match.ToZone = AnyZone }, "requires match.to_zone"},
		{"service", "100.64.0.0/22", "198.51.100.0/26", nil, func(p *Policy) { p.NATRules[len(p.NATRules)-1].Match.Service = "http" }, "match.dst and match.service are not used"},
		{"interface", "100.64.0.0/22", "198.51.100.0/26", nil, func(p *Policy) { p.NATRules[len(p.NATRules)-1].Translate.Interface = "eth0" }, "only uses translate.pool"},
		{"options on snat", "100.64.0.0/22", "198.51.100.0/26", nil, func(p *Policy) { p.NATRules[0].CGNAT = &CGNATOptions{} }, "only for cgnat rules"},
		{"two rules overlap", "100.64.0.0/22", "198.51.100.0/26", nil, func(p *Policy) {
			r := p.NATRules[len(p.NATRules)-1]
			r.ID, r.Name = "7f2d3e1c-0b5a-4c3e-9d7f-1a2b3c4d5e6f", "cgnat2"
			p.NATRules = append(p.NATRules, r)
		}, `overlaps that of rule "cgnat"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := withCGNAT(t, c.in, c.pool, c.o)
			if c.mut != nil {
				c.mut(p)
			}
			err := Validate(p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

// TestCGNATMapping checks the block arithmetic against det44 (`det44 forward`/`reverse` on the
// dev VPP: 100.64.0.0/24 onto 203.0.113.0/28, ratio 16, 4032 ports).
func TestCGNATMapping(t *testing.T) {
	m, err := NewCGNATMapping(netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("203.0.113.0/28"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Ratio() != 16 || m.Ports() != 4032 || m.Subscribers() != 256 {
		t.Fatalf("ratio %d ports %d subscribers %d", m.Ratio(), m.Ports(), m.Subscribers())
	}
	for _, c := range []struct {
		sub, addr   string
		first, last uint16
	}{
		{"100.64.0.10", "203.0.113.0", 41344, 45375}, // measured
		{"100.64.0.11", "203.0.113.0", 45376, 49407}, // measured
		{"100.64.0.0", "203.0.113.0", 1024, 5055},
		{"100.64.0.16", "203.0.113.1", 1024, 5055},
		{"100.64.0.255", "203.0.113.15", 61504, 65535},
	} {
		b, ok := m.Forward(netip.MustParseAddr(c.sub))
		if !ok || b.Address.String() != c.addr || b.First != c.first || b.Last != c.last {
			t.Errorf("forward %s = %+v", c.sub, b)
		}
		for _, port := range []uint16{c.first, c.last} {
			r, ok := m.Reverse(b.Address, port)
			if !ok || r.Subscriber.String() != c.sub {
				t.Errorf("reverse %s:%d = %v %v", b.Address, port, r.Subscriber, ok)
			}
		}
	}
	// measured: `det44 reverse 203.0.113.0:5100` = 100.64.0.1
	if r, ok := m.Reverse(netip.MustParseAddr("203.0.113.0"), 5100); !ok || r.Subscriber.String() != "100.64.0.1" {
		t.Errorf("reverse :5100 = %v", r.Subscriber)
	}
	// The 10,000th subscriber of a /18 onto a /22 (measured: `det44 forward 100.64.39.16` =
	// 198.51.98.113:<1024-5055>, `det44 reverse 198.51.96.250:5100` = 100.64.15.161).
	big, err := NewCGNATMapping(netip.MustParsePrefix("100.64.0.0/18"), netip.MustParsePrefix("198.51.96.0/22"))
	if err != nil || big.Subscribers() != 16384 {
		t.Fatal(err)
	}
	if b, ok := big.Forward(netip.MustParseAddr("100.64.39.16")); !ok || b.Address.String() != "198.51.98.113" || b.First != 1024 || b.Last != 5055 {
		t.Errorf("forward 100.64.39.16 = %+v", b)
	}
	if r, ok := big.Reverse(netip.MustParseAddr("198.51.96.250"), 5100); !ok || r.Subscriber.String() != "100.64.15.161" {
		t.Errorf("reverse 198.51.96.250:5100 = %v", r.Subscriber)
	}
	if _, ok := m.Reverse(netip.MustParseAddr("203.0.113.0"), 1023); ok {
		t.Error("port 1023 has no subscriber")
	}
	if _, ok := m.Forward(netip.MustParseAddr("100.65.0.1")); ok {
		t.Error("not a subscriber")
	}
}
