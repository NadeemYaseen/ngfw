package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// aclSim forwards packets through compiled ACLs the way the VPP ACL plugin does (measured in
// ADR-0027): first match per ACL, and sessions that belong to one interface and match the
// reverse direction on that interface only.
type aclSim struct {
	st       *State
	sessions map[string]bool // iface|5-tuple of the original direction
}

type pkt struct {
	src, dst netip.Addr
	proto    uint8
	sport    uint16
	dport    uint16
}

func (p pkt) reverse() pkt { return pkt{p.dst, p.src, p.proto, p.dport, p.sport} }
func (p pkt) key() string {
	return fmt.Sprintf("%s|%s|%d|%d|%d", p.src, p.dst, p.proto, p.sport, p.dport)
}

// egress picks the interface by longest prefix match over connected subnets and routes.
func (s *aclSim) egress(dst netip.Addr) string {
	best, out := -1, ""
	for n, i := range s.st.Interfaces {
		for _, a := range i.Addresses {
			if a.Masked().Contains(dst) && a.Bits() > best {
				best, out = a.Bits(), n
			}
		}
	}
	for _, r := range s.st.Routes {
		if !r.Prefix.Contains(dst) || r.Prefix.Bits() <= best || r.Blackhole {
			continue
		}
		via := r.Interface
		if via == "" {
			via = s.egress(r.NextHop)
		}
		best, out = r.Prefix.Bits(), via
	}
	return out
}

func match(r ACLRule, p pkt) bool {
	if !r.Src.Contains(p.src) || !r.Dst.Contains(p.dst) || r.Proto != 0 && r.Proto != p.proto {
		return false
	}
	if r.Proto == 0 {
		return true
	}
	return r.SrcPort.First <= p.sport && p.sport <= r.SrcPort.Last && r.DstPort.First <= p.dport && p.dport <= r.DstPort.Last
}

// check runs one ACL point: a session of this interface in the reverse direction, else rules.
func (s *aclSim) check(iface, tag string, p pkt) bool {
	if s.sessions[iface+"|"+p.reverse().key()] || s.sessions[iface+"|"+p.key()] {
		return true
	}
	for _, r := range s.st.ACLs[tag] {
		if match(r, p) {
			if r.Action == ACLReflect {
				s.sessions[iface+"|"+p.key()] = true
			}
			return r.Action != ACLDeny
		}
	}
	return false // the plugin's implicit deny
}

// send forwards p entering on in; it reports whether p leaves the appliance.
func (s *aclSim) send(in string, p pkt) bool {
	out := s.egress(p.dst)
	if out == "" {
		return false
	}
	return s.check(in, s.st.Interfaces[in].InACL, p) && s.check(out, s.st.Interfaces[out].OutACL, p)
}

// connect sends p and, if it got through, the reply.
func (s *aclSim) connect(in string, p pkt) (forward, reply bool) {
	if !s.send(in, p) {
		return false, false
	}
	// The reply arrives on the interface the request left by.
	return true, s.send(s.egress(p.dst), p.reverse())
}

func fwConfig() *appconfig.Config {
	cfg := &appconfig.Config{}
	n := &cfg.Network
	n.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"192.0.2.1/24"}}},
	}
	n.VLANs = []appconfig.VLAN{{Name: "eth1.20", Parent: "eth1", ID: 20, IPConfig: appconfig.IPConfig{Addresses: []string{"10.20.0.1/24"}}}}
	n.StaticRoutes = []appconfig.StaticRoute{
		{Prefix: "0.0.0.0/0", NextHop: "192.0.2.254"},
		{Prefix: "10.0.0.0/8", NextHop: "10.0.1.254"}, // the LAN behind a core router; the DMZ is carved out
	}
	tcp := func(name, ports string) policy.ServiceObject {
		return policy.ServiceObject{Name: name, Protocol: policy.ProtoTCP, Ports: ports}
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "dmz", Interfaces: []string{"eth1.20"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AddressObjects: []policy.AddressObject{
			{Name: "web", Type: policy.AddressPrefix, Values: []string{"10.20.0.10/32"}},
			{Name: "admins", Type: policy.AddressRange, Values: []string{"10.0.1.10-10.0.1.20"}},
		},
		ServiceObjects: []policy.ServiceObject{tcp("https", "443"), tcp("ssh", "22"), {Name: "dns", Protocol: policy.ProtoUDP, Ports: "53"}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "2", Name: "publish web", Enabled: true, From: []string{"wan"}, To: []string{"dmz"}, Dst: []string{"web"}, Services: []string{"https"}, Action: policy.ActionAllow},
			{ID: "3", Name: "admin ssh", Enabled: true, From: []string{"lan"}, To: []string{"dmz"}, Src: []string{"admins"}, Services: []string{"ssh"}, Action: policy.ActionAllow},
			{ID: "4", Name: "no dns from dmz", Enabled: true, From: []string{"dmz"}, To: []string{"any"}, Services: []string{"dns"}, Action: policy.ActionDeny},
			{ID: "5", Name: "dmz updates", Enabled: true, From: []string{"dmz"}, To: []string{"wan"}, Services: []string{"https"}, Action: policy.ActionAllow},
			{ID: "6", Name: "disabled", Enabled: false, From: []string{"wan"}, To: []string{"lan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny},
	}
	return cfg
}

var fwPorts = map[string]Port{"eth1": {}, "eth2": {}}

func TestFirewallSemantics(t *testing.T) {
	st, probs := Compile(fwConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	ip := netip.MustParseAddr
	tcp := func(src, dst string, dport uint16) pkt { return pkt{ip(src), ip(dst), protoTCP, 40000, dport} }
	udp := func(src, dst string, dport uint16) pkt { return pkt{ip(src), ip(dst), protoUDP, 40000, dport} }
	icmp := func(src, dst string) pkt { return pkt{ip(src), ip(dst), protoICMP, 8, 0} }
	cases := []struct {
		name    string
		in      string
		p       pkt
		allowed bool
	}{
		{"lan to internet", "eth1", tcp("10.0.1.5", "8.8.8.8", 443), true},
		{"routed lan to internet", "eth1", udp("10.9.9.9", "8.8.8.8", 53), true},
		{"internet to lan", "eth2", tcp("203.0.113.9", "10.0.1.5", 22), false},
		{"disabled rule has no effect", "eth2", icmp("203.0.113.9", "10.0.1.5"), false},
		{"internet to published web", "eth2", tcp("203.0.113.9", "10.20.0.10", 443), true},
		{"internet to web, wrong port", "eth2", tcp("203.0.113.9", "10.20.0.10", 80), false},
		{"internet to other dmz host", "eth2", tcp("203.0.113.9", "10.20.0.11", 443), false},
		{"admin ssh to dmz", "eth1", tcp("10.0.1.15", "10.20.0.10", 22), true},
		{"non-admin ssh to dmz", "eth1", tcp("10.0.1.30", "10.20.0.10", 22), false},
		// rule 1 (lan → wan, any destination) must not leak into the DMZ carved out of 10/8
		{"lan web to dmz is not 'wan'", "eth1", tcp("10.0.1.5", "10.20.0.10", 443), false},
		{"dmz to lan", "eth1.20", tcp("10.20.0.10", "10.0.1.5", 22), false},
		{"dmz dns denied (to any)", "eth1.20", udp("10.20.0.10", "8.8.8.8", 53), false},
		{"dmz updates", "eth1.20", tcp("10.20.0.10", "151.101.1.1", 443), true},
		{"lan ping to the appliance", "eth1", icmp("10.0.1.5", "10.0.1.1"), true},
	}
	for _, c := range cases {
		sim := &aclSim{st: st, sessions: map[string]bool{}}
		var fwd, reply bool
		if c.p.dst == ip("10.0.1.1") { // local delivery: only the input ACL applies
			fwd = sim.check(c.in, st.Interfaces[c.in].InACL, c.p)
			reply = fwd
		} else {
			fwd, reply = sim.connect(c.in, c.p)
		}
		if fwd != c.allowed || (c.allowed && !reply) {
			t.Errorf("%s: forward %t reply %t, want allowed=%t", c.name, fwd, reply, c.allowed)
		}
		if c.p.dst == ip("10.0.1.1") {
			continue
		}
		// Each enforcement point alone must reach the policy's verdict for a new connection:
		// the input point sees the real ingress zone (ADR-0027 §3), the output point the real
		// egress zone.
		out := (&aclSim{st: st}).egress(c.p.dst)
		inOK := (&aclSim{st: st, sessions: map[string]bool{}}).check(c.in, st.Interfaces[c.in].InACL, c.p)
		outOK := (&aclSim{st: st, sessions: map[string]bool{}}).check(out, st.Interfaces[out].OutACL, c.p)
		if inOK != c.allowed || outOK != c.allowed {
			t.Errorf("%s: input point %t, output point %t, want %t", c.name, inOK, outOK, c.allowed)
		}
	}

	// The appliance's link-local address is in each interface's own zone (ADR-0074): a LAN
	// client pings its router there (intra-zone), but the dmz's deny-by-default to the lan does
	// not open it to the dmz through a lan interface.
	ll := pkt{ip("fe80::5"), ip("fe80::1"), protoICMP6, 128, 0}
	if !(&aclSim{st: st, sessions: map[string]bool{}}).check("eth1", st.Interfaces["eth1"].InACL, ll) {
		t.Error("lan ping to the appliance's link-local address denied")
	}
	if (&aclSim{st: st, sessions: map[string]bool{}}).check("eth1", st.Interfaces["eth1"].InACL, pkt{ip("fe80::5"), ip("2001:db8:20::1"), protoICMP6, 128, 0}) {
		t.Error("link-local source opens other zones")
	}

	// A new connection in the reverse direction of an allowed one is still refused.
	sim := &aclSim{st: st, sessions: map[string]bool{}}
	sim.connect("eth1", tcp("10.0.1.5", "198.51.100.7", 443))
	if sim.send("eth2", tcp("198.51.100.7", "10.0.1.5", 8080)) {
		t.Error("reverse new connection allowed after an outbound session")
	}
}

func TestFirewallProblems(t *testing.T) {
	cfg := fwConfig()
	pol := cfg.Policy
	pol.AddressObjects = append(pol.AddressObjects, policy.AddressObject{Name: "cn", Type: policy.AddressGeo, Values: []string{"CN"}},
		policy.AddressObject{Name: "grp", Type: policy.AddressGroup, Members: []string{"cn"}})
	pol.Rules[0].Apps = []string{"youtube"}
	pol.Rules[1].Dst = []string{"grp"}
	pol.Rules[2].Action = policy.ActionReject
	pol.Rules[4].Log = policy.LogBoth
	pol.Rules[5].Schedule = "night" // disabled: not checked
	_, probs := Compile(cfg, fwPorts)
	var got []string
	for _, p := range probs {
		got = append(got, fmt.Sprintf("%s %s %s", p.Severity, p.Path, p.Code))
	}
	want := []string{
		"error /policy/rules/1/dst dataplane.unsupported",
		"warning /policy/rules/2/action dataplane.reject_as_deny",
		"warning /policy/rules/4 dataplane.not_enforced",
		"warning /policy/rules/0/apps dataplane.app_pending", // gdpi re-verdicts (ADR-0034)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems:\n%s", strings.Join(got, "\n"))
	}

	// The same subnet in two zones is ambiguous.
	cfg = fwConfig()
	cfg.Network.VLANs[0].Addresses = []string{"10.0.1.129/25", "10.0.1.200/24"}
	_, probs = Compile(cfg, fwPorts)
	if !probs.HasErrors() || probs.Errors()[0].Code != "dataplane.ambiguous_zone" {
		t.Fatalf("ambiguous: %v", probs)
	}
}

func TestFirewallReconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		ops := Diff(cur, want)
		for _, op := range ops {
			if err := fake.Exec(t.Context(), op); err != nil {
				t.Fatalf("%s: %v\n%s", op, err, plan(ops))
			}
		}
		after, _ := fake.Dump(t.Context())
		if again := Diff(after, want); len(again) != 0 {
			t.Fatalf("not converged:\n%s", plan(again))
		}
		return ops
	}
	apply(fwConfig())

	// Changing a dmz-only rule touches only the ACLs of dmz and wan interfaces.
	cfg := fwConfig()
	cfg.Policy.Rules[1].Services = []string{"ssh"}
	var changed []string
	for _, op := range apply(cfg) {
		if op.Kind != OpSetACL {
			t.Fatalf("unexpected %s", op)
		}
		changed = append(changed, op.ACL)
	}
	if strings.Join(changed, ",") != "gc:in:eth2,gc:out:eth1.20" {
		t.Fatalf("changed ACLs: %v", changed)
	}
	// Removing the policy unbinds and deletes every ACL.
	cfg.Policy = nil
	apply(cfg)
	if st, _ := fake.Dump(t.Context()); len(st.ACLs) != 0 {
		t.Fatalf("ACLs left: %v", st.ACLs)
	}
}

func TestPrefixSets(t *testing.T) {
	p := netip.MustParsePrefix
	got := subtract(p("10.0.0.0/8"), []netip.Prefix{p("10.20.0.0/24"), p("10.0.1.0/24")})
	covered := func(a netip.Addr) bool {
		for _, x := range got {
			if x.Contains(a) {
				return true
			}
		}
		return false
	}
	for a, want := range map[string]bool{"10.20.0.5": false, "10.0.1.9": false, "10.0.2.1": true, "10.255.255.255": true, "10.0.0.0": true, "11.0.0.1": false} {
		if covered(netip.MustParseAddr(a)) != want {
			t.Errorf("subtract: %s covered = %t", a, !want)
		}
	}
	if len(got) != 31 { // 8 → 24 splits twice: (24-8)*2 - shared ancestry
		t.Logf("subtract produced %d prefixes", len(got))
	}
	r := rangePrefixes(netip.MustParseAddr("10.0.1.10"), netip.MustParseAddr("10.0.1.20"))
	if fmt.Sprint(r) != "[10.0.1.10/31 10.0.1.12/30 10.0.1.16/30 10.0.1.20/32]" {
		t.Errorf("range: %v", r)
	}
	if x := intersect([]netip.Prefix{p("10.0.0.0/8"), p("::/0")}, []netip.Prefix{p("10.1.0.0/16"), p("192.168.0.0/16"), p("2001:db8::/32")}); fmt.Sprint(x) != "[10.1.0.0/16 2001:db8::/32]" {
		t.Errorf("intersect: %v", x)
	}
}

// TestFirewallScale checks the FW-02 acceptance budget: a 10k-rule policy compiles in < 1 s.
func TestFirewallScale(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	cfg := fwConfig()
	pol := cfg.Policy
	pol.Rules = nil
	for k := range 10000 {
		name := fmt.Sprintf("h%d", k)
		pol.AddressObjects = append(pol.AddressObjects, policy.AddressObject{Name: name, Type: policy.AddressPrefix,
			Values: []string{fmt.Sprintf("10.%d.%d.0/24", 100+k/250, k%250)}})
		pol.Rules = append(pol.Rules, policy.Rule{ID: fmt.Sprint(k), Name: name, Enabled: true, From: []string{"wan"}, To: []string{"lan", "dmz"},
			Dst: []string{name}, Services: []string{"https"}, Action: policy.ActionAllow})
	}
	start := time.Now()
	st, probs := Compile(cfg, fwPorts)
	took := time.Since(start)
	if probs.HasErrors() {
		t.Fatal(probs.Errors()[0])
	}
	n := 0
	for _, rules := range st.ACLs {
		n += len(rules)
	}
	t.Logf("10k rules → %d ACLs, %d ACL entries in %s", len(st.ACLs), n, took)
	budget := time.Second // FW-02 acceptance, for a normal build
	if raceEnabled {
		budget *= 10 // CI runs -race (and coverage); still catches gross regressions
	}
	if took > budget {
		t.Errorf("compile took %s, budget %s", took, budget)
	}
}

// TestRuleHits folds per-entry counters into policy rules: max of the two enforcement points.
func TestRuleHits(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	cfg := fwConfig()
	if err := r.Apply(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, _ := Compile(cfg, fwPorts)
	index := map[string]uint32{}
	counters := map[uint32][]Counter{}
	n := uint32(0)
	for tag, origins := range st.ACLOrigins {
		index[tag] = n
		cs := make([]Counter, len(origins))
		seen := map[string]bool{}
		for k, o := range origins {
			if seen[o] { // one rule compiles to several entries; count on the first only
				continue
			}
			seen[o] = true
			switch {
			case o == "1" && strings.HasPrefix(tag, "gc:in:"): // "lan out": 3 connections seen at LAN input
				cs[k] = Counter{3, 180}
			case o == "1": // ... and at WAN output
				cs[k] = Counter{3, 180}
			case o == "2" && strings.HasPrefix(tag, "gc:out:"): // "publish web": a port forward, output only
				cs[k] = Counter{2, 120}
			case o == OriginDefault && tag == "gc:in:eth2": // 5 packets dropped by default from the WAN
				cs[k] = Counter{5, 300}
			}
		}
		counters[n] = cs
		n++
	}
	hits := r.RuleHits(counters, func(tag string) (uint32, bool) { i, ok := index[tag]; return i, ok }, map[string]uint64{"1": 4})
	got := map[string]RuleHit{}
	for _, h := range hits {
		got[h.ID] = h
	}
	if h := got["1"]; h.Packets != 3 || h.InPackets != 3 || h.OutPackets != 3 || h.Name != "lan out" || h.AppBlocked != 4 {
		t.Errorf("lan out: %+v", h)
	}
	if h := got["2"]; h.Packets != 2 || h.InPackets != 0 || h.OutPackets != 2 {
		t.Errorf("publish web: %+v", h)
	}
	if h := got[OriginDefault]; h.Packets != 5 || h.AppBlocked != 0 {
		t.Errorf("default: %+v", h)
	}
	if _, ok := got["6"]; ok {
		t.Error("disabled rule listed")
	}
	if hits[0].ID != "1" || hits[len(hits)-1].ID != OriginDefault {
		t.Errorf("order: first %s last %s", hits[0].ID, hits[len(hits)-1].ID)
	}
}

// TestMatchRule: flows are attributed to the first policy rule their tuple matches at the input
// of the ingress interface (session history rule_name).
func TestMatchRule(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if got := r.MatchRule("eth1", "", 6, netip.MustParseAddr("10.0.1.5"), netip.MustParseAddr("8.8.8.8"), 50000, 443); got != "" {
		t.Fatalf("before any apply: %q", got)
	}
	if err := r.Apply(t.Context(), fwConfig(), nil); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr
	for _, c := range []struct {
		inIf     string
		proto    uint8
		src, dst string
		sport    uint16
		dport    uint16
		want     string
	}{
		{"eth1", 6, "10.0.1.5", "8.8.8.8", 50000, 443, "1"},           // lan out
		{"eth1", 6, "10.0.1.15", "10.20.0.10", 50000, 22, "3"},        // admin ssh
		{"eth1", 6, "10.0.1.50", "10.20.0.10", 50000, 22, ""},         // not an admin: default deny
		{"eth2", 6, "198.51.100.1", "10.20.0.10", 40000, 443, "2"},    // publish web
		{"eth2", 6, "198.51.100.1", "10.20.0.10", 40000, 80, ""},      // not https: default
		{"eth1.20", 17, "10.20.0.10", "1.1.1.1", 40000, 53, "4"},      // no dns from dmz
		{"eth1.20", 6, "10.20.0.10", "203.0.113.9", 40000, 443, "5"},  // dmz updates
		{"eth1", 6, "::ffff:10.0.1.5", "::ffff:8.8.8.8", 1, 443, "1"}, // IPv4-mapped forms
		{"nope", 6, "10.0.1.5", "8.8.8.8", 50000, 443, ""},            // unknown interface
	} {
		if got := r.MatchRule(c.inIf, "", c.proto, a(c.src), a(c.dst), c.sport, c.dport); got != c.want {
			t.Errorf("%s %s:%d -> %s:%d = %q, want %q", c.inIf, c.src, c.sport, c.dst, c.dport, got, c.want)
		}
	}
}

// TestFQDNObjects: host-name objects match the addresses they resolve to (FW-04); unresolved
// ones match nothing and warn.
func TestFQDNObjects(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects,
		policy.AddressObject{Name: "backup", Type: policy.AddressFQDN, Values: []string{"backup.example.com", "gone.example.com"}})
	cfg.Policy.Rules[0].Dst = []string{"backup"}
	resolve := func(name string) []netip.Addr {
		if name == "backup.example.com" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.40"), netip.MustParseAddr("2001:db8::40")}
		}
		return nil
	}
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{FQDN: resolve})
	if probs.HasErrors() || !strings.Contains(probs.Error(), "fqdn_unresolved") {
		t.Fatalf("problems: %v", probs)
	}
	sim := &aclSim{st: st, sessions: map[string]bool{}}
	tcp := func(src, dst string, dport uint16) pkt {
		return pkt{netip.MustParseAddr(src), netip.MustParseAddr(dst), protoTCP, 40000, dport}
	}
	if ok, _ := sim.connect("eth1", tcp("10.0.1.5", "203.0.113.40", 443)); !ok {
		t.Error("connection to the resolved address refused")
	}
	if ok, _ := sim.connect("eth1", tcp("10.0.1.5", "203.0.113.41", 443)); ok {
		t.Error("connection to another address allowed by the host-name rule")
	}
}

// TestGeoObjects: a country object compiles to the country's prefixes (FW-04); without GeoIP
// data it is refused; tens of thousands of prefixes compile quickly.
func TestGeoObjects(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "blocked", Type: policy.AddressGeo, Values: []string{"cn", "KP"}})
	cfg.Policy.Rules = append([]policy.Rule{{ID: "geo", Name: "block countries", Enabled: true, From: []string{"wan"}, To: []string{"any"},
		Src: []string{"blocked"}, Action: policy.ActionDeny}}, cfg.Policy.Rules...)
	if _, probs := Compile(cfg, fwPorts); !strings.Contains(probs.Error(), "GeoIP") {
		t.Fatalf("without GeoIP data: %v", probs)
	}
	// 40000 disjoint /24s for CN, one /22 for KP.
	big := make([]netip.Prefix, 0, 40000)
	// Every other /24, so that the prefixes stay apart (siblings would be merged).
	for i := range 40000 {
		a := 2 * i
		big = append(big, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(1 + a/65536), byte(a / 256), byte(a), 0}), 24))
	}
	geo := func(cc string) []netip.Prefix {
		switch cc {
		case "CN":
			return big
		case "KP":
			return []netip.Prefix{netip.MustParsePrefix("175.45.176.0/22")}
		}
		return nil
	}
	start := time.Now()
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{Geo: geo})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("compile took %v", d)
	}
	n := 0
	for k, o := range st.ACLOrigins[inTag("eth2")] {
		if o == "geo" {
			n++
			if e := st.ACLs[inTag("eth2")][k]; e.Action != ACLDeny {
				t.Fatalf("geo entry %+v", e)
			}
		}
	}
	if n < 40001 {
		t.Fatalf("eth2 input has %d geo entries, want >= 40001", n)
	}
	sim := &aclSim{st: st, sessions: map[string]bool{}}
	in := func(src string) bool {
		return sim.send("eth2", pkt{netip.MustParseAddr(src), netip.MustParseAddr("10.20.0.10"), protoTCP, 40000, 443})
	}
	if in("175.45.177.9") || in("1.0.4.9") {
		t.Error("traffic from a blocked country passed")
	}
	if !in("1.0.5.9") {
		t.Error("traffic from between the country's networks refused")
	}
	if !in("198.51.100.20") {
		t.Error("publish web from elsewhere refused")
	}
}

// TestFeedObjects: a feed address object blocks the feed's networks; an empty feed matches
// nothing and is reported (ADR-0088).
func TestFeedObjects(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "c2", Type: policy.AddressFeed, Values: []string{"feodo"}})
	cfg.Policy.Rules = append([]policy.Rule{{ID: "feed", Name: "block c2", Enabled: true, From: []string{"wan"}, To: []string{"any"},
		Src: []string{"c2"}, Action: policy.ActionDeny}}, cfg.Policy.Rules...)
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{})
	if probs.HasErrors() || !strings.Contains(probs.Error(), "has no list yet") {
		t.Fatalf("without a list: %v", probs)
	}
	for k, o := range st.ACLOrigins[inTag("eth2")] {
		if o == "feed" {
			t.Fatalf("an empty feed produced entry %+v", st.ACLs[inTag("eth2")][k])
		}
	}
	feed := func(name string) []netip.Prefix {
		if name == "feodo" {
			return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/28"), netip.MustParsePrefix("203.0.113.7/32")}
		}
		return nil
	}
	st, probs = CompileWith(cfg, fwPorts, CompileOptions{Feed: feed})
	if probs.HasErrors() || strings.Contains(probs.Error(), "has no list yet") {
		t.Fatal(probs)
	}
	sim := &aclSim{st: st, sessions: map[string]bool{}}
	in := func(src string) bool {
		return sim.send("eth2", pkt{netip.MustParseAddr(src), netip.MustParseAddr("10.20.0.10"), protoTCP, 40000, 443})
	}
	if in("198.51.100.9") || in("203.0.113.7") {
		t.Error("traffic from a feed's network passed")
	}
	if !in("198.51.100.20") {
		t.Error("publish web from elsewhere refused")
	}
}

// TestLearnedRoutesJoinZones: a BGP-learned prefix via the WAN interface joins the wan zone, so
// a lan→wan rule reaches it; a zone that learns more than maxLearnedPerZone prefixes owns the
// remainder of the address space instead (ADR-0048).
func TestLearnedRoutesJoinZones(t *testing.T) {
	hasDst := func(st *State, p string) bool {
		for _, r := range st.ACLs[inTag("eth1")] {
			if r.Action != ACLDeny && r.Dst.String() == p {
				return true
			}
		}
		return false
	}
	cfg := fwConfig()
	cfg.Network.StaticRoutes = nil // no default route: the wan zone has only its subnet
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{})
	if probs.HasErrors() || hasDst(st, "172.31.99.0/24") {
		t.Fatalf("without learned routes: %v", probs)
	}
	st, probs = CompileWith(cfg, fwPorts, CompileOptions{Learned: []LearnedRoute{{Prefix: netip.MustParsePrefix("172.31.99.0/24"), Interface: "eth2"}}})
	if probs.HasErrors() || !hasDst(st, "172.31.99.0/24") {
		t.Fatalf("learned prefix not in the wan zone: %v", probs)
	}
	var many []LearnedRoute
	for i := range maxLearnedPerZone + 1 {
		many = append(many, LearnedRoute{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 8), byte(i), 0}), 24), Interface: "eth2"})
	}
	st, probs = CompileWith(cfg, fwPorts, CompileOptions{Learned: many})
	if !strings.Contains(fmt.Sprint(probs), "dataplane.learned_summarised") || !hasDst(st, "0.0.0.0/1") && !hasDst(st, "128.0.0.0/1") && !hasDst(st, "0.0.0.0/0") {
		t.Fatalf("summarised: %v", probs)
	}
}

// TestScheduledRule: a rule with a schedule is in the ACLs only while the schedule is active,
// in the appliance's time zone; ActiveSchedules changes at the boundary (ADR-0049).
func TestScheduledRule(t *testing.T) {
	cfg := fwConfig()
	cfg.System.Timezone = "Asia/Karachi"
	cfg.Policy.Schedules = []policy.Schedule{{Name: "work", Recurring: &policy.Recurring{Days: []policy.Weekday{"mon", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "17:00"}}}
	cfg.Policy.Rules[0].Schedule = "work" // "lan out"
	hasRule := func(st *State, id string) bool {
		for _, origins := range st.ACLOrigins {
			if slices.Contains(origins, id) {
				return true
			}
		}
		return false
	}
	pkt, _ := time.LoadLocation("Asia/Karachi")
	wed10 := time.Date(2026, 12, 2, 10, 0, 0, 0, pkt)
	sat10 := time.Date(2026, 12, 5, 10, 0, 0, 0, pkt)
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{Now: wed10})
	if probs.HasErrors() || !hasRule(st, "1") {
		t.Fatalf("Wednesday 10:00: rule missing (%v)", probs)
	}
	st, _ = CompileWith(cfg, fwPorts, CompileOptions{Now: sat10})
	if hasRule(st, "1") || !hasRule(st, "3") {
		t.Fatal("Saturday: the scheduled rule is enforced, or other rules are lost")
	}
	// 04:30 UTC is 09:30 in Karachi: the zone is applied.
	if ActiveSchedules(cfg, time.Date(2026, 12, 2, 4, 30, 0, 0, time.UTC)) != "work" || ActiveSchedules(cfg, sat10) != "" {
		t.Fatal("active schedules")
	}
	if cfg.Policy.Rules[0].Schedule != "work" || !cfg.Policy.Rules[0].Enabled {
		t.Fatal("compiling changed the caller's configuration")
	}
}

// TestUserRule: a rule with users matches only the addresses where they are logged in; with
// nobody logged in it matches nothing; without an identity source the commit warns (ADR-0050).
func TestUserRule(t *testing.T) {
	cfg := fwConfig()
	cfg.Identity = &appconfig.Identity{}
	cfg.Identity.RADIUSAccounting = &appconfig.RADIUSAccounting{Clients: []appconfig.RADIUSClient{{Address: "10.0.1.5", Secret: "secret://wlc"}}}
	cfg.Policy.Rules[0].Users = []string{"staff"} // "lan out"
	srcOf := func(st *State) []string {
		var out []string
		for tag, origins := range st.ACLOrigins {
			for k, o := range origins {
				if o == "1" {
					out = append(out, st.ACLs[tag][k].Src.String())
				}
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	logged := func(names []string) []netip.Addr {
		if slices.Contains(names, "staff") {
			return []netip.Addr{netip.MustParseAddr("10.0.1.50")}
		}
		return nil
	}
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{Users: logged})
	if probs.HasErrors() || fmt.Sprint(srcOf(st)) != "[10.0.1.50/32]" {
		t.Fatalf("logged in: sources %v (%v)", srcOf(st), probs)
	}
	st, _ = CompileWith(cfg, fwPorts, CompileOptions{})
	if len(srcOf(st)) != 0 {
		t.Fatalf("nobody logged in: %v", srcOf(st))
	}
	cfg.Identity.RADIUSAccounting = nil
	_, probs = CompileWith(cfg, fwPorts, CompileOptions{Users: logged})
	if !strings.Contains(fmt.Sprint(probs), "dataplane.no_identity") {
		t.Fatalf("no identity source: %v", probs)
	}
}

// TestMACObjects: a rule by MAC matches the addresses the device holds now (FW-13, ADR-0072),
// follows it to a new address on the next compile, and warns while the device is unseen.
func TestMACObjects(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects,
		policy.AddressObject{Name: "kids-tablet", Type: policy.AddressMAC, Values: []string{"02:00:00:00:00:01"}})
	cfg.Policy.Rules = append([]policy.Rule{{ID: "mac", Name: "tablet offline", Enabled: true, From: []string{"lan"}, To: []string{"any"},
		Src: []string{"kids-tablet"}, Action: policy.ActionDeny}}, cfg.Policy.Rules...)
	at := map[string][]netip.Addr{}
	mac := func(m string) []netip.Addr { return at[m] }
	web := func(st *State, src string) bool {
		sim := &aclSim{st: st, sessions: map[string]bool{}}
		ok, _ := sim.connect("eth1", pkt{netip.MustParseAddr(src), netip.MustParseAddr("203.0.113.40"), protoTCP, 40000, 443})
		return ok
	}
	_, probs := CompileWith(cfg, fwPorts, CompileOptions{MAC: mac})
	if probs.HasErrors() || !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.mac_unseen" }) {
		t.Fatalf("unseen device: %v", probs)
	}
	at["02:00:00:00:00:01"] = []netip.Addr{netip.MustParseAddr("10.0.1.30")}
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{MAC: mac})
	if probs.HasErrors() || slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.mac_unseen" }) {
		t.Fatalf("seen device: %v", probs)
	}
	if web(st, "10.0.1.30") || !web(st, "10.0.1.31") {
		t.Fatal("rule by MAC does not match the device's address only")
	}
	at["02:00:00:00:00:01"] = []netip.Addr{netip.MustParseAddr("10.0.1.31")} // new lease
	st, _ = CompileWith(cfg, fwPorts, CompileOptions{MAC: mac})
	if !web(st, "10.0.1.30") || web(st, "10.0.1.31") {
		t.Fatal("rule by MAC did not follow the device")
	}
}

// FW-07: allow rules open TCP state only from an initial SYN; a rule for every protocol keeps
// the other TCP segments from reaching it.
func TestEmitTCPStateFromSYN(t *testing.T) {
	any4 := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	web := []service{{protoTCP, AnyPort, PortRange{443, 443}}}
	got := emit(nil, ACLReflect, any4, any4, web)
	if len(got) != 1 || got[0].TCPFlagsMask != tcpSYN|tcpACK || got[0].TCPFlagsValue != tcpSYN {
		t.Fatalf("tcp service: %+v", got)
	}
	got = emit(nil, ACLReflect, any4, any4, []service{{0, AnyPort, AnyPort}})
	if len(got) != 3 || got[0].Proto != protoTCP || got[0].Action != ACLReflect || got[0].TCPFlagsValue != tcpSYN ||
		got[1].Proto != protoTCP || got[1].Action != ACLDeny || got[1].TCPFlagsMask != 0 || got[2].Proto != 0 || got[2].Action != ACLReflect {
		t.Fatalf("any protocol: %+v", got)
	}
	// Permit (stateless) and deny rules are unchanged.
	for _, act := range []ACLAction{ACLPermit, ACLDeny} {
		if got := emit(nil, act, any4, any4, append(web, service{0, AnyPort, AnyPort})); len(got) != 2 || got[0].TCPFlagsMask != 0 {
			t.Fatalf("action %d: %+v", act, got)
		}
	}
}

// TestAccessControl: in a controlled zone only approved, logged-in or exempt devices reach
// beyond the appliance; others still reach the appliance itself (DHCP, DNS, the portal), and an
// authorization takes effect at the next compile (FW-15, ADR-0112).
func TestAccessControl(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects,
		policy.AddressObject{Name: "printer", Type: policy.AddressMAC, Values: []string{"02:00:00:00:00:09"}})
	cfg.Identity = &appconfig.Identity{AccessControl: &appconfig.AccessControl{Zones: []string{"lan"}, Mode: appconfig.AccessApproval, Exempt: []string{"printer"}}}
	mac := func(m string) []netip.Addr {
		if m == "02:00:00:00:00:09" {
			return []netip.Addr{netip.MustParseAddr("10.0.1.9")}
		}
		return nil
	}
	var authorized []netip.Addr
	compile := func() *State {
		st, probs := CompileWith(cfg, fwPorts, CompileOptions{MAC: mac, Authorized: func() []netip.Addr { return authorized }})
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		return st
	}
	reach := func(st *State, src, dst string, port uint16) bool {
		sim := &aclSim{st: st, sessions: map[string]bool{}}
		ok, _ := sim.connect("eth1", pkt{netip.MustParseAddr(src), netip.MustParseAddr(dst), protoTCP, 40000, port})
		return ok
	}
	st := compile()
	if reach(st, "10.0.1.50", "203.0.113.40", 443) {
		t.Fatal("an unknown device reaches the Internet")
	}
	if reach(st, "10.0.1.11", "10.20.0.10", 22) {
		t.Fatal("an unknown device in a rule's own sources (admin ssh) passes")
	}
	if !reach(st, "10.0.1.50", "10.0.1.1", 80) {
		t.Fatal("an unknown device cannot reach the appliance (portal)")
	}
	if !reach(st, "10.0.1.9", "203.0.113.40", 443) {
		t.Fatal("the exempt printer is restricted")
	}
	authorized = []netip.Addr{netip.MustParseAddr("10.0.1.50"), netip.MustParseAddr("10.0.1.11")}
	st = compile()
	if !reach(st, "10.0.1.50", "203.0.113.40", 443) || !reach(st, "10.0.1.11", "10.20.0.10", 22) {
		t.Fatal("an approved device is still restricted")
	}
	if reach(st, "10.0.1.12", "10.20.0.10", 22) || reach(st, "10.0.1.51", "203.0.113.40", 443) {
		t.Fatal("approval of one device let another through")
	}
	// Other zones are not affected: the DMZ host reaches the Internet as before.
	cfg.Identity.AccessControl.Zones = []string{"dmz"}
	if st = compile(); !reach(st, "10.0.1.51", "203.0.113.40", 443) {
		t.Fatal("an uncontrolled zone is restricted")
	}
}
