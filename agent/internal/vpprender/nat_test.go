package vpprender

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func natConfig() *appconfig.Config {
	cfg := fwConfig()
	pol := cfg.Policy
	pol.AddressObjects = append(pol.AddressObjects,
		policy.AddressObject{Name: "wan-ip", Type: policy.AddressPrefix, Values: []string{"192.0.2.1/32"}},
		policy.AddressObject{Name: "pool", Type: policy.AddressRange, Values: []string{"198.51.100.10-198.51.100.13"}})
	pol.ServiceObjects = append(pol.ServiceObjects, policy.ServiceObject{Name: "web-pub", Protocol: policy.ProtoTCP, Ports: "80,443"},
		policy.ServiceObject{Name: "alt", Protocol: policy.ProtoTCP, Ports: "8443"})
	pol.NATRules = []policy.NATRule{
		{ID: "n1", Name: "masquerade", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "any", ToZone: "wan"},
			Translate: policy.NATTranslate{Interface: "eth2"}},
		{ID: "n2", Name: "web", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "wan-ip", Service: "web-pub"},
			Translate: policy.NATTranslate{Address: "10.20.0.10"}},
		{ID: "n3", Name: "alt", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "wan-ip", Service: "alt"},
			Translate: policy.NATTranslate{Address: "10.20.0.10", Port: 443}},
		{ID: "n4", Name: "off", Enabled: false, Type: policy.NAT64},
	}
	return cfg
}

func TestCompileNAT(t *testing.T) {
	st, probs := Compile(natConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	n := st.NAT
	if !n.Enabled || fmt.Sprint(sortedKeys(n.Outputs)) != "[eth2]" || fmt.Sprint(sortedKeys(n.IfAddrs)) != "[eth2]" || len(n.Pool) != 0 {
		t.Fatalf("nat: %+v", n)
	}
	got := []string{}
	for _, o := range natObjects(n) {
		if o.Kind == NATStatic {
			got = append(got, o.String())
		}
	}
	want := []string{
		"static gc:nat:1:0 proto 6 192.0.2.1:80 -> 10.20.0.10:80",
		"static gc:nat:1:1 proto 6 192.0.2.1:443 -> 10.20.0.10:443",
		"static gc:nat:2:0 proto 6 192.0.2.1:8443 -> 10.20.0.10:443",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("statics:\n%s", strings.Join(got, "\n"))
	}

	// A pool instead of masquerade; a narrowed source scope warns.
	cfg := natConfig()
	cfg.Policy.NATRules[0].Translate = policy.NATTranslate{Pool: "pool"}
	cfg.Policy.NATRules[0].Match.FromZone = "lan"
	st, probs = Compile(cfg, fwPorts)
	if probs.HasErrors() || len(st.NAT.Pool) != 4 || len(st.NAT.IfAddrs) != 0 || probs[0].Code != "dataplane.snat_scope" {
		t.Fatalf("pool: %+v %v", st.NAT.Pool, probs)
	}
}

func TestCompileNATRefusals(t *testing.T) {
	cases := map[string]func(*policy.Policy){
		"/policy/nat_rules/3/type dataplane.unsupported": func(p *policy.Policy) { p.NATRules[3].Enabled = true },
		"/policy/nat_rules/1/match/dst dataplane.unsupported": func(p *policy.Policy) {
			p.AddressObjects = append(p.AddressObjects, policy.AddressObject{Name: "other", Type: policy.AddressPrefix, Values: []string{"203.0.113.5/32"}})
			p.NATRules[1].Match.Dst = "other"
		},
		"/policy/nat_rules/1/match/from_zone dataplane.unsupported": func(p *policy.Policy) { p.NATRules[1].Match.FromZone = "any" },
		"/policy/nat_rules/2/translate/port dataplane.unsupported":  func(p *policy.Policy) { p.NATRules[2].Match.Service = "web-pub" },
		"/policy/nat_rules/4 dataplane.unsupported": func(p *policy.Policy) {
			p.NATRules = append(p.NATRules, policy.NATRule{ID: "n5", Name: "second snat", Enabled: true, Type: policy.NATSource,
				Match: policy.NATMatch{ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}})
		},
		"/policy/nat_rules/0/translate/interface dataplane.unsupported": func(p *policy.Policy) { p.NATRules[0].Translate.Interface = "eth1" },
	}
	for want, mutate := range cases {
		cfg := natConfig()
		mutate(cfg.Policy)
		_, probs := Compile(cfg, fwPorts)
		var got []string
		for _, p := range probs.Errors() {
			got = append(got, p.Path+" "+p.Code)
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("want %s, got %v", want, got)
		}
	}
}

func TestNATReconcile(t *testing.T) {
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
	apply(natConfig())
	// Changing one forward replaces only its mapping.
	cfg := natConfig()
	cfg.Policy.NATRules[2].Translate.Port = 8443
	var kinds []string
	for _, op := range apply(cfg) {
		kinds = append(kinds, string(op.Kind)+" "+string(op.NAT.Kind))
	}
	if strings.Join(kinds, ",") != "del-nat static,add-nat static" {
		t.Fatalf("change: %v", kinds)
	}
	// Re-creating the WAN interface (new port) re-binds its NAT objects.
	ports := map[string]Port{"eth1": {}, "eth2": {Host: "ens9"}}
	want, _ := Compile(cfg, ports)
	cur, _ := fake.Dump(t.Context())
	for _, op := range Diff(cur, want) {
		if err := fake.Exec(t.Context(), op); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	// Removing all NAT rules removes every object but leaves the plugin enabled.
	cfg.Policy.NATRules = nil
	apply(cfg)
	st, _ := fake.Dump(t.Context())
	if st.NAT.used() || !st.NAT.Enabled {
		t.Fatalf("after removal: %+v", st.NAT)
	}
}

// TestBGPThroughNAT: with BGP neighbors, TCP 179 on each NAT outside address gets an identity
// mapping, so a peer can connect to FRR; without BGP there is none.
func TestBGPThroughNAT(t *testing.T) {
	cfg := natConfig()
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	for k := range st.NAT.Statics {
		if strings.Contains(k, "nat:id:bgp") {
			t.Fatalf("identity mapping without BGP: %s", k)
		}
	}
	cfg.Network.Routing.BGP = &appconfig.BGP{ASN: 65001, Neighbors: []appconfig.BGPNeighbor{{Address: "192.0.2.254", RemoteASN: 65002}}}
	st, probs = Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	m, ok := st.NAT.Statics[TagPrefix+"nat:id:bgp:192.0.2.1"]
	if !ok || !m.Identity || m.Proto != protoTCP || m.ExternalPort != 179 {
		t.Fatalf("bgp identity mapping: %+v %v", m, ok)
	}
	if _, ok := st.NAT.Statics[TagPrefix+"nat:id:bfd:192.0.2.1"]; ok {
		t.Fatal("bfd identity mapping without BFD")
	}
	cfg.Network.Routing.BGP.Neighbors[0].BFD = true
	st, _ = Compile(cfg, fwPorts)
	if m := st.NAT.Statics[TagPrefix+"nat:id:bfd:192.0.2.1"]; !m.Identity || m.Proto != protoUDP || m.ExternalPort != 3784 {
		t.Fatalf("bfd identity mapping: %+v", m)
	}
}

// TestHairpin: with port forwards, the routed inside interfaces get the inside feature, and a
// host there reaching a forward by its public address is decided as the connection it becomes
// (lan → dmz to the internal address and port), in the input ACL ahead of the preamble
// (ADR-0028 addendum 2026-12-05).
func TestHairpin(t *testing.T) {
	cfg := natConfig()
	cfg.Policy.Rules = append([]policy.Rule{{ID: "h", Name: "admins to web", Enabled: true, From: []string{"lan"}, To: []string{"dmz"},
		Src: []string{"admins"}, Dst: []string{"web"}, Services: []string{"https"}, Action: policy.ActionAllow}}, cfg.Policy.Rules...)
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if got := fmt.Sprint(sortedKeys(st.NAT.Inside)); got != "[eth1 eth1.20]" {
		t.Fatalf("inside: %s", got)
	}
	public := netip.MustParseAddr("192.0.2.1")
	decide := func(src string, port uint16) (bool, string) {
		p := pkt{netip.MustParseAddr(src), public, protoTCP, 40000, port}
		for e, r := range st.ACLs[inTag("eth1")] {
			if match(r, p) {
				return r.Action != ACLDeny, st.ACLOrigins[inTag("eth1")][e]
			}
		}
		return false, ""
	}
	for _, c := range []struct {
		src     string
		port    uint16
		allowed bool
		origin  string
	}{
		{"10.0.1.15", 443, true, "h"},            // an admin: the rule for the internal server
		{"10.0.1.15", 8443, true, "h"},           // remapped to 443: decided on the internal port
		{"10.0.1.50", 443, false, OriginDefault}, // not an admin: lan → dmz default deny
		{"10.0.1.15", 80, false, OriginDefault},  // the rule allows https only
		{"10.0.1.50", 22, true, OriginPreamble},  // not a forward: the appliance's own address
	} {
		if ok, o := decide(c.src, c.port); ok != c.allowed || o != c.origin {
			t.Errorf("%s → public:%d: allowed %t by %q, want %t by %q", c.src, c.port, ok, o, c.allowed, c.origin)
		}
	}

	// A deny with applications blocks hairpin connections it could match; a warning says so.
	cfg.Policy.AppObjects = []policy.AppObject{{Name: "video", Apps: []string{"YouTube"}}}
	cfg.Policy.Rules = append([]policy.Rule{{ID: "v", Name: "no video", Enabled: true, From: []string{"lan"}, To: []string{"any"},
		Apps: []string{"video"}, Action: policy.ActionDeny}}, cfg.Policy.Rules...)
	st, probs = Compile(cfg, fwPorts)
	if !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.hairpin_apps" }) {
		t.Fatalf("no hairpin_apps warning: %v", probs)
	}
	if ok, o := decide("10.0.1.15", 443); ok || o != "v" {
		t.Fatalf("app deny: allowed %t by %q", ok, o)
	}

	// Without a port forward (only identity mappings): no inside feature.
	cfg = natConfig()
	cfg.Policy.NATRules = cfg.Policy.NATRules[:1]
	if st, _ = Compile(cfg, fwPorts); len(st.NAT.Inside) != 0 {
		t.Fatalf("inside without forwards: %v", st.NAT.Inside)
	}
}

// Session timeouts (ADR-0065): defaults with NAT, the policy's values, changed in place.
func TestNATTimeouts(t *testing.T) {
	cfg := natConfig()
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if st.NAT.Timeouts != (NATTimeouts{UDP: 120, TCPEstablished: 7440, TCPTransitory: 240, ICMP: 60}) {
		t.Fatalf("defaults = %+v", st.NAT.Timeouts)
	}
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Defaults.SessionTimeouts = &policy.SessionTimeouts{ICMP: 10}
	ops, err := r.reconcile(context.Background(), cfg, true)
	if err != nil || len(ops) != 1 || ops[0].Kind != OpNATTimeouts || ops[0].NATTimeouts.ICMP != 10 || ops[0].NATTimeouts.UDP != 120 {
		t.Fatalf("change: %v %v", ops, err)
	}
}

// TestNATOnVirtualAddress: in an HA pair, masquerade on an interface with a group translates
// to the group's virtual address, not the node's own (ADR-0122 §3).
func TestNATOnVirtualAddress(t *testing.T) {
	cfg := natConfig()
	var wan string
	for _, it := range cfg.Network.Interfaces {
		if it.Name == "eth2" {
			wan = it.Addresses[0]
		}
	}
	p := netip.MustParsePrefix(wan)
	vip := p.Addr().Next()
	cfg.HA = appconfig.HA{Mode: "active-passive", Role: appconfig.HASecondary, PeerAddr: vip.Next().String(), PairKey: "secret://ha",
		VRRP: []appconfig.VRRPGroup{{Interface: "eth2", VRID: 9, VIPs: []string{netip.PrefixFrom(vip, p.Bits()).String()}}}}
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if st.NAT.IfAddrs["eth2"] || !st.NAT.Pool[vip] || len(st.NAT.Pool) != 1 || !st.NAT.Outputs["eth2"] {
		t.Fatalf("NAT %+v", st.NAT)
	}
}
