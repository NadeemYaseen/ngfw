package vpprender

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// nat64Config is natConfig with a NAT64 rule (rule 3): lan's IPv6 clients reach IPv4 hosts at
// 64:ff9b::/96 through wan, from the pool 192.0.2.64-65 (wan's subnet, no interface's address).
func nat64Config() *appconfig.Config {
	cfg := natConfig()
	cfg.Network.Interfaces[0].Addresses = append(cfg.Network.Interfaces[0].Addresses, "2001:db8:1::1/64")
	pol := cfg.Policy
	pol.AddressObjects = append(pol.AddressObjects, policy.AddressObject{Name: "n64-pool", Type: policy.AddressRange, Values: []string{"192.0.2.64-192.0.2.65"}})
	pol.NATRules[3] = policy.NATRule{ID: "n4", Name: "nat64", Enabled: true, Type: policy.NAT64,
		Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Pool: "n64-pool"}}
	return cfg
}

func TestCompileNAT64(t *testing.T) {
	st, probs := Compile(nat64Config(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	n := st.NAT.N64
	if !n.Enabled || fmt.Sprint(sortedKeys(n.Inside)) != "[eth1]" || fmt.Sprint(sortedKeys(n.Outside)) != "[eth2]" ||
		len(n.Prefixes) != 0 || len(n.Pool) != 2 || !n.Pool[netip.MustParseAddr("192.0.2.64")] {
		t.Fatalf("nat64: %+v", n)
	}
	// nat44-ed keeps its own work: the masquerade on eth2.
	if !st.NAT.Outputs["eth2"] {
		t.Fatalf("source NAT lost: %+v", st.NAT)
	}
	// The policy decides NAT64 connections as IPv6 ones: the prefix is in wan's zone, so "lan
	// out" allows them; without the NAT64 rule nothing owns it and they are denied.
	p := pkt{netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("64:ff9b::808:808"), protoTCP, 40000, 443}
	sim := &aclSim{st: st, sessions: map[string]bool{}}
	if !sim.check("eth1", st.Interfaces["eth1"].InACL, p) {
		t.Error("lan → 64:ff9b::8.8.8.8 is denied with NAT64")
	}
	plain, probs := Compile(natConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	sim = &aclSim{st: plain, sessions: map[string]bool{}}
	if sim.check("eth1", plain.Interfaces["eth1"].InACL, p) {
		t.Error("lan → 64:ff9b::8.8.8.8 is allowed without NAT64")
	}

	// A network-specific prefix (RFC 6052 §2.2) is set explicitly.
	cfg := nat64Config()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "nsp", Type: policy.AddressPrefix, Values: []string{"2001:db8:64::/96"}})
	cfg.Policy.NATRules[3].Match.Dst = "nsp"
	st, probs = Compile(cfg, fwPorts)
	if probs.HasErrors() || !st.NAT.N64.Prefixes[netip.MustParsePrefix("2001:db8:64::/96")] {
		t.Fatalf("prefix: %+v %v", st.NAT.N64, probs)
	}
}

func TestCompileNAT64Refusals(t *testing.T) {
	obj := func(p *policy.Policy, name, v string) {
		p.AddressObjects = append(p.AddressObjects, policy.AddressObject{Name: name, Type: policy.AddressPrefix, Values: []string{v}})
	}
	cases := map[string]func(*appconfig.Config){
		"/policy/nat_rules/3/translate/interface": func(c *appconfig.Config) {
			c.Policy.NATRules[3].Translate = policy.NATTranslate{Interface: "eth2"}
		},
		"/policy/nat_rules/3/match/src": func(c *appconfig.Config) { c.Policy.NATRules[3].Match.Src = "admins" },
		"/policy/nat_rules/3/match/dst": func(c *appconfig.Config) {
			obj(c.Policy, "bad", "2001:db8:64::/80")
			c.Policy.NATRules[3].Match.Dst = "bad"
		},
		"/policy/nat_rules/3/match/from_zone": func(c *appconfig.Config) { c.Policy.NATRules[3].Match.FromZone = "wan" },
		// The pool holds the appliance's own address.
		"/policy/nat_rules/3/translate/pool": func(c *appconfig.Config) {
			obj(c.Policy, "own", "192.0.2.1/32")
			c.Policy.NATRules[3].Translate.Pool = "own"
		},
		"/policy/nat_rules/3/type": func(c *appconfig.Config) { c.Security.FirewallEngine = appconfig.FirewallEngineV2 },
		"/policy/nat_rules/4": func(c *appconfig.Config) {
			r := c.Policy.NATRules[3]
			r.ID, r.Name = "n5", "second"
			c.Policy.NATRules = append(c.Policy.NATRules, r)
		},
	}
	for want, mutate := range cases {
		cfg := nat64Config()
		mutate(cfg)
		_, probs := Compile(cfg, fwPorts)
		var got []string
		for _, p := range probs.Errors() {
			got = append(got, p.Path+" "+p.Code)
		}
		if len(got) != 1 || got[0] != want+" dataplane.unsupported" {
			t.Errorf("want %s, got %v", want, got)
		}
	}
}

func TestNAT64Reconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	cfg := nat64Config()
	if err := r.Apply(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	if n := fake.st.NAT.N64; !n.Enabled || len(n.Pool) != 2 || !n.Inside["eth1"] || !n.Outside["eth2"] {
		t.Fatalf("applied: %+v", n)
	}
	if ops, err := r.Resync(t.Context()); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	// Removing the rule removes nat64's objects, interfaces first.
	cfg.Policy.NATRules[3].Enabled = false
	if err := r.Apply(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	if n := fake.st.NAT.N64; n.used() {
		t.Fatalf("left behind: %+v", n)
	}
}
