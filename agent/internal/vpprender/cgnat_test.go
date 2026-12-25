package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// cgnatConfig is fwConfig with subscribers 100.64.0.0/22 in the lan zone (eth1) mapped onto
// 198.51.100.0/26 by the wan zone (eth2): 16 subscribers per address, 4032 ports each.
func cgnatConfig() *appconfig.Config {
	cfg := fwConfig()
	pol := cfg.Policy
	cfg.Network.StaticRoutes = append(cfg.Network.StaticRoutes, appconfig.StaticRoute{Prefix: "100.64.0.0/22", NextHop: "10.0.1.254"})
	pol.AddressObjects = append(pol.AddressObjects,
		policy.AddressObject{Name: "subscribers", Type: policy.AddressPrefix, Values: []string{"100.64.0.0/22"}},
		policy.AddressObject{Name: "cgn-pool", Type: policy.AddressPrefix, Values: []string{"198.51.100.0/26"}})
	pol.NATRules = []policy.NATRule{{ID: "c1", Name: "cgnat", Enabled: true, Type: policy.NATCGNAT,
		Match:     policy.NATMatch{FromZone: "lan", ToZone: "wan", Src: "subscribers"},
		Translate: policy.NATTranslate{Pool: "cgn-pool"}, CGNAT: &policy.CGNATOptions{PortsPerSubscriber: 4032}}}
	return cfg
}

func TestCompileCGNAT(t *testing.T) {
	st, probs := Compile(cgnatConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	d := st.NAT.Det
	if !d.Enabled || fmt.Sprint(sortedKeys(d.Inside)) != "[eth1]" || fmt.Sprint(sortedKeys(d.Outside)) != "[eth2]" ||
		d.Maps[netip.MustParsePrefix("100.64.0.0/22")] != netip.MustParsePrefix("198.51.100.0/26") || d.Timeouts.UDP == 0 {
		t.Fatalf("det44: %+v", d)
	}
	// nat44-ed stays off: CGNAT alone needs no nat44-ed.
	if st.NAT.Enabled || st.NAT.used() {
		t.Fatalf("nat44-ed: %+v", st.NAT)
	}
	// The pool is the appliance's own for the preamble, as nat44-ed pools are.
	found := false
	for _, r := range st.ACLs[TagPrefix+"in:eth2"] {
		found = found || r.Dst == netip.MustParsePrefix("198.51.100.0/26") && r.Action != ACLDeny
	}
	if !found {
		t.Fatalf("wan input ACL does not admit the pool:\n%v", st.ACLs[TagPrefix+"in:eth2"])
	}
}

func TestCGNATRefusals(t *testing.T) {
	cases := map[string]func(*appconfig.Config){
		// det44 and nat44-ed on one interface would translate twice.
		"/policy/nat_rules/1/match/to_zone dataplane.unsupported": func(c *appconfig.Config) {
			c.Policy.NATRules = append(c.Policy.NATRules, policy.NATRule{ID: "s1", Name: "masq", Enabled: true, Type: policy.NATSource,
				Match: policy.NATMatch{FromZone: "dmz", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}})
			c.Policy.NATRules[0], c.Policy.NATRules[1] = c.Policy.NATRules[1], c.Policy.NATRules[0]
		},
		// A pool holding an interface address.
		"/policy/nat_rules/0/translate/pool dataplane.unsupported": func(c *appconfig.Config) {
			c.Policy.AddressObjects[len(c.Policy.AddressObjects)-1].Values = []string{"192.0.2.0/26"}
		},
		// A pool in another zone.
		"/policy/nat_rules/0/translate/pool dataplane.unsupported ": func(c *appconfig.Config) {
			c.Policy.AddressObjects[len(c.Policy.AddressObjects)-1].Values = []string{"10.20.0.64/26"}
		},
		// Two outside interfaces.
		"/policy/nat_rules/0/match/to_zone dataplane.unsupported": func(c *appconfig.Config) {
			c.Policy.NATRules[0].Match.ToZone = "lan"
			c.Policy.NATRules[0].Match.FromZone = "dmz"
			c.Policy.Zones[0].Interfaces = []string{"eth1", "eth2"}
			c.Policy.Zones[2].Interfaces = nil
		},
	}
	for want, mut := range cases {
		cfg := cgnatConfig()
		mut(cfg)
		_, probs := Compile(cfg, fwPorts)
		found := false
		for _, p := range probs {
			found = found || p.Path+" "+p.Code == strings.TrimSpace(want)
		}
		if !found {
			t.Errorf("%s: got %v", want, probs)
		}
	}
}

func TestCGNATReconcile(t *testing.T) {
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
	ops := apply(cgnatConfig())
	var got []string
	for _, op := range ops {
		if op.Kind == OpEnableDet44 || op.Kind == OpDet44Timeouts || op.NAT.Kind != "" {
			got = append(got, op.String())
		}
	}
	if !strings.HasPrefix(strings.Join(got, "\n"), "enable-det44\ndet44-timeouts") || !slices.Contains(got, "add-nat det44-map 100.64.0.0/22 -> 198.51.100.0/26") ||
		!slices.Contains(got, "add-nat det44-inside eth1") || !slices.Contains(got, "add-nat det44-outside eth2") {
		t.Fatalf("ops:\n%s", strings.Join(got, "\n"))
	}
	// A bigger pool replaces the mapping only.
	cfg := cgnatConfig()
	cfg.Policy.AddressObjects[len(cfg.Policy.AddressObjects)-1].Values = []string{"198.51.100.0/25"}
	cfg.Policy.NATRules[0].CGNAT = nil
	got = nil
	for _, op := range apply(cfg) {
		if op.NAT.Kind != "" { // the ACLs change too: the pool is an own address
			got = append(got, op.String())
		}
	}
	if strings.Join(got, ",") != "del-nat det44-map 100.64.0.0/22 -> 198.51.100.0/26,add-nat det44-map 100.64.0.0/22 -> 198.51.100.0/25" {
		t.Fatalf("pool change: %v", got)
	}
	// Removing the rule removes every det44 object; det44 stays enabled.
	cfg.Policy.NATRules = nil
	apply(cfg)
	st, _ := fake.Dump(t.Context())
	if st.NAT.Det.used() || !st.NAT.Det.Enabled {
		t.Fatalf("after removal: %+v", st.NAT.Det)
	}
}

// TestCGNATSessionLimit: a limit below det44's 1000 becomes the subscriber zone's per-source
// limit in gfw v2, which then runs (shadow mode with engine v1), taking the lower of the two.
func TestCGNATSessionLimit(t *testing.T) {
	sub := netip.MustParsePrefix("100.64.0.0/22")
	cfg := cgnatConfig()
	cfg.Policy.NATRules[0].CGNAT.SessionLimit = 200
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	// det44 holds the limit on the mapping (patch 0012, ADR-0144): gfw v2 is not needed for it.
	if st.NAT.Det.Limits[sub] != 200 || st.GfwV2.Mode != 0 {
		t.Fatalf("limits %v, v2 mode %v", st.NAT.Det.Limits, st.GfwV2.Mode)
	}
	// A zone's own per-source limit stays gfw v2's (ADR-0134), independent of the mapping's.
	cfg.Policy.Zones[0].Protection = &policy.ZoneProtection{Flood: &policy.FloodProtection{MaxSessionsPerSource: 50}}
	st, _ = Compile(cfg, fwPorts)
	if lan := st.GfwV2.Zones["eth1"]; st.GfwV2.Flood[lan].MaxPerSource != 50 || st.NAT.Det.Limits[sub] != 200 {
		t.Fatalf("zone limit: %+v, mapping %v", st.GfwV2.Flood, st.NAT.Det.Limits)
	}
	// 1000 is det44's own: no limit object.
	cfg = cgnatConfig()
	cfg.Policy.NATRules[0].CGNAT.SessionLimit = 1000
	if st, _ = Compile(cfg, fwPorts); len(st.NAT.Det.Limits) != 0 {
		t.Fatalf("limit at det44's own: %v", st.NAT.Det.Limits)
	}

	// On the data plane: set after the mapping, changed without touching it, removed before it.
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(limit uint16, cgnat bool) []string {
		t.Helper()
		c := cgnatConfig()
		c.Policy.NATRules[0].CGNAT.SessionLimit = limit
		if !cgnat {
			c = &appconfig.Config{Network: c.Network}
		}
		want, probs := Compile(c, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		var got []string
		for _, op := range Diff(cur, want) {
			if err := fake.Exec(t.Context(), op); err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			if op.NAT.Kind == NATDetMap || op.NAT.Kind == NATDetLimit {
				got = append(got, op.String())
			}
		}
		return got
	}
	if got := strings.Join(apply(100, true), "\n"); got != "add-nat det44-map 100.64.0.0/22 -> 198.51.100.0/26\nadd-nat det44-limit 100.64.0.0/22 100 sessions" {
		t.Fatalf("first apply:\n%s", got)
	}
	if got := strings.Join(apply(300, true), "\n"); got != "del-nat det44-limit 100.64.0.0/22 100 sessions\nadd-nat det44-limit 100.64.0.0/22 300 sessions" {
		t.Fatalf("new limit:\n%s", got)
	}
	if got := strings.Join(apply(0, false), "\n"); got != "del-nat det44-limit 100.64.0.0/22 300 sessions\ndel-nat det44-map 100.64.0.0/22 -> 198.51.100.0/26" {
		t.Fatalf("removed:\n%s", got)
	}
}
