package vpprender

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func v2Config() *appconfig.Config {
	cfg := fwConfig()
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2Shadow
	return cfg
}

// TestGfwV2Compile checks the zone pairs (ADR-0130 §2): one per ordered pair of zones with
// interfaces; rules from the source to the destination zone, in policy order, after the
// preamble; the intra-zone action inside a zone and the inter-zone default across zones.
func TestGfwV2Compile(t *testing.T) {
	st, probs := Compile(fwConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if st.GfwV2.Mode != GfwV2Off || len(st.GfwV2.Pairs) != 0 {
		t.Fatalf("v1 compiled gfw v2: %v", st.GfwV2)
	}
	st, probs = Compile(v2Config(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	g := st.GfwV2
	if g.Mode != GfwV2Shadow || !slices.Equal(g.ZoneNames, []string{"lan", "dmz", "wan"}) {
		t.Fatalf("mode %d zones %v", g.Mode, g.ZoneNames)
	}
	if g.Zones["eth1"] != 0 || g.Zones["eth1.20"] != 1 || g.Zones["eth2"] != 2 {
		t.Fatalf("interface zones %v", g.Zones)
	}
	if len(g.Pairs) != 9 {
		t.Fatalf("%d pairs, want 9", len(g.Pairs))
	}
	rulesOf := func(src, dst uint8) []string {
		p := g.Pairs[GfwV2PairKey{src, dst}]
		var ids []string
		for _, o := range st.ACLOrigins[p.ACL] {
			if o != OriginPreamble && o != OriginProtection && (len(ids) == 0 || ids[len(ids)-1] != o) {
				ids = append(ids, o)
			}
		}
		return ids
	}
	for _, c := range []struct {
		src, dst uint8
		rules    []string
		allow    bool
	}{
		{0, 2, []string{"1"}, false},      // lan > wan
		{2, 1, []string{"2"}, false},      // wan > dmz
		{0, 1, []string{"3"}, false},      // lan > dmz
		{1, 2, []string{"4", "5"}, false}, // dmz > wan: the deny first, as in the policy
		{1, 0, []string{"4"}, false},      // dmz > lan: "to any"
		{2, 0, nil, false},                // wan > lan: rule 6 is disabled
		{0, 0, nil, true},                 // inside a zone: the intra-zone default (allow)
	} {
		if got := rulesOf(c.src, c.dst); !slices.Equal(got, c.rules) {
			t.Errorf("pair %d>%d rules %v, want %v", c.src, c.dst, got, c.rules)
		}
		if p := g.Pairs[GfwV2PairKey{c.src, c.dst}]; p.DefaultAllow != c.allow {
			t.Errorf("pair %d>%d default allow %t", c.src, c.dst, p.DefaultAllow)
		}
	}
	// Allows are permits (judged once per connection), never reflect entries with TCP flags.
	for _, p := range g.Pairs {
		for _, e := range st.ACLs[p.ACL] {
			if e.Action == ACLReflect || e.TCPFlagsMask != 0 {
				t.Fatalf("%s: %+v", p.ACL, e)
			}
		}
	}
	// Timeouts: UDP and ICMP share SFDP's established timeout (the longer).
	if g.Timeouts != [3]uint32{policy.DefaultUDP, policy.DefaultTCPEstablished, policy.DefaultTCPClosing} {
		t.Fatalf("timeouts %v", g.Timeouts)
	}
	cfg := v2Config()
	cfg.Policy.Defaults.SessionTimeouts = &policy.SessionTimeouts{ICMP: 300, TCPClosing: 30}
	st, _ = Compile(cfg, fwPorts)
	if st.GfwV2.Timeouts != [3]uint32{300, policy.DefaultTCPEstablished, 30} {
		t.Fatalf("timeouts %v", st.GfwV2.Timeouts)
	}
}

// TestGfwV2ZoneTables refuses a zone over two routing tables: SFDP keys sessions by one
// routing context per zone (ADR-0130 §1).
func TestGfwV2ZoneTables(t *testing.T) {
	cfg := v2Config()
	cfg.Network.VRFs = []appconfig.VRF{{Name: "blue", TableID: 10}}
	cfg.Network.VLANs[0].VRF = "blue"
	cfg.Policy.Zones[1].Interfaces = nil
	cfg.Policy.Zones[0].Interfaces = []string{"eth1", "eth1.20"}
	_, probs := Compile(cfg, fwPorts)
	if !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.v2_zone_tables" }) {
		t.Fatalf("no v2_zone_tables problem: %v", probs)
	}
}

func TestGfwV2Reconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerGfwV2(want, cur.NoGfwV2)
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
	count := func(ops []Op, k OpKind) int {
		return len(slices.DeleteFunc(slices.Clone(ops), func(o Op) bool { return o.Kind != k }))
	}
	cfg := v2Config()
	ops := apply(cfg)
	if count(ops, OpSetGfwV2) != 1 || count(ops, OpSetV2Zone) != 3 || count(ops, OpSetV2Pair) != 9 {
		t.Fatalf("not programmed:\n%s", plan(ops))
	}
	// A rule change replaces its ACLs and sets their pairs again (gfw judges live sessions
	// again), and only those.
	cfg.Policy.Rules[2].Services = []string{"https"} // admin ssh, lan > dmz
	ops = apply(cfg)
	if count(ops, OpSetV2Pair) != 1 || count(ops, OpDelV2Pair) != 0 {
		t.Fatalf("rule change:\n%s", plan(ops))
	}
	// Flood protection (ADR-0134) on wan, with engine v1: v2 runs in shadow mode for it.
	cfg.Security.FirewallEngine = ""
	cfg.Policy.Zones[2].Protection = &policy.ZoneProtection{Flood: &policy.FloodProtection{
		SYN: &policy.FloodThreshold{Alarm: 500, Activate: 1000, Maximum: 2000}, UDP: &policy.FloodThreshold{Maximum: 5000}, MaxSessionsPerSource: 300}}
	ops = apply(cfg)
	if count(ops, OpSetV2Flood) != 1 {
		t.Fatalf("flood not set:\n%s", plan(ops))
	}
	st, _ := fake.Dump(t.Context())
	if want := (GfwV2Flood{Alarm: [3]uint32{500}, Activate: [3]uint32{1000, 5000}, Maximum: [3]uint32{2000, 5000}, MaxPerSource: 300}); st.GfwV2.Mode != GfwV2Shadow || st.GfwV2.Flood[2] != want {
		t.Fatalf("flood: mode %d %+v, want %+v", st.GfwV2.Mode, st.GfwV2.Flood, want)
	}
	cfg.Policy.Zones[2].Protection = nil
	ops = apply(cfg)
	if count(ops, OpSetV2Flood) != 1 {
		t.Fatalf("flood not cleared:\n%s", plan(ops))
	}
	// Back to v1: pairs, zones and mode go before their ACLs (the fake refuses otherwise).
	cfg.Security.FirewallEngine = ""
	apply(cfg)
	st, _ = fake.Dump(t.Context())
	if st.GfwV2.Mode != GfwV2Off || len(st.GfwV2.Zones) != 0 || len(st.GfwV2.Pairs) != 0 {
		t.Fatalf("gfw v2 left: %v", st.GfwV2)
	}
	// Without gfw v2 in VPP: nothing programmed, v1 still is.
	fake.Mutate(func(s *State) { s.NoGfwV2 = true })
	for _, op := range apply(v2Config()) {
		switch op.Kind {
		case OpSetGfwV2, OpSetV2Zone, OpSetV2Pair:
			t.Fatalf("gfw v2 programmed without v2: %s", op)
		}
	}
}

// v2Judge is gfw-policy's verdict for a connection's first packet: the pair's ACL, first match,
// else the pair's default (ADR-0130 §2).
func v2Judge(st *State, src, dst string, p pkt) (allow bool, origin string) {
	idx := map[string]uint8{}
	for i, z := range st.GfwV2.ZoneNames {
		idx[z] = uint8(i)
	}
	pair := st.GfwV2.Pairs[GfwV2PairKey{idx[src], idx[dst]}]
	for k, r := range st.ACLs[pair.ACL] {
		if match(r, p) {
			return r.Action != ACLDeny, st.ACLOrigins[pair.ACL][k]
		}
	}
	return pair.DefaultAllow, OriginDefault
}

// TestGfwV2PortForwards judges a port forward as the connection it becomes. gfw sees the packet
// before nat44-ed, with the public destination: a receive address in the zone of the interface
// that owns it. Stage 1 decides forwards after the translation (the inside interface's output
// ACL, or the hairpin entries); without forward entries ahead of the preamble, which admits
// anything to the appliance, v2 allowed every port forward (lab, 2026-12-25).
func TestGfwV2PortForwards(t *testing.T) {
	cfg := natConfig()
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2Shadow
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	pub, ext := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.7")
	lanHost := netip.MustParseAddr("10.0.1.50")
	for _, c := range []struct {
		name   string
		src    string
		p      pkt
		allow  bool
		origin string
	}{
		{"forward a rule allows (443 to web)", "wan", pkt{ext, pub, protoTCP, 40000, 443}, true, "2"},
		{"forward to another port a rule allows (8443 to web:443)", "wan", pkt{ext, pub, protoTCP, 40000, 8443}, true, "2"},
		{"forward no rule allows (80 to web)", "wan", pkt{ext, pub, protoTCP, 40000, 80}, false, OriginDefault},
		{"hairpin from the LAN, no lan>dmz rule", "lan", pkt{lanHost, pub, protoTCP, 40000, 443}, false, OriginDefault},
		{"the appliance itself, not forwarded", "wan", pkt{ext, pub, protoTCP, 40000, 22}, true, OriginPreamble},
	} {
		allow, origin := v2Judge(st, c.src, "wan", c.p)
		if allow != c.allow || origin != c.origin {
			t.Errorf("%s: allow %t origin %s, want %t %s", c.name, allow, origin, c.allow, c.origin)
		}
	}
	for _, p := range st.GfwV2.Pairs {
		for _, e := range st.ACLs[p.ACL] {
			if e.Action == ACLReflect || e.TCPFlagsMask != 0 {
				t.Fatalf("%s: %+v", p.ACL, e)
			}
		}
	}
}

// Engine v2 (FW-10, ADR-0139): v2 enforces, NAT outside interfaces are judged after NAT, and
// stage 1 leaves the zoned interfaces once VPP is known to have v2; without v2 they keep it.
func TestGfwV2Enforce(t *testing.T) {
	cfg := natConfig()
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2
	want, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if want.GfwV2.Mode != GfwV2Enforce {
		t.Fatalf("mode %d", want.GfwV2.Mode)
	}
	if len(want.GfwV2.AfterNAT) == 0 {
		t.Fatalf("no interface judged after NAT (outputs %v, inside %v)", want.NAT.Outputs, want.NAT.Inside)
	}
	for n := range want.GfwV2.AfterNAT {
		if !want.NAT.Outputs[n] || want.NAT.Inside[n] {
			t.Errorf("%s judged after NAT but not only NAT outside", n)
		}
	}
	fallback := want.Clone()
	if lowerGfwV2(fallback, true) != true {
		t.Fatal("not lowered without v2")
	}
	for n := range want.GfwV2.Zones {
		if fallback.Interfaces[n].InACL == "" || len(fallback.ACLs[fallback.Interfaces[n].InACL]) == 0 {
			t.Errorf("%s: no stage-1 ACL without v2", n)
		}
	}
	lowerGfwV2(want, false)
	for n := range want.GfwV2.Zones {
		i := want.Interfaces[n]
		if i.InACL != "" || i.OutACL != "" {
			t.Errorf("%s: stage 1 kept under v2: in %q out %q", n, i.InACL, i.OutACL)
		}
	}
	for _, p := range want.GfwV2.Pairs {
		if p.ACL != "" && len(want.ACLs[p.ACL]) == 0 {
			t.Errorf("pair ACL %s missing", p.ACL)
		}
	}
}

// TestGfwV2CutOverKeepsInspection switches a running configuration with per-rule inspection
// from v1 to v2 and back. gdpi matches flows against the interfaces' stage-1 ACLs in lookup
// contexts of its own (IPS profiles, ADR-0038; QoS, ADR-0057; deny logging, ADR-0056), and the
// ACL plugin refuses to delete an ACL a lookup context uses: the lab's first switch to v2
// failed with "del-acl gc:in:lan: ACL in use by a lookup context" (2026-12-25). Under v2 those
// ACLs stay, unbound; the relay guard has a tag of its own.
func TestGfwV2CutOverKeepsInspection(t *testing.T) {
	ctx := t.Context()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	cfg := idsConfig("ids")
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := fake.Dump(ctx)
	if len(before.IPSPolicy) == 0 {
		t.Fatal("no IPS policy under v1")
	}
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatalf("v1 to v2: %v", err)
	}
	st, _ := fake.Dump(ctx)
	if st.GfwV2.Mode != GfwV2Enforce {
		t.Fatalf("mode %d", st.GfwV2.Mode)
	}
	for n := range st.GfwV2.Zones {
		if i := st.Interfaces[n]; i.InACL == inTag(n) || i.OutACL != "" {
			t.Errorf("%s: stage 1 still bound under v2: in %q out %q", n, i.InACL, i.OutACL)
		}
	}
	for k, p := range before.IPSPolicy {
		if got, ok := st.IPSPolicy[k]; !ok || !slices.Equal(st.ACLs[got.ACL], before.ACLs[p.ACL]) {
			t.Errorf("%v: IPS policy lost or changed under v2", k)
		}
	}
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV1
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatalf("v2 to v1: %v", err)
	}
	st, _ = fake.Dump(ctx)
	for n := range before.Interfaces {
		if st.Interfaces[n].InACL != before.Interfaces[n].InACL || st.Interfaces[n].OutACL != before.Interfaces[n].OutACL {
			t.Errorf("%s: bindings not restored", n)
		}
	}
}

// TestGfwV2DenyLogAndRules: while v2 enforces, its zone pairs carry the deny log's rules
// (ADR-0056: logged deny rules, the defaults when defaults.log is set), flows are attributed
// to rules by their zone pair, and a deny by a pair's default is named by its zones (FW-09).
func TestGfwV2DenyLogAndRules(t *testing.T) {
	cfg := fwConfig()
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2
	cfg.Policy.Rules[3].Log = policy.LogStart // "no dns from dmz" (deny)
	cfg.Policy.Defaults.Log = policy.LogStart
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	g := st.GfwV2
	dmzWan := g.Pairs[GfwV2PairKey{1, 2}] // zones lan 0, dmz 1, wan 2
	if len(dmzWan.Logged) == 0 || !dmzWan.LogDefault {
		t.Fatalf("dmz>wan: %+v", dmzWan)
	}
	for _, e := range dmzWan.Logged {
		if o := st.ACLOrigins[dmzWan.ACL][e]; o != "4" || st.ACLs[dmzWan.ACL][e].Action != ACLDeny {
			t.Errorf("logged entry %d: origin %q action %v", e, o, st.ACLs[dmzWan.ACL][e].Action)
		}
	}
	if lan := g.Pairs[GfwV2PairKey{0, 0}]; lan.LogDefault { // intra-zone default allows
		t.Errorf("lan>lan logs its default: %+v", lan)
	}
	cfg.Policy.Defaults.Log = ""
	if st2, _ := Compile(cfg, fwPorts); st2.GfwV2.Pairs[GfwV2PairKey{1, 2}].LogDefault {
		t.Error("default logged without defaults.log")
	}
	cfg.Policy.Defaults.Log = policy.LogStart

	r := New(Options{})
	r.origins.Store(newAppliedRules(cfg, st))
	a := netip.MustParseAddr
	for _, c := range []struct {
		in, out  string
		proto    uint8
		src, dst string
		dport    uint16
		want     string
	}{
		{"eth1", "eth2", 6, "10.0.1.5", "8.8.8.8", 443, "1"},          // lan out
		{"eth1.20", "eth2", 17, "10.20.0.10", "1.1.1.1", 53, "4"},     // no dns from dmz
		{"eth1.20", "eth2", 6, "10.20.0.10", "203.0.113.9", 443, "5"}, // dmz updates
		{"eth1", "eth1.20", 6, "10.0.1.50", "10.20.0.10", 22, ""},     // not an admin: default
		{"eth1", "", 6, "10.0.1.5", "8.8.8.8", 443, ""},               // egress unknown
	} {
		if got := r.MatchRule(c.in, c.out, c.proto, a(c.src), a(c.dst), 40000, c.dport); got != c.want {
			t.Errorf("%s>%s %s -> %s:%d = %q, want %q", c.in, c.out, c.src, c.dst, c.dport, got, c.want)
		}
	}
	index := func(tag string) (uint32, bool) { return 9, tag == dmzWan.ACL }
	if got := r.DeniedRule(9, dmzWan.Logged[0], index); got != "4" {
		t.Errorf("deny by the rule's entry: %q", got)
	}
	if got := r.DeniedRule(9, ^uint32(0), index); got != OriginDefault {
		t.Errorf("deny by the pair's default: %q", got)
	}
}
