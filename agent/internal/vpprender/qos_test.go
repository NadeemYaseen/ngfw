package vpprender

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func u8p(v uint8) *uint8 { return &v }

// TestQoSCompile checks the classes and maps of ADR-0057 §5: a class per profile and DSCP (per
// rule for per-rule profiles), the permit entries of limited rules mapped on the interface ACLs
// of DPI interfaces, and points where a map exists.
func TestQoSCompile(t *testing.T) {
	cfg := fwConfig()
	st, _ := Compile(cfg, fwPorts)
	if st.QoS.used() || len(st.QoS.ACLs) != 0 {
		t.Fatalf("QoS without limits: %+v", st.QoS)
	}

	cfg.Policy.BandwidthProfiles = []policy.BandwidthProfile{
		{Name: "guest", DownloadKbps: 5000, UploadKbps: 1000, Per: policy.BandwidthPerUser},
		{Name: "web", DownloadKbps: 20000},
	}
	cfg.Policy.Rules[0].BandwidthProfile = "guest" // lan out
	cfg.Policy.Rules[2].BandwidthProfile = "guest" // admin ssh: shares the per-user class
	cfg.Policy.Rules[1].BandwidthProfile = "web"   // publish web: per rule
	cfg.Policy.Rules[4].BandwidthProfile = "web"   // dmz updates: its own per-rule class
	cfg.Policy.Rules[4].DSCP = u8p(46)
	logins := map[netip.Addr]string{netip.MustParseAddr("10.0.1.15"): "Alice", netip.MustParseAddr("10.0.1.16"): "bob", netip.MustParseAddr("10.0.1.17"): "alice"}
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{Logins: func() map[netip.Addr]string { return logins }})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if len(st.QoS.Classes) != 3 {
		t.Fatalf("classes: %+v", st.QoS.Classes)
	}
	byRule := map[string]uint16{}
	for i, rules := range st.QoS.Rules {
		for _, r := range rules {
			byRule[r] = i
		}
	}
	if byRule["1"] != byRule["3"] || byRule["2"] == byRule["5"] {
		t.Fatalf("class sharing: %v", byRule)
	}
	if c := st.QoS.Classes[byRule["5"]]; c.DSCP != 46 || c.DownKbps != 20000 || c.UpKbps != 0 || c.Per != QoSPerRule {
		t.Fatalf("dmz updates class: %+v", c)
	}
	if c := st.QoS.Classes[byRule["1"]]; c.Per != QoSPerUser || c.DSCP != NoDSCP {
		t.Fatalf("guest class: %+v", c)
	}
	// Every mapped entry belongs to a limited rule and is a permit; points name mapped ACLs.
	for tag, classes := range st.QoS.ACLs {
		for e, c := range classes {
			if c == QoSNone {
				continue
			}
			o := st.ACLOrigins[tag][e]
			if byRule[o] != c || st.ACLs[tag][e].Action == ACLDeny {
				t.Fatalf("%s[%d] (%s) class %d", tag, e, o, c)
			}
		}
	}
	if p, ok := st.QoS.Points[AppPolicyKey{Interface: "eth1", Output: false}]; !ok || p != inTag("eth1") {
		t.Fatalf("lan input point: %+v", st.QoS.Points)
	}
	for k, tag := range st.QoS.Points {
		if _, ok := st.QoS.ACLs[tag]; !ok {
			t.Fatalf("point %v without a map", k)
		}
	}
	// Users numbered by name, case-insensitively.
	a, b, c := st.QoS.Users[netip.MustParseAddr("10.0.1.15")], st.QoS.Users[netip.MustParseAddr("10.0.1.16")], st.QoS.Users[netip.MustParseAddr("10.0.1.17")]
	if len(st.QoS.Users) != 3 || a != c || a == b {
		t.Fatalf("users: %v", st.QoS.Users)
	}

	// Without DPI: warnings, nothing programmed.
	cfg.Security.DPI.Disabled = true
	st, probs = Compile(cfg, fwPorts)
	if st.QoS.used() || !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.not_enforced" }) {
		t.Fatalf("without DPI: %+v %v", st.QoS, probs)
	}
}

// TestQoSAppRule maps the segment of an app rule with a profile (the class after the app walk).
func TestQoSAppRule(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.AppObjects = []policy.AppObject{{Name: "video", Apps: []string{"YouTube"}}}
	cfg.Policy.BandwidthProfiles = []policy.BandwidthProfile{{Name: "video", DownloadKbps: 2000}}
	video := policy.Rule{ID: "v", Name: "slow video", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"video"},
		Action: policy.ActionAllow, BandwidthProfile: "video"}
	cfg.Policy.Rules = append([]policy.Rule{video}, cfg.Policy.Rules...)
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	segMapped := false
	for tag, classes := range st.QoS.ACLs {
		if _, seg := st.SegmentOrigins[tag]; seg && slices.ContainsFunc(classes, func(c uint16) bool { return c != QoSNone }) {
			segMapped = true
			for e, c := range classes {
				// The rule's entries carry its class, except its deny of out-of-state TCP.
				if (c != QoSNone) != (st.SegmentOrigins[tag][e] == "v" && st.ACLs[tag][e].Action != ACLDeny) {
					t.Fatalf("%s[%d] origin %s class %d", tag, e, st.SegmentOrigins[tag][e], c)
				}
			}
		}
	}
	if !segMapped {
		t.Fatalf("app segment not mapped: %v", st.QoS.ACLs)
	}
	// The rule's pending entries in the interface ACLs carry no class: every flow that might be
	// video matches them until gdpi decides, and would be charged to the video budget. The
	// interfaces keep a point all the same: gdpi applies QoS only through it.
	if len(st.QoS.Points) == 0 {
		t.Fatal("no QoS point: the app segment's class would never apply")
	}
	for key, tag := range st.QoS.Points {
		for e, c := range st.QoS.ACLs[tag] {
			if c != QoSNone && st.ACLOrigins[tag][e] == "v" {
				t.Fatalf("%v: pending entry %d of the app rule has class %d", key, e, c)
			}
		}
	}
}

// TestQoSReconcile applies QoS to the fake data plane, converges, and removes it with the
// policy (maps before their ACLs, which the fake refuses otherwise), and lowers it without
// gdpi QoS.
func TestQoSReconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := CompileWith(cfg, fwPorts, CompileOptions{Logins: func() map[netip.Addr]string {
			return map[netip.Addr]string{netip.MustParseAddr("10.0.1.15"): "alice"}
		}})
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerQoS(want, cur.NoDPI || cur.NoQoS)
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
	cfg := fwConfig()
	cfg.Policy.BandwidthProfiles = []policy.BandwidthProfile{{Name: "guest", DownloadKbps: 5000, Per: policy.BandwidthPerUser}}
	cfg.Policy.Rules[0].BandwidthProfile = "guest"
	ops := apply(cfg)
	for _, k := range []OpKind{OpSetQoSClass, OpSetQoSACL, OpSetQoSPoint, OpSetQoSUsers} {
		if !slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == k }) {
			t.Fatalf("no %s:\n%s", k, plan(ops))
		}
	}
	// A change of rate changes the class in place.
	cfg.Policy.BandwidthProfiles[0].DownloadKbps = 8000
	ops = apply(cfg)
	if len(ops) != 1 || ops[0].Kind != OpSetQoSClass {
		t.Fatalf("rate change:\n%s", plan(ops))
	}
	cfg.Policy = nil
	apply(cfg)
	if st, _ := fake.Dump(t.Context()); st.QoS.used() || len(st.QoS.ACLs) != 0 || len(st.QoS.Points) != 0 {
		t.Fatalf("QoS left: %+v", st.QoS)
	}
	// Without gdpi QoS: the firewall is programmed, the limits are not.
	fake.Mutate(func(s *State) { s.NoQoS = true })
	cfg = fwConfig()
	cfg.Policy.Rules[0].RateLimitKbps = 1000
	for _, op := range apply(cfg) {
		if op.Kind == OpSetQoSClass || op.Kind == OpSetQoSACL || op.Kind == OpSetQoSPoint {
			t.Fatalf("QoS programmed without gdpi QoS: %s", op)
		}
	}
}

// Only per-user limits warn about IPv6 (ADR-0098 §2), and only when a zone of the rule has IPv6.
func TestQoSIPv6Warnings(t *testing.T) {
	cfg := &appconfig.Config{Policy: &policy.Policy{
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "dmz", Interfaces: []string{"eth3"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "a", Name: "per user", From: []string{"lan"}, To: []string{"wan"}},
			{ID: "b", Name: "per client", From: []string{"lan"}, To: []string{"wan"}},
			{ID: "c", Name: "per user, v4 only", From: []string{"dmz"}, To: []string{"dmz"}},
		}}}
	st := &State{Interfaces: map[string]Interface{
		"eth1": {Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("2001:db8::1/64")}},
		"eth3": {Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.1/24"), netip.MustParsePrefix("fe80::1/64")}},
	}}
	byKey := map[string]QoSClass{"u": {Per: QoSPerUser}, "c": {Per: QoSPerClient}}
	ruleKey := map[string]string{"a": "u", "b": "c", "c": "u"}
	probs := qosIPv6Warnings(cfg, st, []int{0, 1, 2}, byKey, ruleKey)
	if len(probs) != 1 || probs[0].Path != "/policy/rules/0" || !strings.Contains(probs[0].Message, "per address") {
		t.Fatalf("warnings = %+v", probs)
	}
}
