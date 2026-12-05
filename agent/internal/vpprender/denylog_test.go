package vpprender

import (
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestDenyLogCompile checks which ACL entries are logged (ADR-0056 §2): the deny entries of deny
// rules with a log mode, and of the default and intra-zone actions with defaults.log; never
// permit entries or allow rules.
func TestDenyLogCompile(t *testing.T) {
	cfg := fwConfig()
	st, _ := Compile(cfg, fwPorts)
	if st.DenyLog.Enabled || len(st.DenyLog.Points) != 0 {
		t.Fatalf("logging without log modes: %+v", st.DenyLog)
	}

	cfg.Policy.Rules[3].Log = policy.LogStart // "no dns from dmz" (deny)
	cfg.Policy.Rules[4].Log = policy.LogBoth  // allow: never in the deny log
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if !st.DenyLog.Enabled {
		t.Fatal("deny log not enabled")
	}
	for k, p := range st.DenyLog.Points {
		origins, entries := st.ACLOrigins[p.ACL], st.ACLs[p.ACL]
		for _, e := range p.Entries {
			if origins[e] != "4" || entries[e].Action != ACLDeny {
				t.Fatalf("%v: entry %d is %s %v", k, e, origins[e], entries[e].Action)
			}
		}
	}
	// The rule is from dmz: input of dmz interfaces, output of the others.
	if p, ok := st.DenyLog.Points[AppPolicyKey{Interface: "eth1.20", Output: false}]; !ok || len(p.Entries) == 0 {
		t.Fatalf("dmz input not logged: %+v", st.DenyLog.Points)
	}

	cfg.Policy.Defaults.Log = policy.LogStart
	st, _ = Compile(cfg, fwPorts)
	defaults := 0
	for _, p := range st.DenyLog.Points {
		for _, e := range p.Entries {
			o := st.ACLOrigins[p.ACL][e]
			if o == OriginDefault {
				defaults++
			}
			if st.ACLs[p.ACL][e].Action != ACLDeny {
				t.Fatalf("permit entry %d (%s) logged", e, o)
			}
		}
	}
	if defaults == 0 {
		t.Fatal("default deny not logged with defaults.log")
	}
}

// TestDenyLogReconcile applies deny logging to the fake data plane, converges, removes it before
// the ACLs it refers to, and is lowered away without the gfw plugin.
func TestDenyLogReconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerDenyLog(want, cur.NoGFW)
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
	cfg.Policy.Rules[3].Log = policy.LogStart
	ops := apply(cfg)
	if !slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpDenyLogOn && o.On }) ||
		!slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpSetDenyLog }) {
		t.Fatalf("deny log not programmed:\n%s", plan(ops))
	}
	// Removing the policy removes the deny log before the ACLs (the fake refuses otherwise).
	cfg.Policy = nil
	apply(cfg)
	st, _ := fake.Dump(t.Context())
	if st.DenyLog.Enabled || len(st.DenyLog.Points) != 0 {
		t.Fatalf("deny log left: %+v", st.DenyLog)
	}
	// Without gfw: nothing programmed, the firewall still is.
	fake.Mutate(func(s *State) { s.NoGFW = true })
	cfg = fwConfig()
	cfg.Policy.Rules[3].Log = policy.LogStart
	for _, op := range apply(cfg) {
		if op.Kind == OpSetDenyLog || op.Kind == OpDenyLogOn {
			t.Fatalf("deny log programmed without gfw: %s", op)
		}
	}
}

func TestDeniedRule(t *testing.T) {
	r := New(Options{})
	st, _ := Compile(fwConfig(), fwPorts)
	r.origins.Store(newAppliedRules(fwConfig(), st))
	index := func(tag string) (uint32, bool) {
		if tag == "gc:in:eth1.20" {
			return 7, true
		}
		return 0, false
	}
	origins := st.ACLOrigins["gc:in:eth1.20"]
	last := uint32(len(origins) - 1)
	if got := r.DeniedRule(7, last, index); got != origins[last] || got == "" {
		t.Fatalf("DeniedRule = %q, want %q", got, origins[last])
	}
	if got := r.DeniedRule(7, last+1, index); got != "" {
		t.Fatalf("out of range entry = %q", got)
	}
	if got := r.DeniedRule(8, 0, index); got != "" {
		t.Fatalf("unknown acl = %q", got)
	}
}
