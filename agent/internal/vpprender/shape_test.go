package vpprender

import (
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestShapers: network.shapers compile to one shaper per shaped direction, a rule's priority to
// a QoS class with the shaper tin (ADR-0059), and the fake reconciles them in place and away.
func TestShapers(t *testing.T) {
	cfg := fwConfig()
	cfg.Policy.Rules[0].Priority = policy.PriorityBulk
	_, probs := Compile(cfg, fwPorts)
	if !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.priority_unshaped" }) {
		t.Fatalf("no priority_unshaped warning: %v", probs)
	}
	oh := uint16(18)
	cfg.Network.Shapers = []appconfig.Shaper{
		{Interface: "eth2", UploadKbps: 90000, DownloadKbps: 450000},
		{Interface: "eth1.20", UploadKbps: 1000, OverheadBytes: &oh},
	}
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() || slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.priority_unshaped" }) {
		t.Fatal(probs)
	}
	want := map[ShaperKey]Shaper{
		{Interface: "eth2"}:                 {Kbps: 90000, Overhead: 38},
		{Interface: "eth2", Download: true}: {Kbps: 450000, Overhead: 38},
		{Interface: "eth1.20"}:              {Kbps: 1000, Overhead: 18},
	}
	if len(st.Shapers) != len(want) {
		t.Fatalf("shapers: %v", st.Shapers)
	}
	for k, v := range want {
		if st.Shapers[k] != v {
			t.Fatalf("%s: %+v, want %+v", k, st.Shapers[k], v)
		}
	}
	var prio *QoSClass
	for _, c := range st.QoS.Classes {
		if c.Priority != NoPriority {
			prio = &c
		}
	}
	if prio == nil || prio.Priority != 3 || prio.DSCP != NoDSCP || prio.UpKbps != 0 || prio.Name != "priority bulk" {
		t.Fatalf("priority class: %+v", st.QoS.Classes)
	}

	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerShapers(want, cur.NoShape)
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
		n := 0
		for _, o := range ops {
			if o.Kind == k {
				n++
			}
		}
		return n
	}
	if ops := apply(cfg); count(ops, OpSetShaper) != 3 {
		t.Fatalf("shapers:\n%s", plan(ops))
	}
	// A rate change is one set in place; dropping the download is one delete.
	cfg.Network.Shapers[0].UploadKbps, cfg.Network.Shapers[0].DownloadKbps = 95000, 0
	if ops := apply(cfg); len(ops) != 2 || count(ops, OpSetShaper) != 1 || count(ops, OpDelShaper) != 1 {
		t.Fatalf("change:\n%s", plan(ops))
	}
	// The VLAN goes away with its shaper first (the fake refuses to delete a shaped interface).
	cfg.Network.VLANs = nil
	cfg.Network.Shapers = cfg.Network.Shapers[:1]
	cfg.Policy.Zones[1].Interfaces = nil
	cfg.Policy.Rules = slices.DeleteFunc(cfg.Policy.Rules, func(r policy.Rule) bool { return r.ID == "2" || r.ID == "3" })
	cfg.Policy.AddressObjects = cfg.Policy.AddressObjects[1:]
	if ops := apply(cfg); count(ops, OpDelShaper) != 1 {
		t.Fatalf("vlan removal:\n%s", plan(ops))
	}
	// Without gshape: everything else is programmed, the shapers are not.
	fake.Mutate(func(s *State) { s.NoShape = true; s.Shapers = map[ShaperKey]Shaper{} })
	if ops := apply(cfg); count(ops, OpSetShaper) != 0 {
		t.Fatalf("shaper without gshape:\n%s", plan(ops))
	}
}
