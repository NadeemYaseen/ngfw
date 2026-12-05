package vpprender

import (
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestCapture: a rule's capture profile becomes a field of its QoS class, the profiles are
// numbered by name, capture is on while a class captures (ADR-0060), and the fake reconciles
// it on and off.
func TestCapture(t *testing.T) {
	cfg := fwConfig()
	cfg.Security.CaptureProfiles = []appconfig.CaptureProfile{
		{Name: "zz-alerts", OnAlertOnly: true, Snaplen: 256},
		{Name: "all"},
	}
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() || st.Capture.Enabled || len(st.Capture.Profiles) != 0 {
		t.Fatalf("no rule captures: %+v %v", st.Capture, probs)
	}
	cfg.Policy.Rules[0].CaptureProfile = "zz-alerts"
	cfg.Policy.Rules[1].CaptureProfile = "all"
	cfg.Policy.Rules[1].BandwidthProfile = ""
	deny := policy.Rule{ID: "d", Name: "deny capture", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionDeny, CaptureProfile: "all"}
	cfg.Policy.Rules = append(cfg.Policy.Rules, deny)
	st, probs = Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.not_enforced" }) {
		t.Fatalf("a deny rule's capture profile is not flagged: %v", probs)
	}
	want := map[uint8]CaptureProfile{0: {Snaplen: 1600}, 1: {Snaplen: 256, OnAlert: true}}
	if !st.Capture.Enabled || st.Capture.RingMB != DefaultCaptureRingMB || len(st.Capture.Profiles) != 2 ||
		st.Capture.Profiles[0] != want[0] || st.Capture.Profiles[1] != want[1] {
		t.Fatalf("capture %+v", st.Capture)
	}
	caps := map[uint8]bool{}
	for _, c := range st.QoS.Classes {
		if c.Capture != NoCapture {
			caps[c.Capture] = true
			if c.UpKbps != 0 || c.DownKbps != 0 || c.DSCP != NoDSCP {
				t.Fatalf("a capture-only class limits or marks: %+v", c)
			}
		}
	}
	if !caps[0] || !caps[1] {
		t.Fatalf("classes %+v", st.QoS.Classes)
	}

	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerCapture(want, cur.NoDPI || cur.NoCapture)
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
	has := func(ops []Op, k OpKind, on bool) bool {
		return slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == k && (k != OpCaptureOn || o.On == on) })
	}
	ops := apply(cfg)
	if !has(ops, OpCaptureOn, true) || !has(ops, OpSetCaptureProfile, false) {
		t.Fatalf("capture not switched on:\n%s", plan(ops))
	}
	// A profile change is one set; the rings stay.
	cfg.Security.CaptureProfiles[1].Snaplen = 9000
	ops = apply(cfg)
	if len(ops) != 1 || ops[0].Kind != OpSetCaptureProfile || ops[0].CaptureProfile.Snaplen != 9000 {
		t.Fatalf("profile change:\n%s", plan(ops))
	}
	// No rule captures any more: capture goes off.
	for i := range cfg.Policy.Rules {
		cfg.Policy.Rules[i].CaptureProfile = ""
	}
	ops = apply(cfg)
	if !has(ops, OpCaptureOn, false) {
		t.Fatalf("capture not switched off:\n%s", plan(ops))
	}

	// Without gdpi capture, rules keep their other treatment and capture is dropped.
	cfg.Policy.Rules[0].CaptureProfile = "all"
	want2, _ := Compile(cfg, fwPorts)
	if !lowerCapture(want2, true) || want2.Capture.Enabled {
		t.Fatalf("lowered: %+v", want2.Capture)
	}
	for _, c := range want2.QoS.Classes {
		if c.Capture != NoCapture {
			t.Fatalf("a lowered class captures: %+v", c)
		}
	}
}
