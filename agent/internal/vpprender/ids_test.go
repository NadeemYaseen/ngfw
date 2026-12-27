package vpprender

import (
	"context"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func idsConfig(mode string) *appconfig.Config {
	cfg := natConfig()
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "default", Mode: mode}}
	for i := range cfg.Policy.Rules {
		if cfg.Policy.Rules[i].Action == "allow" {
			cfg.Policy.Rules[i].IPSProfile = "default"
			break
		}
	}
	return cfg
}

func noSteer() *FakeDataplane {
	fake := NewFakeDataplane("eth1", "eth2")
	fake.Mutate(func(s *State) { s.NoSteer = true })
	return fake
}

// Without gsteer, ids mode mirrors the zones' interfaces with SPAN (ADR-0033).
func TestIDSMirror(t *testing.T) {
	ctx := context.Background()
	fake := noSteer()
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, idsConfig("ids"), nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	if !st.IDS.Enabled || st.IDS.Mirror["eth2"] || len(st.IDS.Mirror) == 0 || st.IPS.Enabled {
		t.Fatalf("ids: %+v ips %+v", st.IDS, st.IPS)
	}
	for n := range st.IDS.Mirror {
		if st.NAT.Outputs[n] {
			t.Fatalf("NAT outside %s mirrored", n)
		}
	}
	if on, known := r.Gsteer(); on || !known {
		t.Errorf("Gsteer() = %t, %t without the plugin", on, known)
	}
	// Without the profile the mirror and the TAP go, in that order (the strict fake checks).
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.IDS.Enabled || len(st.IDS.Mirror) != 0 {
		t.Fatalf("ids left: %+v", st.IDS)
	}
	// Inline IPS cannot fall back: the commit fails.
	if err := r.Apply(ctx, idsConfig("ips"), nil); err == nil || !strings.Contains(err.Error(), "gsteer") {
		t.Fatalf("ips without gsteer: %v", err)
	}
}

// With gsteer, ids mode steers in copy mode and ips mode inline, NAT outside interfaces excepted
// (ADR-0035); switching modes and removing the profile undo it in order.
func TestIPSSteer(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	for _, c := range []struct {
		mode string
		want SteerMode
	}{{"ids", SteerFlowCopy}, {"ips", SteerFlowInline}, {"ids", SteerFlowCopy}} {
		if err := r.Apply(ctx, idsConfig(c.mode), nil); err != nil {
			t.Fatal(c.mode, err)
		}
		st, _ := fake.Dump(ctx)
		if !st.IPS.Enabled || st.IDS.Enabled || len(st.IPS.Steer) == 0 {
			t.Fatalf("%s: ips %+v ids %+v", c.mode, st.IPS, st.IDS)
		}
		for n, m := range st.IPS.Steer {
			if st.NAT.Outputs[n] || m != c.want {
				t.Fatalf("%s: %s steered %s (NAT outside %t)", c.mode, n, m, st.NAT.Outputs[n])
			}
		}
	}
	if on, known := r.Gsteer(); !on || !known {
		t.Errorf("Gsteer() = %t, %t with the plugin", on, known)
	}
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := fake.Dump(ctx); st.IPS.Enabled || len(st.IPS.Steer) != 0 {
		t.Fatalf("ips left: %+v", st.IPS)
	}
}

func TestIDSModes(t *testing.T) {
	for mode, code := range map[string]string{"ids": "dataplane.ids_mirror", "ips": "dataplane.ips_zones"} {
		cfg := idsConfig(mode)
		cfg.Security.DPI.Disabled = true // zone-level inspection is warned about
		st, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatalf("%s refused: %v", mode, probs)
		}
		found := false
		for _, p := range probs {
			found = found || p.Code == code
		}
		if !found || !st.IPS.Enabled {
			t.Fatalf("%s: want warning %s and inspection on: %v %+v", mode, code, probs, st.IPS)
		}
	}
	cfg := idsConfig("ips")
	cfg.Security.IPSProfiles[0].DropOnSeverity = 2
	_, probs := Compile(cfg, fwPorts)
	found := false
	for _, p := range probs {
		found = found || p.Code == "dataplane.ips_severity_ignored"
	}
	if !found {
		t.Errorf("drop_on_severity: no warning in %v", probs)
	}
}

// A VPP restart recreates the TAPs: the IDS engine must be told, so it captures on the new ones.
// In a commit the engine pipeline restarts it (CaptureGen); outside one the hook does.
func TestIDSCreatedHook(t *testing.T) {
	for _, steer := range []bool{false, true} {
		ctx := context.Background()
		mk := func() *FakeDataplane {
			if steer {
				return NewFakeDataplane("eth1", "eth2")
			}
			return noSteer()
		}
		fake := mk()
		created := 0
		r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil },
			OnIDSCreated: func() { created++ }})
		if err := r.Apply(ctx, idsConfig("ids"), nil); err != nil {
			t.Fatal(err)
		}
		if created != 0 || r.CaptureGen() != 1 {
			t.Fatalf("gsteer %t, commit: hook %d (want 0), generation %d (want 1)", steer, created, r.CaptureGen())
		}
		if _, err := r.Resync(ctx); err != nil || created != 0 || r.CaptureGen() != 1 {
			t.Fatalf("gsteer %t, no-op resync: hook %d, generation %d (err %v)", steer, created, r.CaptureGen(), err)
		}
		fake = mk() // VPP restarted: empty again
		if _, err := r.Resync(ctx); err != nil || created != 1 || r.CaptureGen() != 2 {
			t.Fatalf("gsteer %t, resync after restart: hook %d, generation %d (err %v)", steer, created, r.CaptureGen(), err)
		}
	}
}

// The memif transport (IDS-03): switching transport replaces the pair, unsteering first.
func TestIPSTransport(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	for _, memif := range []bool{true, false, true} {
		r := New(Options{Ports: fwPorts, IPSMemif: memif, Dataplane: func() (Dataplane, error) { return fake, nil }})
		if err := r.Apply(ctx, idsConfig("ips"), nil); err != nil {
			t.Fatalf("memif %t: %v", memif, err)
		}
		st, _ := fake.Dump(ctx)
		if !st.IPS.Enabled || st.IPS.Memif != memif || len(st.IPS.Steer) == 0 {
			t.Fatalf("memif %t: %+v", memif, st.IPS)
		}
		if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
			t.Fatalf("memif %t: not converged: %v %v", memif, ops, err)
		}
	}
}

// security.ips_fail_closed reaches gsteer, at creation and when it changes later.
func TestIPSFailClosed(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	for _, closed := range []bool{true, false, true} {
		cfg := idsConfig("ips")
		cfg.Security.IPSFailClosed = closed
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		if st, _ := fake.Dump(ctx); st.IPS.FailClosed != closed || !st.IPS.Enabled {
			t.Fatalf("fail closed %t: %+v", closed, st.IPS)
		}
	}
}

// Per-rule inspection (ADR-0038): the entries of the rule with the profile carry its mode in the
// IPS policy gdpi applies; entries of other rules are not inspected. Without gdpi the steering
// falls back to the zone level.
func TestIPSPerRule(t *testing.T) {
	cfg := idsConfig("ips")
	var inspected string
	for _, r := range cfg.Policy.Rules {
		if r.IPSProfile != "" {
			inspected = r.ID
		}
	}
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() || len(st.IPSPolicy) == 0 {
		t.Fatalf("no ips policy: %v", probs)
	}
	seen := map[uint8]bool{}
	for k, p := range st.IPSPolicy {
		origins := st.ACLOrigins[p.ACL]
		if len(origins) != len(p.Modes) || !st.DPI[k.Interface] {
			t.Fatalf("%+v: %d origins, %d modes", k, len(origins), len(p.Modes))
		}
		for i, o := range origins {
			want := uint8(0)
			if o == inspected {
				want = uint8(SteerInline)
			}
			if p.Modes[i] != want {
				t.Fatalf("%s entry %d (rule %s): mode %d, want %d", p.ACL, i, o, p.Modes[i], want)
			}
			// The profile is its position in security.ips_profiles (ADR-0054).
			wantProfile := NoProfile
			if o == inspected {
				wantProfile = 0
			}
			if len(p.Profiles) != len(p.Modes) || p.Profiles[i] != wantProfile {
				t.Fatalf("%s entry %d (rule %s): profiles %v, want %d", p.ACL, i, o, p.Profiles, wantProfile)
			}
			seen[p.Modes[i]] = true
		}
	}
	if !seen[0] || !seen[uint8(SteerInline)] {
		t.Fatalf("modes seen: %v", seen)
	}

	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := fake.Dump(ctx); len(got.IPSPolicy) != len(st.IPSPolicy) {
		t.Fatalf("applied %d policies, want %d", len(got.IPSPolicy), len(st.IPSPolicy))
	}
	// Removing the profile removes the policies before the ACLs and gdpi (strict fake).
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := fake.Dump(ctx); len(got.IPSPolicy) != 0 {
		t.Fatalf("ips policy left: %v", got.IPSPolicy)
	}

	// VPP without gdpi: zone-level inline steering, no per-rule policy.
	nodpi := NewFakeDataplane("eth1", "eth2")
	nodpi.Mutate(func(s *State) { s.NoDPI = true })
	r = New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return nodpi, nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := nodpi.Dump(ctx)
	for n, m := range got.IPS.Steer {
		if m != SteerInline {
			t.Fatalf("no gdpi: %s steered %s", n, m)
		}
	}
	if len(got.IPSPolicy) != 0 {
		t.Fatal("per-rule policy without gdpi")
	}
}

// IDS-11: a mirror TAP an agent before IDS-11 made without GSO is replaced, with its mirrors,
// while IDS is wanted, and the capture generation moves so Suricata restarts on it; without
// IDS it is deleted as before.
func TestIDSMirrorWithoutGSO(t *testing.T) {
	ctx := context.Background()
	fake := noSteer()
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, idsConfig("ids"), nil); err != nil {
		t.Fatal(err)
	}
	mirrored := func() map[string]bool { st, _ := fake.Dump(ctx); return st.IDS.Mirror }
	want := len(mirrored())
	fake.Mutate(func(s *State) { s.IDS.NoGSO = true })
	gen := r.CaptureGen()
	ops, err := r.Resync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[OpKind]int{}
	for _, o := range ops {
		kinds[o.Kind]++
	}
	if kinds[OpAddIDS] != 1 || kinds[OpAddMirror] != want || len(ops) != 1+want {
		t.Fatalf("replace ops: %v", ops)
	}
	if st, _ := fake.Dump(ctx); st.IDS.NoGSO || len(st.IDS.Mirror) != want || r.CaptureGen() == gen {
		t.Fatalf("after replace: %+v (generation %d → %d)", st.IDS, gen, r.CaptureGen())
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	// An old TAP when IDS goes: removed as any.
	fake.Mutate(func(s *State) { s.IDS.NoGSO = true })
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := fake.Dump(ctx); st.IDS.Enabled || len(st.IDS.Mirror) != 0 {
		t.Fatalf("ids left: %+v", st.IDS)
	}
}
