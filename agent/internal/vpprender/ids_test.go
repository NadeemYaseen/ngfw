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
	}{{"ids", SteerCopy}, {"ips", SteerInline}, {"ids", SteerCopy}} {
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
		st, probs := Compile(idsConfig(mode), fwPorts)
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
