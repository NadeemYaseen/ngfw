package vpprender

import (
	"context"
	"testing"
)

func TestDPIPlacement(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	// Like flowprobe: every interface but the NAT outside one, so flows keep inside addresses.
	if !st.DPI["eth1"] || !st.DPI["eth1.20"] || st.DPI["eth2"] || len(st.DPI) != 2 {
		t.Fatalf("dpi on %v", st.DPI)
	}
	// Turning DPI off removes it everywhere, and nothing else changes.
	cfg := natConfig()
	cfg.Security.DPI.Disabled = true
	fake.Ops = nil
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); len(st.DPI) != 0 {
		t.Fatalf("dpi still on %v", st.DPI)
	}
	for _, op := range fake.Ops {
		if op.Kind != OpDelDPI {
			t.Fatalf("unexpected %s", op)
		}
	}
	// Removing an interface removes its gdpi first (the strict fake refuses otherwise).
	cfg = natConfig()
	cfg.Network.VLANs = nil
	for i := range cfg.Policy.Zones {
		var keep []string
		for _, n := range cfg.Policy.Zones[i].Interfaces {
			if n != "eth1.20" {
				keep = append(keep, n)
			}
		}
		cfg.Policy.Zones[i].Interfaces = keep
	}
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.DPI["eth1.20"] || !st.DPI["eth1"] {
		t.Fatalf("after removing eth1.20: %v", st.DPI)
	}
}

func TestDPIWithoutPlugin(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	fake.Mutate(func(s *State) { s.NoDPI = true })
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	// VPP without gdpi still applies everything else; DPI is skipped, not an apply failure.
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	for _, op := range fake.Ops {
		if op.Kind == OpAddDPI {
			t.Fatalf("programmed DPI without the plugin: %s", op)
		}
	}
	if st, _ := fake.Dump(ctx); len(st.Interfaces) == 0 {
		t.Fatal("nothing applied")
	}
}
