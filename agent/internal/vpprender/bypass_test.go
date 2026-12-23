package vpprender

import (
	"context"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestIPSBypass(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	cfg := appConfig()
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{
		{Name: "plain", Mode: "ids"},
		{Name: "trusting", Mode: "ips", BypassAfterMB: 64, BypassApps: []string{"YouTube", "TLS.Netflix"}},
	}
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{})
	if probs.HasErrors() || len(st.Bypass) != 1 || st.Bypass[1] != (IPSBypass{Bytes: 64 << 20, Apps: "YouTube,TLS.Netflix"}) {
		t.Fatalf("compiled: %v %+v", probs, st.Bypass)
	}
	// Set once, not again while unchanged.
	for range 2 {
		fake.Ops = nil
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range fake.Ops {
		if op.Kind == OpSetIPSBypass {
			t.Fatalf("set again: %s", op)
		}
	}
	if s, _ := fake.Dump(ctx); s.Bypass[1].Bytes != 64<<20 {
		t.Fatalf("not set: %+v", s.Bypass)
	}
	// Removed from the profile: cleared in gdpi.
	cfg.Security.IPSProfiles[1].BypassAfterMB, cfg.Security.IPSProfiles[1].BypassApps = 0, nil
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if s, _ := fake.Dump(ctx); len(s.Bypass) != 0 {
		t.Fatalf("not cleared: %+v", s.Bypass)
	}
	// DPI off: no bypass (flows are not tracked).
	cfg.Security.IPSProfiles[1].BypassAfterMB = 1
	cfg.Security.DPI.Disabled = true
	if st, _ := CompileWith(cfg, fwPorts, CompileOptions{}); len(st.Bypass) != 0 {
		t.Fatalf("bypass without DPI: %+v", st.Bypass)
	}
}
