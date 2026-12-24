package vpprender

import (
	"context"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// The Zeek sensor mirrors every zone's interfaces but NAT outside ones, next to the IDS mirror,
// and goes again in order when it is switched off (ADR-0126).
func TestZeekMirror(t *testing.T) {
	ctx := context.Background()
	fake := noSteer()
	created := 0
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }, OnZeekCreated: func() { created++ }})
	cfg := idsConfig("ids")
	cfg.Security.Zeek = appconfig.Zeek{Enabled: true}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	if !st.Zeek.Enabled || len(st.Zeek.Mirror) == 0 || !st.IDS.Enabled {
		t.Fatalf("zeek %+v ids %+v", st.Zeek, st.IDS)
	}
	for n := range st.Zeek.Mirror {
		if st.NAT.Outputs[n] {
			t.Fatalf("NAT outside %s mirrored to Zeek", n)
		}
	}
	// The IDS mirror is unchanged by it: both destinations on the same interfaces.
	for n := range st.IDS.Mirror {
		if !st.Zeek.Mirror[n] {
			t.Errorf("%s is mirrored to the IDS but not to Zeek", n)
		}
	}
	if got := r.ZeekInterfaces(); len(got) != len(st.Zeek.Mirror) {
		t.Fatalf("ZeekInterfaces() = %v, mirrored %v", got, st.Zeek.Mirror)
	}
	if created != 0 || r.ZeekGen() != 1 {
		t.Fatalf("commit: hook %d (want 0), generation %d (want 1)", created, r.ZeekGen())
	}
	// A VPP restart recreates the TAP: the hook tells the agent to restart Zeek.
	fake = noSteer()
	if _, err := r.Resync(ctx); err != nil || created != 1 || r.ZeekGen() != 2 {
		t.Fatalf("resync after restart: hook %d, generation %d (err %v)", created, r.ZeekGen(), err)
	}
	// Limited to a zone without interfaces: no mirror, no TAP.
	cfg.Security.Zeek.Zones = []string{"nowhere"}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.Zeek.Enabled || len(st.Zeek.Mirror) != 0 || !st.IDS.Enabled {
		t.Fatalf("zeek left: %+v (ids %+v)", st.Zeek, st.IDS)
	}
	// One zone: only its interfaces.
	zone, member := "", map[string]string{}
	for _, z := range cfg.Policy.Zones {
		for _, n := range z.Interfaces {
			member[n] = z.Name
		}
		if zone == "" && len(z.Interfaces) > 0 && !st.NAT.Outputs[z.Interfaces[0]] {
			zone = z.Name
		}
	}
	if zone == "" {
		t.Fatal("no inside zone in the test configuration")
	}
	cfg.Security.Zeek.Zones = []string{zone}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, _ = fake.Dump(ctx)
	if len(st.Zeek.Mirror) == 0 {
		t.Fatalf("zone %s: nothing mirrored", zone)
	}
	for n := range st.Zeek.Mirror {
		if member[n] != zone {
			t.Errorf("%s (zone %s) mirrored for zone %s", n, member[n], zone)
		}
	}
	// Off: mirror, then TAP; the IDS mirror stays.
	cfg.Security.Zeek = appconfig.Zeek{}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.Zeek.Enabled || len(st.Zeek.Mirror) != 0 || !st.IDS.Enabled {
		t.Fatalf("zeek off: %+v (ids %+v)", st.Zeek, st.IDS)
	}
}

// compileZeek works without any IPS profile and with gsteer.
func TestZeekWithoutIDS(t *testing.T) {
	cfg := natConfig()
	cfg.Security.Zeek = appconfig.Zeek{Enabled: true}
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if !st.Zeek.Enabled || st.IPS.Enabled || st.IDS.Enabled {
		t.Fatalf("zeek %+v ips %+v ids %+v", st.Zeek, st.IPS, st.IDS)
	}
}
