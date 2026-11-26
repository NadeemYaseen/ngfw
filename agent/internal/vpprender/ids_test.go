package vpprender

import (
	"context"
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

func TestIDSMirror(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, idsConfig("ids"), nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	if !st.IDS.Enabled || st.IDS.Mirror["eth2"] || len(st.IDS.Mirror) == 0 {
		t.Fatalf("ids: %+v", st.IDS)
	}
	for n := range st.IDS.Mirror {
		if st.NAT.Outputs[n] {
			t.Fatalf("NAT outside %s mirrored", n)
		}
	}
	// Without the profile the mirror and the TAP go, in that order (the strict fake checks).
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.IDS.Enabled || len(st.IDS.Mirror) != 0 {
		t.Fatalf("ids left: %+v", st.IDS)
	}
}

func TestIDSModes(t *testing.T) {
	_, probs := Compile(idsConfig("ips"), fwPorts)
	if !probs.HasErrors() {
		t.Fatal("inline IPS must be refused until gsteer (IDS-02)")
	}
	st, probs := Compile(idsConfig("ids"), fwPorts)
	if probs.HasErrors() {
		t.Fatalf("ids mode refused: %v", probs)
	}
	found := false
	for _, p := range probs {
		found = found || p.Code == "dataplane.ids_mirror"
	}
	if !found || !st.IDS.Enabled {
		t.Fatalf("want a mirror warning and IDS on: %v %+v", probs, st.IDS)
	}
}

// A VPP restart recreates the TAP: the IDS engine must be told, so it captures on the new one.
func TestIDSCreatedHook(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	created := 0
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil },
		OnIDSCreated: func() { created++ }})
	if err := r.Apply(ctx, idsConfig("ids"), nil); err != nil {
		t.Fatal(err)
	}
	if created != 1 {
		t.Fatalf("first apply: hook called %d times", created)
	}
	if _, err := r.Resync(ctx); err != nil || created != 1 {
		t.Fatalf("no-op resync: hook called %d times (err %v)", created, err)
	}
	fake = NewFakeDataplane("eth1", "eth2") // VPP restarted: empty again
	if _, err := r.Resync(ctx); err != nil || created != 2 {
		t.Fatalf("resync after restart: hook called %d times (err %v)", created, err)
	}
}
