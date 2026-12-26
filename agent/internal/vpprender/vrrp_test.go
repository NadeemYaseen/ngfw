package vpprender

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func haConfig(role string) *appconfig.Config {
	cfg := demoConfig()
	f := false
	cfg.HA = appconfig.HA{Mode: "active-passive", Role: role, PeerAddr: "10.0.1.3", VRRP: []appconfig.VRRPGroup{
		{Interface: "eth1", VRID: 7, VIPs: []string{"10.0.1.254/24"}, Track: []appconfig.VRRPTrack{{Interface: "eth1.20"}}},
		{Interface: "eth1", VRID: 8, Priority: 150, VIPs: []string{"2001:db8:1::fe/64"}, Preempt: &f, AdvertisementMS: 300, Peers: []string{"2001:db8:1::3"}},
	}}
	return cfg
}

func TestVRRPRender(t *testing.T) {
	cfg := haConfig(appconfig.HAPrimary)
	fake := NewFakeDataplane("eth1", "eth3")
	converge := func() []Op {
		t.Helper()
		var all []Op
		for range 3 {
			want, probs := Compile(cfg, ports)
			if probs.HasErrors() {
				t.Fatal(probs)
			}
			cur, _ := fake.Dump(t.Context())
			ops := Diff(cur, want)
			if len(ops) == 0 {
				return all
			}
			for _, op := range ops {
				if err := fake.Exec(t.Context(), op); err != nil {
					t.Fatalf("%s: %v", op, err)
				}
			}
			all = append(all, ops...)
		}
		t.Fatal("no convergence")
		return nil
	}
	ops := converge()
	// The virtual routers come after the addresses they belong to.
	addrAt, vrAt := -1, -1
	for i, op := range ops {
		if op.Kind == OpAddAddress && op.Interface.Name == "eth1" {
			addrAt = i
		}
		if op.Kind == OpAddVRRP && vrAt < 0 {
			vrAt = i
		}
	}
	if vrAt < 0 || vrAt < addrAt {
		t.Fatalf("VR at %d, last eth1 address at %d:\n%s", vrAt, addrAt, plan(ops))
	}
	st, _ := fake.Dump(t.Context())
	v4 := st.VRRP[VRRPKey{Interface: "eth1", VRID: 7}]
	v6 := st.VRRP[VRRPKey{Interface: "eth1", VRID: 8, IPv6: true}]
	if v4.Priority != 200 || v4.IntervalCS != 100 || !v4.Preempt || !slices.Equal(v4.Addrs, []netip.Addr{netip.MustParseAddr("10.0.1.254")}) ||
		!slices.Equal(v4.Track, []VRRPTrack{{Interface: "eth1.20", Decrement: 150}}) || len(v4.Peers) != 0 {
		t.Fatalf("v4 %+v", v4)
	}
	if v6.Priority != 150 || v6.IntervalCS != 30 || v6.Preempt || !slices.Equal(v6.Peers, []netip.Addr{netip.MustParseAddr("2001:db8:1::3")}) {
		t.Fatalf("v6 %+v", v6)
	}

	// The secondary runs 100 lower (at least 1): a delete and an add of each changed VR.
	cfg.HA.Role = appconfig.HASecondary
	ops = converge()
	if len(ops) != 4 || ops[0].Kind != OpDelVRRP || ops[1].Kind != OpDelVRRP || ops[2].Kind != OpAddVRRP || ops[3].Kind != OpAddVRRP {
		t.Fatalf("role change:\n%s", plan(ops))
	}
	st, _ = fake.Dump(t.Context())
	if st.VRRP[VRRPKey{Interface: "eth1", VRID: 7}].Priority != 100 || st.VRRP[VRRPKey{Interface: "eth1", VRID: 8, IPv6: true}].Priority != 50 {
		t.Fatalf("secondary priorities %+v", st.VRRP)
	}
	if ops := converge(); len(ops) != 0 {
		t.Fatalf("not idempotent:\n%s", plan(ops))
	}

	// The tracked VLAN goes: its VR is deleted before the VLAN, and comes back without it.
	cfg.Network.VLANs = nil
	ops = converge()
	delVR, delVLAN := -1, -1
	for i, op := range ops {
		if op.Kind == OpDelVRRP && op.VRRP.VRID == 7 {
			delVR = i
		}
		if op.Kind == OpDelInterface && op.Interface.Name == "eth1.20" {
			delVLAN = i
		}
	}
	if delVR < 0 || delVLAN < 0 || delVR > delVLAN {
		t.Fatalf("VR deleted at %d, VLAN at %d:\n%s", delVR, delVLAN, plan(ops))
	}
	st, _ = fake.Dump(t.Context())
	if v := st.VRRP[VRRPKey{Interface: "eth1", VRID: 7}]; len(v.Track) != 0 || len(v.Addrs) != 1 {
		t.Fatalf("after the VLAN went: %+v", v)
	}

	// Standalone again: every VR goes.
	cfg.HA = appconfig.HA{}
	converge()
	if st, _ = fake.Dump(t.Context()); len(st.VRRP) != 0 {
		t.Fatalf("left %+v", st.VRRP)
	}

	// Without the plugin the groups are dropped (and the renderer logs an error).
	want, _ := Compile(haConfig(appconfig.HAPrimary), ports)
	if !lowerVRRP(want, true) || len(want.VRRP) != 0 {
		t.Fatal("lowerVRRP")
	}
}

func TestVRRPPriority(t *testing.T) {
	g := appconfig.VRRPGroup{}
	if g.RunPriority(appconfig.HAPrimary) != 200 || g.RunPriority(appconfig.HASecondary) != 100 || !g.PreemptOn() {
		t.Fatal("defaults")
	}
	g.Priority = 60
	if g.RunPriority(appconfig.HASecondary) != 1 {
		t.Fatal("floor")
	}
}

// TestVRRPPreemptHold: during the hold the VRs run without preempt; when it ends a backup is
// re-created with preempt, and a master keeps running untouched (ADR-0147).
func TestVRRPPreemptHold(t *testing.T) {
	cfg := haConfig(appconfig.HAPrimary)
	hold := true
	o := CompileOptions{HAHold: func() bool { return hold }}
	fake := NewFakeDataplane("eth1", "eth3")
	converge := func() []Op {
		t.Helper()
		var all []Op
		for range 3 {
			want, probs := CompileWith(cfg, ports, o)
			if probs.HasErrors() {
				t.Fatal(probs)
			}
			cur, _ := fake.Dump(t.Context())
			ops := Diff(cur, want)
			if len(ops) == 0 {
				return all
			}
			for _, op := range ops {
				if err := fake.Exec(t.Context(), op); err != nil {
					t.Fatalf("%s: %v", op, err)
				}
			}
			all = append(all, ops...)
		}
		t.Fatal("no convergence")
		return nil
	}
	converge()
	k7 := VRRPKey{Interface: "eth1", VRID: 7}
	if fake.st.VRRP[k7].Preempt {
		t.Fatal("preempt on during the hold")
	}
	// The hold ends on a backup: the VR is re-created with preempt.
	hold = false
	v := fake.st.VRRP[k7]
	v.State = VRRPBackup
	fake.st.VRRP[k7] = v
	ops := converge()
	if len(ops) != 2 || ops[0].Kind != OpDelVRRP || ops[1].Kind != OpAddVRRP || !fake.st.VRRP[k7].Preempt {
		t.Fatalf("backup after the hold:\n%s", plan(ops))
	}
	// A hold on a master (an agent restart on the active node) leaves the VR alone.
	hold = true
	v = fake.st.VRRP[k7]
	v.State = VRRPMaster
	fake.st.VRRP[k7] = v
	if ops := converge(); len(ops) != 0 {
		t.Fatalf("master during the hold:\n%s", plan(ops))
	}
	// Any other change still re-creates a master's VR.
	cfg.HA.VRRP[0].Priority = 120
	if ops := converge(); len(ops) != 2 {
		t.Fatalf("priority change on a master:\n%s", plan(ops))
	}
}
