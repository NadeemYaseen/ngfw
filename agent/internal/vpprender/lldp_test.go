package vpprender

import (
	"net/netip"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestLLDP(t *testing.T) {
	cfg := demoConfig()
	cfg.System.Hostname = "bo-fw-01"
	cfg.Network.Interfaces[1].Description = "core switch"
	cfg.Network.LLDP = &appconfig.LLDP{Interfaces: []string{"eth1", "eth2"}}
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
	converge()
	st, _ := fake.Dump(t.Context())
	mgmt := netip.MustParseAddr("192.168.0.2")
	if st.LLDPName != "bo-fw-01" || st.LLDP["eth1"] != (LLDPPort{Desc: "core switch", MgmtIP4: mgmt}) || st.LLDP["eth2"] != (LLDPPort{Desc: "eth2", MgmtIP4: mgmt}) {
		t.Fatalf("lldp %q %+v", st.LLDPName, st.LLDP)
	}
	// Off on a port that leaves the list; nothing else changes.
	cfg.Network.LLDP.Interfaces = []string{"eth1"}
	ops := converge()
	if len(ops) != 1 || ops[0].Kind != OpSetLLDPPort || ops[0].On || ops[0].Interface.Name != "eth2" {
		t.Fatalf("ops %v", ops)
	}
	// Without the plugin: LLDP is dropped with a warning, the rest applies.
	want, _ := Compile(cfg, ports)
	if !lowerLLDP(want, true) || len(want.LLDP) != 0 || want.LLDPName != "" {
		t.Fatal("lowerLLDP")
	}
}
