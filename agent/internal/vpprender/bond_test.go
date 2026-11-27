package vpprender

import (
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestBond: a bond over two NIC ports with a VLAN on top; its members are not interfaces of
// their own; a member change re-creates the bond and its VLAN; removing the bond releases the
// ports, which can then be used on their own (DP-05, ADR-0046).
func TestBond(t *testing.T) {
	bports := map[string]Port{"eth1": {}, "eth3": {Device: "TenGigabitEthernet3/0/0"}, "eth4": {Device: "TenGigabitEthernet4/0/0"}}
	cfg := func(members ...string) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}}, {Name: "eth3"}, {Name: "eth4"}}
		c.Network.Bonds = []appconfig.Bond{{Name: "bond0", Mode: appconfig.BondLACP, LACPFast: true, Members: members,
			IPConfig: appconfig.IPConfig{MTU: 9000, Addresses: []string{"10.0.2.1/24"}}}}
		c.Network.VLANs = []appconfig.VLAN{{Name: "bond0.30", Parent: "bond0", ID: 30, IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.30.1/24"}}}}
		return c
	}
	st, probs := Compile(cfg("eth4", "eth3"), bports)
	if len(probs) != 0 {
		t.Fatalf("problems: %v", probs)
	}
	b := st.Interfaces["bond0"]
	if b.Kind != KindBond || b.BondMode != "lacp" || !b.BondFast || !slices.Equal(b.Members, []string{"TenGigabitEthernet3/0/0", "TenGigabitEthernet4/0/0"}) ||
		b.MTU != 9000 || !b.LCP || len(b.Addresses) != 1 {
		t.Fatalf("bond0: %+v", b)
	}
	if _, ok := st.Interfaces["eth3"]; ok {
		t.Fatal("a bond member was compiled as an interface")
	}

	fake := NewFakeDataplane("eth1", "TenGigabitEthernet3/0/0", "TenGigabitEthernet4/0/0")
	applyPorts := func(c *appconfig.Config) []Op {
		t.Helper()
		want, probs := Compile(c, bports)
		if probs.HasErrors() {
			t.Fatalf("compile: %v", probs)
		}
		return applyState(t, fake, want)
	}
	ops := plan(applyPorts(cfg("eth3", "eth4")))
	if !strings.Contains(ops, "add-interface bond0") || strings.Index(ops, "add-interface bond0\n") > strings.Index(ops, "add-interface bond0.30") {
		t.Fatalf("bond before its VLAN:\n%s", ops)
	}
	ops = plan(applyPorts(cfg("eth3")))
	for _, want := range []string{"del-interface bond0.30", "del-interface bond0", "add-interface bond0", "add-interface bond0.30"} {
		if !strings.Contains(ops, want+"\n") {
			t.Fatalf("member change: missing %q in\n%s", want, ops)
		}
	}
	c := cfg("eth3")
	c.Network.Bonds, c.Network.VLANs = nil, nil
	ops = plan(applyPorts(c))
	if !strings.Contains(ops, "del-interface bond0\n") || !strings.Contains(ops, "add-interface eth3\n") { // eth4 has been on its own since it left the bond
		t.Fatalf("bond removed, its port used alone:\n%s", ops)
	}

	bad := cfg("eth9")
	if _, probs := Compile(bad, bports); len(probs) == 0 || probs[0].Code != "dataplane.bad_member" {
		t.Fatalf("unknown member: %v", probs)
	}
}
