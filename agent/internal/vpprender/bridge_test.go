package vpprender

import (
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestBridge: two ports bridged under a BVI that carries the address, zone and ACLs; the members
// are L2 (no address, ACL, linux-cp, DPI); a zone naming a member is refused; dissolving the
// bridge returns a port to L3 with its own address and zone (DP-05, ADR-0047).
func TestBridge(t *testing.T) {
	bports := map[string]Port{"eth1": {}, "eth2": {}, "eth3": {Device: "TenGigabitEthernet3/0/0"}, "eth4": {Device: "TenGigabitEthernet4/0/0"}}
	bridged := func() *appconfig.Config {
		c := fwConfig()
		c.Network.Interfaces = append(c.Network.Interfaces, appconfig.Interface{Name: "eth3"}, appconfig.Interface{Name: "eth4"})
		c.Network.Bridges = []appconfig.Bridge{{Name: "lanbr", Members: []string{"eth3", "eth4"},
			IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.9.1/24"}}}}
		c.Policy.Zones[0].Interfaces = []string{"eth1", "lanbr"}
		return c
	}
	st, probs := Compile(bridged(), bports)
	if probs.HasErrors() {
		t.Fatalf("problems: %v", probs)
	}
	br, m := st.Interfaces["lanbr"], st.Interfaces["eth3"]
	if br.Kind != KindBridge || !br.LCP || br.InACL == "" || len(br.Addresses) != 1 || st.Zones["lanbr"] != "lan" {
		t.Fatalf("lanbr: %+v", br)
	}
	if m.Bridge != "lanbr" || m.LCP || m.InACL != "" || m.OutACL != "" || st.DPI["eth3"] || st.Zones["eth3"] != "" {
		t.Fatalf("member eth3: %+v dpi %t", m, st.DPI["eth3"])
	}
	if st.depth("eth3") <= st.depth("lanbr") {
		t.Fatal("a member must be ordered after its bridge")
	}

	// A zone that names a member is refused.
	bad := bridged()
	bad.Policy.Zones[0].Interfaces = append(bad.Policy.Zones[0].Interfaces, "eth4")
	if _, probs := Compile(bad, bports); !strings.Contains(probs.Error(), "dataplane.bridge_member") {
		t.Fatalf("zone with a member: %v", probs)
	}

	fake := NewFakeDataplane("eth1", "eth2", "TenGigabitEthernet3/0/0", "TenGigabitEthernet4/0/0")
	applyCfg := func(c *appconfig.Config) string {
		t.Helper()
		want, probs := Compile(c, bports)
		if probs.HasErrors() {
			t.Fatalf("compile: %v", probs)
		}
		return plan(applyState(t, fake, want))
	}
	// eth3 starts routed with its own address and zone, then joins the bridge, then leaves it.
	routed := fwConfig()
	routed.Network.Interfaces = append(routed.Network.Interfaces,
		appconfig.Interface{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.3.1/24"}}}, appconfig.Interface{Name: "eth4"})
	routed.Policy.Zones[0].Interfaces = []string{"eth1", "eth3"}
	applyCfg(routed)
	ops := applyCfg(bridged())
	if !strings.Contains(ops, "add-interface lanbr\n") || !strings.Contains(ops, "bridge lanbr") || !strings.Contains(ops, "del-address eth3 10.0.3.1/24") {
		t.Fatalf("joining:\n%s", ops)
	}
	ops = applyCfg(routed)
	if !strings.Contains(ops, "del-interface lanbr\n") || !strings.Contains(ops, "add-address eth3 10.0.3.1/24") || !strings.Contains(ops, "add-lcp eth3") {
		t.Fatalf("leaving:\n%s", ops)
	}
}
