package vpprender

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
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

// TestFilteringBridge: with filtering on, traffic switched between members of a bridge in zone
// lan is judged by lan's own rules and intra-zone action, replies pass on both members, and
// routed traffic is left to the BVI (DP-05, ADR-0176).
func TestFilteringBridge(t *testing.T) {
	bports := map[string]Port{"eth1": {}, "eth2": {}, "eth3": {Device: "TenGigabitEthernet3/0/0"}, "eth4": {Device: "TenGigabitEthernet4/0/0"}}
	cfgWith := func(addrs []string, dhcp bool, zoned bool) *appconfig.Config {
		c := fwConfig()
		c.Network.Interfaces = append(c.Network.Interfaces, appconfig.Interface{Name: "eth3"}, appconfig.Interface{Name: "eth4"})
		c.Network.Bridges = []appconfig.Bridge{{Name: "lanbr", Members: []string{"eth3", "eth4"}, Filtering: true,
			IPConfig: appconfig.IPConfig{Addresses: addrs, DHCPClient: dhcp}}}
		if zoned {
			c.Policy.Zones[0].Interfaces = []string{"eth1", "lanbr"}
		}
		c.Policy.Zones[0].IntraZoneAction = policy.ActionDeny
		c.Policy.ServiceObjects = append(c.Policy.ServiceObjects, policy.ServiceObject{Name: "printing", Protocol: policy.ProtoTCP, Ports: "9100"})
		c.Policy.AddressObjects = append(c.Policy.AddressObjects, policy.AddressObject{Name: "printer", Type: policy.AddressPrefix, Values: []string{"10.0.9.20/32"}})
		c.Policy.Rules = append([]policy.Rule{{ID: "7", Name: "print", Enabled: true, From: []string{"lan"}, To: []string{"lan"},
			Dst: []string{"printer"}, Services: []string{"printing"}, Action: policy.ActionAllow}}, c.Policy.Rules...)
		return c
	}
	st, probs := Compile(cfgWith([]string{"10.0.9.1/24"}, false, true), bports)
	if probs.HasErrors() {
		t.Fatalf("problems: %v", probs)
	}
	for _, m := range []string{"eth3", "eth4"} {
		if i := st.Interfaces[m]; i.InACL != inTag(m) || i.OutACL != outTag(m) || len(st.ACLs[i.InACL]) == 0 {
			t.Fatalf("member %s: %+v", m, i)
		}
	}
	sim := &aclSim{st: st, sessions: map[string]bool{}}
	// switched: in at the ingress member, out at the egress member.
	switched := func(in, out string, p pkt) bool {
		return sim.check(in, st.Interfaces[in].InACL, p) && sim.check(out, st.Interfaces[out].OutACL, p)
	}
	a, b, inet := netip.MustParseAddr("10.0.9.10"), netip.MustParseAddr("10.0.9.20"), netip.MustParseAddr("198.51.100.7")
	job := pkt{a, b, protoTCP, 40000, 9100}
	if !switched("eth3", "eth4", job) || !switched("eth4", "eth3", job.reverse()) {
		t.Fatal("the allowed connection or its reply was refused")
	}
	if switched("eth3", "eth4", pkt{a, b, protoTCP, 40001, 22}) {
		t.Fatal("ssh between members passed; the intra-zone action is deny")
	}
	if switched("eth4", "eth3", pkt{b, a, protoTCP, 40002, 9100}) {
		t.Fatal("a connection the rule does not allow (other direction) passed")
	}
	// Routed through the BVI: the member ACLs leave it to the BVI's.
	if !sim.check("eth3", st.Interfaces["eth3"].InACL, pkt{a, inet, protoTCP, 40003, 443}) ||
		!sim.check("eth3", st.Interfaces["eth3"].OutACL, pkt{inet, a, protoTCP, 443, 40003}) {
		t.Fatal("routed traffic was refused by a member ACL")
	}

	// Without addresses the bridge routes nothing: everything between members is judged.
	st, probs = Compile(cfgWith(nil, false, true), bports)
	if probs.HasErrors() {
		t.Fatalf("problems: %v", probs)
	}
	sim = &aclSim{st: st, sessions: map[string]bool{}}
	if switched("eth3", "eth4", pkt{a, inet, protoTCP, 40004, 443}) {
		t.Fatal("pure L2 bridge: traffic the zone's rules do not allow passed")
	}

	// Refused: a filtering bridge outside a zone, and one addressed by DHCP.
	if _, probs := Compile(cfgWith([]string{"10.0.9.1/24"}, false, false), bports); !strings.Contains(probs.Error(), "dataplane.bridge_filter_zone") {
		t.Fatalf("unzoned: %v", probs)
	}
	if _, probs := Compile(cfgWith(nil, true, true), bports); !strings.Contains(probs.Error(), "dataplane.bridge_filter_dhcp") {
		t.Fatalf("dhcp: %v", probs)
	}
}
