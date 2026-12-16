package vpprender

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestCompileRA(t *testing.T) {
	cfg := demoConfig()
	cfg.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"eth1"}}
	cfg.Network.RouterAdverts = []appconfig.RouterAdvert{
		{Interface: "eth1", SearchDomains: []string{"corp.example"}},
		{Interface: "eth1.20"}, // no IPv6 address: skipped
		{Interface: "eth2", Mode: appconfig.RARouterOnly, Priority: appconfig.RAPrefHigh, Interval: appconfig.Duration(30 * time.Second),
			Prefixes: []string{"2001:db8:2::/64"}, DNS: []string{"2001:db8::53"}},
	}
	cfg.Network.Interfaces[2].Addresses = []string{"2001:db8:2::1/64"}
	cfg.Network.Interfaces[2].DHCPClient = false
	st, probs := Compile(cfg, ports)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	want := []radv.Interface{
		{Dev: "eth1", Prefixes: []radv.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Autonomous: true}},
			DNS: []netip.Addr{netip.MustParseAddr("2001:db8:1::1")}, Domains: []string{"corp.example"}, Interval: 600 * time.Second},
		{Dev: "eth2", MTU: 9000, Preference: "high", Interval: 30 * time.Second,
			Prefixes: []radv.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:2::/64")}}, DNS: []netip.Addr{netip.MustParseAddr("2001:db8::53")}},
	}
	if !reflect.DeepEqual(st.RA, want) {
		t.Fatalf("RA\n got %+v\nwant %+v", st.RA, want)
	}
	if c := st.Clone(); !reflect.DeepEqual(c.RA, st.RA) {
		t.Fatal("clone lost the RA")
	}
	// The RA is the agent's: the diff never touches VPP for it.
	cur, _ := Compile(demoConfig(), ports)
	cur.Interfaces = st.Interfaces
	if ops := Diff(cur, st); len(ops) != 0 {
		t.Fatalf("RA changes VPP: %v", ops)
	}

	// DHCPv6 (ADR-0078): mode dhcpv6 sets M and O and clears SLAAC; a DHCPv6 subnet under slaac
	// sets O only.
	m := demoConfig()
	m.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1", Mode: appconfig.RADHCPv6}}
	m.Network.DHCP.Server6 = &appconfig.DHCPServer6{Subnets: []appconfig.DHCPSubnet6{{Interface: "eth1", Subnet: "2001:db8:1::/64",
		Pools: []string{"2001:db8:1::100-2001:db8:1::1ff"}}}}
	sm, probs := Compile(m, ports)
	if probs.HasErrors() || len(sm.RA) != 1 || !sm.RA[0].Managed || !sm.RA[0].OtherConfig || sm.RA[0].Prefixes[0].Autonomous {
		t.Fatalf("dhcpv6 RA: %+v %v", sm.RA, probs)
	}
	m.Network.RouterAdverts[0].Mode = appconfig.RASLAAC
	sm, _ = Compile(m, ports)
	if sm.RA[0].Managed || !sm.RA[0].OtherConfig || !sm.RA[0].Prefixes[0].Autonomous {
		t.Fatalf("slaac with DHCPv6: %+v", sm.RA)
	}

	// A disabled interface advertises nothing.
	cfg.Network.Interfaces[1].Disabled = true
	st, _ = Compile(cfg, ports)
	if len(st.RA) != 1 || st.RA[0].Dev != "eth2" {
		t.Fatalf("RA with eth1 down: %+v", st.RA)
	}
}
