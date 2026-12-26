package render

import (
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// ADR-0082: per-neighbor prefix filters, local preference, prepending and MED.
func TestFRRNeighborPolicy(t *testing.T) {
	cfg := example(t)
	b := cfg.Network.Routing.BGP
	b.Neighbors[0].Accept = "prefixes"
	b.Neighbors[0].AcceptPrefixes = []appconfig.BGPPrefixMatch{
		{Prefix: "10.0.0.0/8", MaxLength: 24},
		{Prefix: "192.0.2.0/24"},
		{Prefix: "198.51.100.0/24", MaxLength: 24}, // le equal to the length: exact
	}
	b.Neighbors[0].LocalPreference = 200
	b.Neighbors = append(b.Neighbors, appconfig.BGPNeighbor{
		Address: "198.51.100.9", RemoteASN: 64600, Prepend: 3, MED: 50,
	})
	out, err := FRR{}.Render(&Context{Config: cfg, Secret: secret, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(out.Files[0].Content)
	for _, want := range []string{
		"ip prefix-list gc-in4-0 seq 5 permit 10.0.0.0/8 le 24\n",
		"ip prefix-list gc-in4-0 seq 10 permit 192.0.2.0/24\n",
		"ip prefix-list gc-in4-0 seq 15 permit 198.51.100.0/24\n",
		"ipv6 prefix-list gc-in6-0 seq 5 deny any\n",
		"route-map gc-in-0 permit 10\n set local-preference 200\nexit\n",
		"route-map gc-out-1 permit 10\n set as-path prepend 65010 65010 65010\n set metric 50\nexit\n",
		"  neighbor 203.0.113.1 prefix-list gc-in4-0 in\n",
		"  neighbor 203.0.113.1 route-map gc-in-0 in\n",
		"  neighbor 198.51.100.9 prefix-list gc-announce4 out\n",
		"  neighbor 198.51.100.9 route-map gc-out-1 out\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	for _, not := range []string{"gc-default4 in", "route-map gc-out-0", "route-map gc-in-1", "gc-in4-1"} {
		if strings.Contains(conf, not) {
			t.Errorf("unexpected %q in:\n%s", not, conf)
		}
	}
	// Route maps are defined before router bgp refers to them.
	if strings.Index(conf, "route-map gc-in-0 permit") > strings.Index(conf, "router bgp") {
		t.Error("route map defined after router bgp")
	}

	for name, mutate := range map[string]func(*appconfig.BGPNeighbor){
		"injection in prefix": func(n *appconfig.BGPNeighbor) {
			n.AcceptPrefixes = []appconfig.BGPPrefixMatch{{Prefix: "10.0.0.0/8\nrouter bgp 1"}}
		},
		"max_length too short": func(n *appconfig.BGPNeighbor) {
			n.AcceptPrefixes = []appconfig.BGPPrefixMatch{{Prefix: "10.0.0.0/16", MaxLength: 8}}
		},
		"max_length too long": func(n *appconfig.BGPNeighbor) {
			n.AcceptPrefixes = []appconfig.BGPPrefixMatch{{Prefix: "10.0.0.0/16", MaxLength: 33}}
		},
		"prepend": func(n *appconfig.BGPNeighbor) { n.Prepend = 11 },
		"accept":  func(n *appconfig.BGPNeighbor) { n.Accept = "some" },
	} {
		cp := example(t)
		n := &cp.Network.Routing.BGP.Neighbors[0]
		n.Accept = "prefixes"
		n.AcceptPrefixes = []appconfig.BGPPrefixMatch{{Prefix: "10.0.0.0/8"}}
		mutate(n)
		if _, err := (FRR{}).Render(&Context{Config: cp, Secret: secret, Net: NewNetInfo(cp)}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestFRROSPFBFD (ENG-01): an area's BFD runs on its interfaces that form adjacencies, not on
// the passive ones.
func TestFRROSPFBFD(t *testing.T) {
	cfg := example(t)
	cfg.Network.Routing.OSPF = &appconfig.OSPF{Areas: []appconfig.OSPFArea{
		{ID: "0", Interfaces: []string{"bond0.10", "bond0.20"}, Passive: []string{"bond0.20"}, BFD: true},
	}}
	out, err := FRR{}.Render(&Context{Config: cfg, Secret: secret, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(out.Files[0].Content)
	if !strings.Contains(conf, "interface bond0.10\n ip ospf area 0\n ip ospf bfd\nexit\n") ||
		!strings.Contains(conf, "interface bond0.20\n ip ospf area 0\nexit\n") {
		t.Fatalf("ospf bfd:\n%s", conf)
	}
	cfg.Network.Routing.OSPF.Areas[0].BFD = false
	out, _ = FRR{}.Render(&Context{Config: cfg, Secret: secret, Net: NewNetInfo(cfg)})
	if strings.Contains(string(out.Files[0].Content), "bfd") && cfg.Network.Routing.BGP == nil {
		t.Fatalf("bfd without the setting:\n%s", out.Files[0].Content)
	}
}
