package vpprender

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestIPv6Delegation: IPv6 from the ISP on eth2 with prefix delegation, eth1 numbered from it
// (ADR-0079). The renderer sets the clients, leaves the learned addresses alone, and once VPP
// holds a delegated prefix the firewall and the router advertisement follow it, also when it
// is renumbered.
func TestIPv6Delegation(t *testing.T) {
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}, IPv6Delegated: &appconfig.IPv6Delegated{From: "eth2", SubnetID: 1}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{DHCPClient: true, IPv6Client: &appconfig.IPv6Client{DHCPv6Address: true, PrefixDelegation: true}}},
	}
	cfg.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "out", Name: "out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}

	fake := NewFakeDataplane("eth1")
	r := New(Options{Ports: ports, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	var set []string
	for _, op := range fake.Ops {
		if op.Kind == OpSetIPv6 {
			set = append(set, op.String())
		}
	}
	if !slices.Equal(set, []string{
		`set-ipv6-client eth1 auto false address false pd false from "eth2" ::1:0:0:0:1/64`,
		`set-ipv6-client eth2 auto true address true pd true from "" invalid Prefix`,
	}) {
		t.Fatalf("ipv6 ops: %q", set)
	}
	// No delegation yet: no advertisement on eth1 (it has no IPv6 prefix).
	if ra := r.RouterAdverts(); len(ra) != 0 {
		t.Fatalf("RA before the delegation: %+v", ra)
	}

	// VPP learns a WAN address and a delegated prefix; the watcher re-applies.
	learn := func(lan, wan string) {
		fake.Mutate(func(st *State) {
			for n, a := range map[string]string{"eth1": lan, "eth2": wan} {
				i := st.Interfaces[n]
				i.Addresses = slices.DeleteFunc(i.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
				i.Addresses = append(i.Addresses, netip.MustParsePrefix(a))
				sortPrefixes(i.Addresses)
				st.Interfaces[n] = i
			}
		})
	}
	learn("2001:db8:f000:1::1/64", "2001:db8:a::100/64")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.RunIPv6Watch(ctx, 20*time.Millisecond); close(done) }()
	defer func() { cancel(); <-done }()
	waitRA := func(prefix string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if ra := r.RouterAdverts(); len(ra) == 1 && len(ra[0].Prefixes) == 1 && ra[0].Prefixes[0].Prefix.String() == prefix {
				if !ra[0].Prefixes[0].Autonomous || len(ra[0].DNS) != 0 {
					t.Fatalf("RA: %+v", ra[0])
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("RA never advertised %s: %+v", prefix, r.RouterAdverts())
			}
		}
	}
	waitRA("2001:db8:f000:1::/64")

	// The learned addresses stay, the WAN's is the appliance's own, the delegated /64 is in the
	// lan zone, and the IPv6 Internet in the wan zone.
	st, _ := fake.Dump(t.Context())
	if !slices.Contains(st.Interfaces["eth1"].Addresses, netip.MustParsePrefix("2001:db8:f000:1::1/64")) ||
		!slices.Contains(st.Interfaces["eth2"].Addresses, netip.MustParsePrefix("2001:db8:a::100/64")) {
		t.Fatalf("learned addresses removed: %+v %+v", st.Interfaces["eth1"].Addresses, st.Interfaces["eth2"].Addresses)
	}
	has := func(acl string, match func(ACLRule) bool) bool {
		return slices.ContainsFunc(st.ACLs[acl], match)
	}
	lanIn, wanOut := st.Interfaces["eth1"].InACL, st.Interfaces["eth2"].OutACL
	if !has(lanIn, func(a ACLRule) bool { return a.Action != ACLDeny && a.Dst == netip.MustParsePrefix("::/0") }) {
		t.Fatalf("lan → wan does not reach the IPv6 Internet: %+v", st.ACLs[lanIn])
	}
	if !has(wanOut, func(a ACLRule) bool {
		return a.Action != ACLDeny && a.Src == netip.MustParsePrefix("2001:db8:f000:1::/64")
	}) {
		t.Fatalf("delegated prefix not in the lan zone: %+v", st.ACLs[wanOut])
	}
	if !has(wanOut, func(a ACLRule) bool { return a.Src == netip.MustParsePrefix("2001:db8:a::100/128") }) {
		t.Fatalf("learned WAN address not the appliance's own: %+v", st.ACLs[wanOut])
	}

	// Renumbering: the advertisement and the firewall follow.
	learn("2001:db8:f100:1::1/64", "2001:db8:a::100/64")
	waitRA("2001:db8:f100:1::/64")

	// Turning the client off on eth2 and the delegation on eth1 off.
	cfg2 := *cfg
	cfg2.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{DHCPClient: true}},
	}
	cfg2.Network.RouterAdverts = nil
	fake.Ops = nil
	if err := r.Apply(t.Context(), &cfg2, nil); err != nil {
		t.Fatal(err)
	}
	var off []string
	for _, op := range fake.Ops {
		if op.Kind == OpSetIPv6 {
			off = append(off, op.Interface.Name)
		}
	}
	if !slices.Equal(off, []string{"eth1", "eth2"}) {
		t.Fatalf("clients not turned off: %v", fake.Ops)
	}
}

func TestParseV6Clients(t *testing.T) {
	got := parseV6Clients(
		"sw_if_index: 3, T1: 2250 (2245 remaining), T2: 3600 (3595 remaining), server index: 0\n",
		"sw_if_index: 3, prefix group: wan0, T1: 2250 (2245 remaining), T2: 3600 (3595 remaining), server index: 0\n",
		"sw_if_index: 6, prefix_group: wan0, address: ::1:0:0:0:1/64\n")
	if s := got[3]; !s.address || s.pdGroup != "wan0" || s.from != "" {
		t.Fatalf("wan: %+v", s)
	}
	if s := got[6]; s.address || s.pdGroup != "" || s.from != "wan0" || s.suffix != DelegatedSuffix(1) {
		t.Fatalf("lan: %+v", s)
	}
}
