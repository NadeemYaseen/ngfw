package vpprender

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestOpenVPN(t *testing.T) {
	cfg := ipsecConfig()
	cfg.VPN.OpenVPN = &appconfig.OpenVPNServer{Interface: "ovpn0", ServerName: "vpn.example.com", Pool: "10.8.0.0/24", DirectoryGroups: []string{"*"}}
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "remote", Interfaces: []string{"ovpn0"}})
	st, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	i := st.Interfaces["ovpn0"]
	if i.Kind != KindTun || i.Port != "gc-ovpn0" || !i.Up || i.LCP || i.InACL == "" ||
		!slices.Equal(i.Addresses, []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")}) {
		t.Fatalf("ovpn0 = %+v", i)
	}
	pool := netip.MustParsePrefix("10.8.0.0/24")
	if !slices.ContainsFunc(st.ACLs[inTag("ovpn0")], func(r ACLRule) bool { return r.Src == pool || r.Dst == pool }) {
		t.Fatalf("the pool is not in the remote zone's set: %v", st.ACLs[inTag("ovpn0")])
	}
	routes, rules := wanHostRoutes(st)
	wantRules := []hostroute.Rule{{IIF: "ovpn0", Table: OpenVPNTable}, {IIF: "ovpn0", Blackhole: true}}
	if !slices.Equal(rules, wantRules) {
		t.Fatalf("rules %v", rules)
	}
	if !slices.Contains(routes, hostroute.Route{Table: OpenVPNTable, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Dev: "gc-ovpn0", Metric: 1}) {
		t.Fatalf("routes %v", routes)
	}

	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	var gotRules []hostroute.Rule
	var gotTuns []hostroute.Tunnel
	r := New(Options{Ports: fwPorts, Secret: ipsecSecrets, Dataplane: func() (Dataplane, error) { return fake, nil },
		HostRoutes: func(_ []hostroute.Route, rules []hostroute.Rule) error { gotRules = rules; return nil },
		Tunnels:    func(t []hostroute.Tunnel) error { gotTuns = t; return nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("resync: %v %v", ops, err)
	}
	if !slices.Equal(gotRules, wantRules) {
		t.Fatalf("host rules %v", gotRules)
	}
	if !slices.Equal(gotTuns, []hostroute.Tunnel{{Name: "ovpn0", Address: netip.MustParsePrefix("10.8.0.1/24"), MTU: openvpnMTU, Peer: "gc-ovpn0"}}) {
		t.Fatalf("tunnels %v", gotTuns)
	}
	// Disabled: the interface and its rules go.
	cfg.VPN.OpenVPN.Disabled = true
	cfg.Policy.Zones = cfg.Policy.Zones[:len(cfg.Policy.Zones)-1]
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	now, _ := fake.Dump(ctx)
	if _, ok := now.Interfaces["ovpn0"]; ok || len(gotRules) != 0 || len(gotTuns) != 0 {
		t.Fatalf("left behind: %v %v", now.Interfaces["ovpn0"], gotRules)
	}
}
