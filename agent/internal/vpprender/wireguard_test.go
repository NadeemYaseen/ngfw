package vpprender

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

var (
	wgPriv    = base64.StdEncoding.EncodeToString(slices.Repeat([]byte{7}, 32))
	wgPeerPub = base64.StdEncoding.EncodeToString(slices.Repeat([]byte{9}, 32))
	wgPSK     = base64.StdEncoding.EncodeToString(slices.Repeat([]byte{3}, 32))
)

func wgSecrets(ref string) (string, error) {
	switch ref {
	case "secret://wg0":
		return wgPriv, nil
	case "secret://psk":
		return wgPSK, nil
	}
	return "", errors.New("no such secret")
}

// wgConfig is fwConfig with a WireGuard hub: a road warrior (10.99.0.2/32, inside the tunnel
// subnet) and a branch (192.168.50.0/24 behind 203.0.113.9:51820), tunnel in zone "vpn".
func wgConfig() *appconfig.Config {
	cfg := fwConfig()
	cfg.VPN.WireGuard = []appconfig.WireGuardInterface{{
		Name: "wg0", ListenPort: 51820, PrivateKey: "secret://wg0", Addresses: []string{"10.99.0.1/24"},
		Peers: []appconfig.WireGuardPeer{
			{Name: "laptop", PublicKey: wgPeerPub, AllowedIPs: []string{"10.99.0.2/32"}, PresharedKey: "secret://psk"},
			{Name: "branch", PublicKey: base64.StdEncoding.EncodeToString(slices.Repeat([]byte{5}, 32)), Endpoint: "203.0.113.9:51820",
				AllowedIPs: []string{"192.168.50.0/24"}, Keepalive: 25},
		},
	}}
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "vpn", Interfaces: []string{"wg0"}})
	return cfg
}

func TestWireGuard(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Secret: wgSecrets, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, wgConfig(), nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	w := st.Interfaces["wg0"]
	pub, _ := curve25519.X25519(slices.Repeat([]byte{7}, 32), curve25519.Basepoint)
	// The tunnel source is the address of the default route's interface (eth2, 192.0.2.1).
	if w.Kind != KindWireGuard || w.WGPort != 51820 || w.WGPublic != base64.StdEncoding.EncodeToString(pub) ||
		w.WGSource != netip.MustParseAddr("192.0.2.1") || w.MTU != defaultWGMTU || !w.Up || w.InACL == "" {
		t.Fatalf("wg0 = %+v", w)
	}
	if len(st.WGPeers) != 2 {
		t.Fatalf("peers = %+v", st.WGPeers)
	}
	laptop := st.WGPeers["wg0|"+wgPeerPub]
	if laptop.PSKID == "" || laptop.Endpoint.IsValid() {
		t.Fatalf("laptop = %+v", laptop)
	}
	// A route through the tunnel to every allowed prefix, the road warrior's /32 inside the
	// tunnel subnet included (VPP's WireGuard does not route through the connected prefix).
	branch := RouteKey{Prefix: netip.MustParsePrefix("192.168.50.0/24"), NextHop: netip.MustParseAddr("192.168.50.0"), Interface: "wg0"}
	laptopRoute := RouteKey{Prefix: netip.MustParsePrefix("10.99.0.2/32"), NextHop: netip.MustParseAddr("10.99.0.2"), Interface: "wg0"}
	if _, ok := st.Routes[branch]; !ok {
		t.Fatalf("no route to the branch: %v", st.Routes)
	}
	if _, ok := st.Routes[laptopRoute]; !ok {
		t.Fatalf("no route to the road warrior: %v", st.Routes)
	}
	// A roaming peer's endpoint, learned by VPP from its handshake, is not drift.
	fake.Mutate(func(s *State) {
		p := s.WGPeers["wg0|"+wgPeerPub]
		p.Endpoint = netip.MustParseAddrPort("198.51.100.20:40000")
		s.WGPeers[p.Key()] = p
	})
	// Converged: a second apply changes nothing.
	ops, err := r.Resync(ctx)
	if err != nil || len(ops) != 0 {
		t.Fatalf("resync: %v, %v", ops, err)
	}
	// A changed peer is replaced; the interface stays.
	cfg := wgConfig()
	cfg.VPN.WireGuard[0].Peers[1].AllowedIPs = []string{"192.168.60.0/24"}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, _ = fake.Dump(ctx)
	if _, ok := st.Routes[branch]; ok {
		t.Fatal("old branch route left")
	}
	if p := st.WGPeers["wg0|"+cfg.VPN.WireGuard[0].Peers[1].PublicKey]; len(p.Allowed) != 1 || p.Allowed[0].String() != "192.168.60.0/24" {
		t.Fatalf("branch peer = %+v", p)
	}
	// Removing the tunnel removes its peers first (the strict fake refuses otherwise).
	cfg.VPN.WireGuard = nil
	cfg.Policy.Zones = cfg.Policy.Zones[:len(cfg.Policy.Zones)-1]
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); len(st.WGPeers) != 0 || st.Interfaces["wg0"].Name != "" {
		t.Fatalf("after removal: %+v %+v", st.WGPeers, st.Interfaces["wg0"])
	}
}

func TestWireGuardProblems(t *testing.T) {
	cfg := wgConfig()
	if _, probs := CompileWithSecrets(cfg, fwPorts, nil); !strings.Contains(probs.Error(), "no secret store") {
		t.Fatalf("without secrets: %v", probs)
	}
	cfg.VPN.WireGuard[0].Peers[1].Endpoint = "branch.example.com:51820"
	if _, probs := CompileWithSecrets(cfg, fwPorts, wgSecrets); !strings.Contains(probs.Error(), "host names are not resolved") {
		t.Fatalf("host endpoint: %v", probs)
	}
	cfg = wgConfig()
	cfg.Network.StaticRoutes = nil
	if _, probs := CompileWithSecrets(cfg, fwPorts, wgSecrets); !strings.Contains(probs.Error(), "set source") {
		t.Fatalf("no default route: %v", probs)
	}
	cfg.VPN.WireGuard[0].Source = "192.0.2.1"
	if _, probs := CompileWithSecrets(cfg, fwPorts, wgSecrets); probs.HasErrors() {
		t.Fatalf("explicit source: %v", probs)
	}
}

// TestWireGuardBehindNAT: a tunnel listening on a NAT outside address gets an identity mapping,
// or nat44-ed drops its handshakes as untranslated (lab, 2026-11-27).
func TestWireGuardBehindNAT(t *testing.T) {
	cfg := natConfig()
	cfg.VPN.WireGuard = wgConfig().VPN.WireGuard
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "vpn", Interfaces: []string{"wg0"}})
	st, probs := CompileWithSecrets(cfg, fwPorts, wgSecrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	m, ok := st.NAT.Statics[TagPrefix+"nat:id:wg0"]
	if !ok || !m.Identity || m.Proto != protoUDP || m.ExternalPort != 51820 || m.External != st.Interfaces["wg0"].WGSource {
		t.Fatalf("identity mapping = %+v (%v)", m, ok)
	}
	// Untranslated outside packets pass to the ACLs (the appliance answers on its NAT address).
	if !st.NAT.Forwarding {
		t.Fatal("nat44 forwarding is off")
	}
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Secret: wgSecrets, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
}
