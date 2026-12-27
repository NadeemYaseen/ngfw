package vpprender

import (
	"maps"
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func relayConfig() *appconfig.Config {
	cfg := fwConfig()
	cfg.Network.DHCP.Relay = &appconfig.DHCPRelay{Interfaces: []string{"eth1.20"}, Servers: []string{"10.0.1.53", "2001:db8::53"}}
	return cfg
}

// TestDHCPRelay: one relay server per IPv4 server in the relay interfaces' table, from the
// first relay interface's address, and only the relay interface relays (VPP patch 0016,
// ADR-0166); an IPv6 server without a global IPv6 address on the relay interface is reported.
// The DHCPv4 server runs beside the relay on other interfaces, not on a relay interface.
func TestDHCPRelay(t *testing.T) {
	st, probs := Compile(relayConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	want := DHCPRelay{Table: 0, Server: netip.MustParseAddr("10.0.1.53"), Source: netip.MustParseAddr("10.20.0.1")}
	if len(st.DHCPRelay) != 1 || !st.DHCPRelay[want] {
		t.Fatalf("relay: %v", st.DHCPRelay)
	}
	if !hasProblem(probs, "/network/dhcp/relay/interfaces/0", "dataplane.not_enforced") {
		t.Errorf("no warning for DHCPv6 on an interface without a global IPv6 address: %v", probs)
	}

	if want := map[DHCPRelayItf]bool{{Interface: "eth1.20"}: true}; !maps.Equal(st.DHCPRelayItfs, want) {
		t.Fatalf("relay interfaces: %v", st.DHCPRelayItfs)
	}
	// No ACL guards the other interfaces any more: VPP hands their requests to the host stack.
	ip := netip.MustParseAddr
	for _, in := range []string{"eth1", "eth2", "eth1.20"} {
		if !(&aclSim{st: st, sessions: map[string]bool{}}).check(in, st.Interfaces[in].InACL, pkt{ip("0.0.0.0"), ip("255.255.255.255"), protoUDP, 68, 67}) {
			t.Errorf("DHCP request on %s dropped by the ACL", in)
		}
	}

	// The DHCPv4 server on another interface: both apply.
	cfg := relayConfig()
	cfg.Network.DHCP.Server = &appconfig.DHCPServer{Subnets: []appconfig.DHCPSubnet{{Interface: "eth1", Subnet: "10.0.1.0/24", Pools: []string{"10.0.1.100-10.0.1.200"}}}}
	st, probs = Compile(cfg, fwPorts)
	if probs.HasErrors() || len(st.DHCPRelay) != 1 || len(st.DHCPRelayItfs) != 1 || hasProblem(probs, "/network/dhcp/relay/interfaces/0", "dataplane.dhcp_relay_with_server") {
		t.Fatalf("with the server elsewhere: %v %v %v", st.DHCPRelay, st.DHCPRelayItfs, probs)
	}
	// On the relay interface itself: that interface does not relay (a warning, so a
	// configuration committed before ADR-0166 still applies).
	cfg.Network.DHCP.Server.Subnets[0].Interface = "eth1.20"
	st, probs = Compile(cfg, fwPorts)
	if probs.HasErrors() || len(st.DHCPRelay) != 0 || len(st.DHCPRelayItfs) != 0 || !hasProblem(probs, "/network/dhcp/relay/interfaces/0", "dataplane.dhcp_relay_with_server") {
		t.Fatalf("with the server on the relay interface: %v %v %v", st.DHCPRelay, st.DHCPRelayItfs, probs)
	}

	// A relay interface without an address, or a DHCP client, is refused.
	cfg = relayConfig()
	cfg.Network.DHCP.Relay.Interfaces = []string{"eth2"}
	cfg.Network.Interfaces[1].IPConfig = appconfig.IPConfig{DHCPClient: true}
	if _, probs := Compile(cfg, fwPorts); !hasProblem(probs, "/network/dhcp/relay/interfaces/0", "dataplane.unsupported") {
		t.Errorf("relay on a DHCP client: %v", probs)
	}
}

func hasProblem(probs appconfig.Problems, path, code string) bool {
	for _, p := range probs {
		if p.Path == path && p.Code == code {
			return true
		}
	}
	return false
}

// TestDHCPRelayReconcile: servers are added and removed one by one; a new relay address
// replaces the table's servers (VPP keeps the first server's source). The relay interfaces are
// named before the servers and unnamed after them, and before their interface goes.
func TestDHCPRelayReconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) string {
		t.Helper()
		want, probs := Compile(cfg, fwPorts)
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		ops := Diff(cur, want)
		var out []string
		for _, op := range ops {
			if err := fake.Exec(t.Context(), op); err != nil {
				t.Fatalf("%s: %v\n%s", op, err, plan(ops))
			}
			if op.Kind == OpAddDHCPRelay || op.Kind == OpDelDHCPRelay || op.Kind == OpAddDHCPRelayItf || op.Kind == OpDelDHCPRelayItf {
				out = append(out, op.String())
			}
		}
		after, _ := fake.Dump(t.Context())
		if again := Diff(after, want); len(again) != 0 {
			t.Fatalf("not converged:\n%s", plan(again))
		}
		return strings.Join(out, "; ")
	}
	cfg := relayConfig()
	if got := apply(cfg); got != "add-dhcp-relay-interface eth1.20 dhcpv4; add-dhcp-relay table 0 server 10.0.1.53 source 10.20.0.1" {
		t.Fatalf("add: %s", got)
	}
	cfg.Network.DHCP.Relay.Servers = []string{"10.0.1.53", "10.0.1.54"}
	if got := apply(cfg); got != "add-dhcp-relay table 0 server 10.0.1.54 source 10.20.0.1" {
		t.Fatalf("second server: %s", got)
	}
	cfg.Network.VLANs[0].Addresses = []string{"10.20.0.254/24"}
	cfg.Policy.AddressObjects[0].Values = []string{"10.20.0.10/32"}
	if got := apply(cfg); got != "del-dhcp-relay table 0 server 10.0.1.53 source 10.20.0.1; del-dhcp-relay table 0 server 10.0.1.54 source 10.20.0.1; "+
		"add-dhcp-relay table 0 server 10.0.1.53 source 10.20.0.254; add-dhcp-relay table 0 server 10.0.1.54 source 10.20.0.254" {
		t.Fatalf("new source: %s", got)
	}
	// A second relay interface, then the first one's VLAN goes with its relay (the fake refuses
	// to delete an interface that still relays).
	cfg.Network.DHCP.Relay.Interfaces = []string{"eth1.20", "eth2"}
	if got := apply(cfg); got != "add-dhcp-relay-interface eth2 dhcpv4" {
		t.Fatalf("second interface: %s", got)
	}
	cfg.Network.DHCP.Relay.Interfaces = []string{"eth2"}
	cfg.Network.VLANs = nil
	if got := apply(cfg); !strings.Contains(got, "del-dhcp-relay-interface eth1.20 dhcpv4") || strings.Contains(got, "add-dhcp-relay-interface") {
		t.Fatalf("first interface gone: %s", got)
	}
	cfg.Network.DHCP.Relay = nil
	got := apply(cfg)
	if !strings.HasPrefix(got, "del-dhcp-relay table") || !strings.HasSuffix(got, "del-dhcp-relay-interface eth2 dhcpv4") || strings.Contains(got, "add") {
		t.Fatalf("removal: %s", got)
	}
}

// TestDHCPv6Relay (ADR-0133 addendum 2026-12-26): an IPv6 server relays from the relay
// interface's global address beside the IPv4 relay, on the relay interface only (ADR-0166);
// the relay interfaces advertise the O flag; a DHCPv6 server on another interface runs beside
// it.
func TestDHCPv6Relay(t *testing.T) {
	cfg := relayConfig()
	cfg.Network.VLANs[0].Addresses = append(cfg.Network.VLANs[0].Addresses, "fe80::1/64", "2001:db8:20::1/64")
	cfg.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1.20", Mode: appconfig.RADHCPv6}}
	st, probs := Compile(cfg, fwPorts)
	if len(probs) != 0 {
		t.Fatal(probs)
	}
	ip := netip.MustParseAddr
	if len(st.DHCPRelay) != 2 || !st.DHCPRelay[DHCPRelay{Server: ip("10.0.1.53"), Source: ip("10.20.0.1")}] ||
		!st.DHCPRelay[DHCPRelay{Server: ip("2001:db8::53"), Source: ip("2001:db8:20::1")}] {
		t.Fatalf("relay: %v", st.DHCPRelay)
	}
	if want := map[DHCPRelayItf]bool{{Interface: "eth1.20"}: true, {Interface: "eth1.20", V6: true}: true}; !maps.Equal(st.DHCPRelayItfs, want) {
		t.Fatalf("relay interfaces: %v", st.DHCPRelayItfs)
	}
	if len(st.RA) != 1 || !st.RA[0].Managed || !st.RA[0].OtherConfig {
		t.Errorf("router advertisement: %+v", st.RA)
	}

	cfg.Network.DHCP.Server6 = &appconfig.DHCPServer6{Subnets: []appconfig.DHCPSubnet6{{Interface: "eth1", Subnet: "2001:db8:1::/64", Pools: []string{"2001:db8:1::100-2001:db8:1::1ff"}}}}
	st, probs = Compile(cfg, fwPorts)
	if len(st.DHCPRelay) != 2 || len(st.DHCPRelayItfs) != 2 || hasProblem(probs, "/network/dhcp/relay/interfaces/0", "dataplane.dhcp_relay_with_server") {
		t.Fatalf("with the DHCPv6 server elsewhere: %v %v %v", st.DHCPRelay, st.DHCPRelayItfs, probs)
	}
	// On the relay interface: DHCPv4 is still relayed there, DHCPv6 served.
	cfg.Network.DHCP.Server6.Subnets[0] = appconfig.DHCPSubnet6{Interface: "eth1.20", Subnet: "2001:db8:20::/64", Pools: []string{"2001:db8:20::100-2001:db8:20::1ff"}}
	st, probs = Compile(cfg, fwPorts)
	if len(st.DHCPRelay) != 1 || !st.DHCPRelayItfs[DHCPRelayItf{Interface: "eth1.20"}] || len(st.DHCPRelayItfs) != 1 ||
		!hasProblem(probs, "/network/dhcp/relay/interfaces/0", "dataplane.dhcp_relay_with_server") {
		t.Fatalf("with the DHCPv6 server on the relay interface: %v %v %v", st.DHCPRelay, st.DHCPRelayItfs, probs)
	}
}
