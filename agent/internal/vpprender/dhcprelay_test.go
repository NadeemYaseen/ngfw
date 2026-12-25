package vpprender

import (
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
// first relay interface's address; IPv6 servers and a running DHCPv4 server are reported.
func TestDHCPRelay(t *testing.T) {
	st, probs := Compile(relayConfig(), fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	want := DHCPRelay{Table: 0, Server: netip.MustParseAddr("10.0.1.53"), Source: netip.MustParseAddr("10.20.0.1")}
	if len(st.DHCPRelay) != 1 || !st.DHCPRelay[want] {
		t.Fatalf("relay: %v", st.DHCPRelay)
	}
	if !hasProblem(probs, "/network/dhcp/relay/servers/1", "dataplane.not_enforced") {
		t.Errorf("no warning for the IPv6 server: %v", probs)
	}

	// The input ACLs keep VPP's per-table relay to the relay interface: requests on eth1 and
	// eth2 are dropped, the relay interface's pass; replies to DHCP clients pass everywhere.
	ip := netip.MustParseAddr
	request := func(to string) pkt { return pkt{ip("0.0.0.0"), ip(to), protoUDP, 68, 67} }
	for _, c := range []struct {
		in, to string
		ok     bool
	}{
		{"eth1.20", "255.255.255.255", true},
		{"eth1.20", "10.20.0.1", true},
		{"eth1", "255.255.255.255", false},
		{"eth2", "255.255.255.255", false},
		{"eth2", "192.0.2.1", false},
	} {
		if got := (&aclSim{st: st, sessions: map[string]bool{}}).check(c.in, st.Interfaces[c.in].InACL, request(c.to)); got != c.ok {
			t.Errorf("request on %s to %s: %t, want %t", c.in, c.to, got, c.ok)
		}
	}
	if !(&aclSim{st: st, sessions: map[string]bool{}}).check("eth2", st.Interfaces["eth2"].InACL, pkt{ip("192.0.2.254"), ip("255.255.255.255"), protoUDP, 67, 68}) {
		t.Error("DHCP replies to the appliance's own client dropped")
	}

	// VPP's relay takes every DHCP request: not together with the DHCPv4 server.
	cfg := relayConfig()
	cfg.Network.DHCP.Server = &appconfig.DHCPServer{Subnets: []appconfig.DHCPSubnet{{Interface: "eth1", Subnet: "10.0.1.0/24", Pools: []string{"10.0.1.100-10.0.1.200"}}}}
	st, probs = Compile(cfg, fwPorts)
	if len(st.DHCPRelay) != 0 || !hasProblem(probs, "/network/dhcp/relay", "dataplane.dhcp_relay_with_server") {
		t.Fatalf("with the server: %v %v", st.DHCPRelay, probs)
	}
	if (&aclSim{st: st, sessions: map[string]bool{}}).check("eth1", st.Interfaces["eth1"].InACL, request("255.255.255.255")) == false {
		t.Error("requests to the DHCP server dropped")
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
// replaces the table's servers (VPP keeps the first server's source).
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
			if op.Kind == OpAddDHCPRelay || op.Kind == OpDelDHCPRelay {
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
	if got := apply(cfg); got != "add-dhcp-relay table 0 server 10.0.1.53 source 10.20.0.1" {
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
	cfg.Network.DHCP.Relay = nil
	if got := apply(cfg); !strings.HasPrefix(got, "del-dhcp-relay") || strings.Contains(got, "add") {
		t.Fatalf("removal: %s", got)
	}
}
