package vpprender

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func wgKeyPair(t *testing.T) (priv, pub string) {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

// TestLiveWireGuardFullTunnel is a road warrior sending all its traffic through the tunnel
// (AllowedIPs 0.0.0.0/0), as the VPN page's "Send all the client's traffic through the tunnel"
// configures it: the client (netns h3, kernel WireGuard) sits on the Internet side behind h2;
// 198.51.100.1 on h2 stands for an Internet server. Its traffic must leave the appliance's WAN
// source-NATed, and the answers must go back through the tunnel.
func TestLiveWireGuardFullTunnel(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, false)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if _, err := sh("command -v wg"); err != nil {
		t.Skip("wireguard-tools missing in the VPP container (rebuild tools/vpp-dev)")
	}
	serverPriv, serverPub := wgKeyPair(t)
	clientPriv, clientPub := wgKeyPair(t)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c",
			"ip netns del h3 2>/dev/null; ip -n h2 link del v3a 2>/dev/null; ip -n h2 addr del 198.51.100.1/32 dev lo 2>/dev/null; true").Run()
	})
	if out, err := sh(`set -e
		ip netns del h3 2>/dev/null || true
		ip netns add h3
		ip link add v3a netns h2 type veth peer name v3b netns h3
		ip -n h2 addr add 10.0.3.1/24 dev v3a; ip -n h2 link set v3a up; ip -n h2 link set lo up
		ip -n h2 addr add 198.51.100.1/32 dev lo 2>/dev/null || true
		ip netns exec h2 sysctl -qw net.ipv4.ip_forward=1
		# af_packet hands VPP the hosts' TCP packets with the checksum still to be filled in
		# (veth offload); VPP encrypts them as they are and the client drops them. A NIC
		# receives finished checksums from the wire.
		ip netns exec h1 ethtool -K veth-ap tx off >/dev/null; ip netns exec h2 ethtool -K veth-bp tx off >/dev/null
		ip netns exec h2 ethtool -K lo tx off >/dev/null 2>&1 || true
		ip -n h3 link set lo up; ip -n h3 addr add 10.0.3.2/24 dev v3b; ip -n h3 link set v3b up
		ip -n h3 link add wg0 type wireguard
		# The key on a pipe, not in a file: CI's runners refused wg reading it from /tmp
		# ("fopen: Permission denied"), and a private key is better kept off the disk anyway.
		printf '%s' '` + clientPriv + `' | ip netns exec h3 wg set wg0 private-key /dev/stdin peer '` + serverPub + `' endpoint 10.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 2
		ip -n h3 addr add 10.98.9.2/32 dev wg0; ip -n h3 link set wg0 mtu 1420 up
		ip -n h3 route add 10.0.2.1/32 via 10.0.3.1; ip -n h3 route add default dev wg0`); err != nil {
		t.Fatalf("client: %v %s", err, out)
	}
	// A few tries: the first packets towards a host VPP has not resolved yet are dropped while it
	// asks for the address (glean).
	h3tcp := func(to, port string) bool {
		for range 3 {
			if out, _ := sh("echo x | ip netns exec h3 nc -w2 -N " + to + " " + port); strings.Contains(out, "hi") {
				return true
			}
		}
		return false
	}

	secret := func(ref string) (string, error) { return serverPriv, nil }
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Secret: secret,
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := func(vpnToWAN bool) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{
			{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
			{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		}
		c.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "0.0.0.0/0", NextHop: "10.0.2.2"}}
		c.VPN.WireGuard = []appconfig.WireGuardInterface{{
			Name: "wg0", ListenPort: 51820, PrivateKey: "secret://wg0", Addresses: []string{"10.98.9.1/24"},
			Peers: []appconfig.WireGuardPeer{{Name: "laptop", PublicKey: clientPub, AllowedIPs: []string{"10.98.9.2/32"}}},
		}}
		p := &policy.Policy{SchemaVersion: 1,
			Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}},
				{Name: "vpn", Interfaces: []string{"wg0"}}},
			Rules: []policy.Rule{
				{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
				{ID: "2", Name: "vpn to lan", Enabled: true, From: []string{"vpn"}, To: []string{"lan"}, Action: policy.ActionAllow},
			},
			NATRules: []policy.NATRule{{ID: "n1", Name: "masq", Enabled: true, Type: policy.NATSource,
				Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
			Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
		if vpnToWAN {
			p.Rules = append(p.Rules, policy.Rule{ID: "3", Name: "vpn out", Enabled: true, From: []string{"vpn"}, To: []string{"wan"}, Action: policy.ActionAllow})
		}
		c.Policy = p
		return c
	}
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	apply(&appconfig.Config{})

	// The guide's original setup: a rule from vpn to lan only.
	apply(cfg(false))
	time.Sleep(3 * time.Second) // handshake (keepalive every 2 s)
	if !h3tcp("10.0.1.2", "5001") {
		out, _ := sh("ip netns exec h3 wg show; vppctl show wireguard peer")
		t.Fatalf("client cannot reach the LAN through the tunnel:\n%s", out)
	}
	// Status: the peer is connected (without patch 0006 from the flag, with it from a handshake
	// under 3 minutes old).
	vs, err := vpp.VPNStatus(ctx)
	if err != nil || len(vs.WireGuard) != 1 || !vs.WireGuard[0].Established || vs.WireGuard[0].PublicKey != clientPub {
		t.Fatalf("status: %+v %v", vs, err)
	}
	if a := vs.WireGuard[0].HandshakeAge; a >= wgSessionLifetime {
		t.Errorf("handshake age %v", a)
	}
	if h3tcp("198.51.100.1", "5001") {
		t.Error("vpn → Internet passed without a rule from vpn to wan")
	}

	// With a rule from vpn to wan, the client reaches the Internet, source-NATed.
	apply(cfg(true))
	if !h3tcp("198.51.100.1", "5001") {
		out, _ := sh("vppctl show nat44 sessions; vppctl show errors | grep -v ' 0 '")
		t.Fatalf("full tunnel: no Internet with a vpn → wan rule:\n%s", out)
	}
	// h2 has no route to the tunnel subnet: its answer arrived only because the connection was
	// source-NATed to the WAN address.

	// DP-15 (ADR-0075): the tunnel has a device in the data-plane namespace, with its address and
	// the route back, so a service of the appliance there (the DNS resolver) answers the client;
	// the service sees the client's own tunnel address.
	if out, _ := sh("ip -n dataplane -4 addr show dev wg0; ip -n dataplane -4 route show dev wg0"); !strings.Contains(out, "10.98.9.1/24") || !strings.Contains(out, "10.98.9.0/24") {
		t.Fatalf("no tunnel device in the data-plane namespace:\n%s", out)
	}
	if out, err := exec.Command("docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane", "probe", "udp-serve", "5353", "10.98.9.1").CombinedOutput(); err != nil {
		t.Fatalf("service in the namespace: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-f", "probe udp-serve 5353").Run() })
	var got string
	for range 3 {
		if got = probe("h3", "udp", "10.98.9.1:5353", "0", "1000"); strings.HasPrefix(got, "ok from 10.98.9.2:") {
			break
		}
	}
	if !strings.HasPrefix(got, "ok from 10.98.9.2:") {
		out, _ := sh("vppctl show lcp; vppctl show errors | grep -v ' 0 '")
		t.Fatalf("the appliance's service through the tunnel: %q\n%s", got, out)
	}
}
