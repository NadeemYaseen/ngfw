package ipsec

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// peerImage is the Libreswan peer (tools/vpp-dev/ipsec-peer).
const peerImage, peerName = "gencore-ipsec-peer", "gc-ipsec-peer"

// TestLiveIPsecInteropLibreswan tests the appliance's site-to-site VPN against Libreswan, an
// IKEv2 implementation independent of the appliance's strongSwan, with ESP in the Linux kernel
// (QA-03, ADR-0178). The peer runs in its own container, wired to the Internet side h2 by a
// veth. For each proposal set:
//   - the tunnel comes up, started by the appliance, or by both sides at once;
//   - the LAN and the branch network reach each other through it, both ways;
//   - traffic still passes after Libreswan rekeys the child SA, and after it rekeys the IKE SA.
//
// Needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (tools/vpp-dev, with strongSwan), Docker
// and root (nsenter).
func TestLiveIPsecInteropLibreswan(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	run := func(name string, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	sh := func(script string) (string, error) { return run("docker", "exec", ctr, "sh", "-c", script) }
	psh := func(script string) (string, error) { return run("docker", "exec", peerName, "sh", "-c", script) }
	must := func(what, script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", what, err, out)
		}
		return out
	}
	pmust := func(what, script string) string {
		t.Helper()
		out, err := psh(script)
		if err != nil {
			t.Fatalf("peer %s: %v\n%s", what, err, out)
		}
		return out
	}
	if _, err := sh("command -v charon-systemd"); err != nil {
		t.Skip("strongSwan missing in the VPP container (rebuild tools/vpp-dev)")
	}
	if out, err := run("docker", "build", "-q", "-t", peerImage, "../../../tools/vpp-dev/ipsec-peer"); err != nil {
		t.Fatalf("building the Libreswan peer: %v\n%s", err, out)
	}

	// The peer container, its veth to h2, and the hosts.
	_, _ = run("docker", "rm", "-f", peerName)
	if out, err := run("docker", "run", "-d", "--rm", "--privileged", "--network", "none", "--name", peerName, peerImage); err != nil {
		t.Fatalf("peer container: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", peerName).Run()
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `kill $(pgrep -x charon-systemd) 2>/dev/null; ip -n h2 link del v3a 2>/dev/null
			ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp; true`).Run()
	})
	pid := func(c string) string {
		out, err := run("docker", "inspect", "-f", "{{.State.Pid}}", c)
		if err != nil {
			t.Fatalf("pid of %s: %v %s", c, err, out)
		}
		return out
	}
	must("hosts", `set -e
		kill $(pgrep -x charon-systemd) 2>/dev/null || true
		for i in $(seq 50); do pgrep -x charon-systemd >/dev/null || break; sleep 0.1; done
		ip -n h2 link del v3a 2>/dev/null || true
		ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp
		ip -n h1 addr add 10.0.1.2/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1
		ip -n h2 addr add 10.0.2.2/24 dev veth-bp; ip netns exec h2 sysctl -qw net.ipv4.ip_forward=1`)
	if out, err := run("nsenter", "--net=/proc/"+pid(ctr)+"/root/run/netns/h2", "ip", "link", "add", "v3a", "type", "veth", "peer", "name", "v3b", "netns", pid(peerName)); err != nil {
		t.Fatalf("veth to the peer: %v %s", err, out)
	}
	must("h2 side", `set -e
		ip -n h2 addr add 10.0.3.1/24 dev v3a; ip -n h2 link set v3a up
		# Checksums finished on the veths: VPP encrypts what af_packet hands it as it is.
		for h in h1:veth-ap h2:veth-bp h2:v3a; do ip netns exec ${h%%:*} ethtool -K ${h#*:} tx off >/dev/null; done`)
	pmust("network", `set -e
		ip link set lo up; ip addr add 192.168.60.1/24 dev lo
		ip addr add 10.0.3.2/24 dev v3b; ip link set v3b up; ethtool -K v3b tx off >/dev/null
		ip route add default via 10.0.3.1`)

	// The appliance: a route-based tunnel to the peer, the LAN and the branch allowed both ways.
	const psk = "an-interop-pre-shared-key-for-libreswan"
	secrets := map[string]string{"secret://branch": psk}
	conn := appconfig.IPsecConnection{Name: "branch", RemoteAddr: "10.0.3.2", PSK: "secret://branch", Interface: "ipsec0",
		LocalTS: []string{"10.0.1.0/24"}, RemoteTS: []string{"192.168.60.0/24"}}
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "0.0.0.0/0", NextHop: "10.0.2.2"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}},
			{Name: "vpn", Interfaces: []string{"ipsec0"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan", "vpn"}, Action: policy.ActionAllow},
			{ID: "2", Name: "vpn in", Enabled: true, From: []string{"vpn"}, To: []string{"lan"}, Action: policy.ActionAllow},
		},
		NATRules: []policy.NATRule{{ID: "n1", Name: "masq", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}

	ping := func(ns, src, dst string) bool {
		_, err := sh(fmt.Sprintf("ip netns exec %s ping -c2 -W1 -I %s %s", ns, src, dst))
		return err == nil
	}
	peerPing := func() bool {
		_, err := psh("ping -c2 -W1 -I 192.168.60.1 10.0.1.2")
		return err == nil
	}
	diag := func() string {
		a, _ := sh(`swanctl --list-sas --uri unix:///run/vpp/charon.vici 2>&1; vppctl show ipsec sa | head -12; echo == appliance; tail -30 /srv/gc-ipsec/app/charon.log`)
		b, _ := psh(`ipsec trafficstatus; ip xfrm state | head -20; echo == peer; tail -30 /tmp/pluto.log`)
		return a + "\n" + b
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 100; i++ {
			if ok() {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("%s:\n%s", what, diag())
	}
	// pluto (re)started with one connection; auto=start makes Libreswan the initiator.
	startPeer := func(ike, esp, auto string) {
		t.Helper()
		pmust("pluto", `set -e
			ipsec whack --shutdown >/dev/null 2>&1 || true
			for i in $(seq 50); do pgrep -x pluto >/dev/null || break; sleep 0.1; done
			ip xfrm state flush; ip xfrm policy flush
			cat > /etc/ipsec.secrets <<'PEER'
10.0.3.2 10.0.2.1 : PSK "`+psk+`"
PEER
			cat > /etc/ipsec.conf <<'PEER'
config setup
  logfile=/tmp/pluto.log
conn branch
  keyexchange=ikev2
  authby=secret
  left=10.0.3.2
  leftid=10.0.3.2
  leftsubnet=192.168.60.0/24
  right=10.0.2.1
  rightid=10.0.2.1
  rightsubnet=10.0.1.0/24
  ike=`+ike+`
  esp=`+esp+`
  pfs=yes
  auto=`+auto+`
PEER
			rm -f /tmp/pluto.log
			ipsec pluto --config /etc/ipsec.conf
			for i in $(seq 50); do ipsec whack --status >/dev/null 2>&1 && break; sleep 0.1; done
			ipsec addconn --config /etc/ipsec.conf --autoall >/dev/null`)
	}
	tunnel := func(stage string) {
		t.Helper()
		waitFor(stage+": the LAN does not reach the branch network", func() bool { return ping("h1", "10.0.1.2", "192.168.60.1") })
		if !peerPing() {
			t.Fatalf("%s: the branch does not reach the LAN:\n%s", stage, diag())
		}
	}
	rekeys := func(stage string) {
		t.Helper()
		for _, what := range []string{"--rekey-child", "--rekey-ike"} {
			pmust(stage+" "+what, "ipsec whack "+what+" --name branch")
			time.Sleep(2 * time.Second)
			tunnel(stage + ", after " + what)
		}
	}

	// 1. AES-GCM-256 with ECP-384 and PFS; the appliance initiates, Libreswan answers.
	startPeer("aes_gcm256-sha2_384-dh20", "aes_gcm256-none-dh20", "add")
	conn.IKEProposal, conn.ESPProposal = "aes256gcm16-prfsha384-ecp384", "aes256gcm16-ecp384"
	cfg.VPN.IPsec = []appconfig.IPsecConnection{conn}
	_, r, _, _ := startAppliance(t, ctx, ctr, sock, must, secrets, cfg)
	tunnel("GCM/ECP-384, appliance initiates")
	rekeys("GCM/ECP-384")

	// 2. AES-CBC-256 with SHA-256 and MODP-2048, the common default of other vendors; both sides
	// start the tunnel, as two peers configured to start it do.
	conn.IKEProposal, conn.ESPProposal = "aes256-sha256-modp2048", "aes256-sha256-modp2048"
	cfg.VPN.IPsec = []appconfig.IPsecConnection{conn}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	startPeer("aes256-sha2_256-modp2048", "aes256-sha2_256-modp2048", "start")
	tunnel("CBC/SHA-256/MODP-2048, both initiating")
	if out, _ := psh("grep -c 'initiating IKEv2 connection' /tmp/pluto.log"); out == "0" || out == "" {
		t.Errorf("Libreswan did not initiate:\n%s", diag())
	}
	rekeys("CBC/SHA-256/MODP-2048")
}
