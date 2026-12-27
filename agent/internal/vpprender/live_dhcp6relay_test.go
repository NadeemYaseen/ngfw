package vpprender

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDHCPv6Relay checks the DHCPv6 relay (ENG-02, ADR-0133 addendum 2026-12-26) on the dev
// VPP: h1's client (dhcpcd, following the advertisement's M flag) solicits on eth1, VPP relays
// to a Kea DHCPv6 server on h2 (2001:db8:2::2, behind eth2) in a Relay-forward from eth1's
// address, under a zone policy that denies by default, and h1 gets a /128 from the pool of its
// own subnet, which Kea picks by the link-address. The DHCPv4 relay runs beside it.
func TestLiveDHCPv6Relay(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
		return string(out)
	}
	if strings.TrimSpace(sh("(command -v kea-dhcp6; command -v dhcpcd) | wc -l")) != "2" {
		t.Skip("kea-dhcp6 or dhcpcd missing in the dev container (tools/vpp-dev/Dockerfile)")
	}
	ns := liveNetns(t)
	const dir = "/tmp/gc-kea6-relay"
	stopAll := `dhcpcd -6 -x veth-ap >/dev/null 2>&1; pkill -x kea-dhcp6; pkill -x dhcpcd; sleep 0.5
		ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h1 -6 route flush proto ra 2>/dev/null
		ip -n h2 -6 addr del 2001:db8:2::2/64 dev veth-bp 2>/dev/null; ip -n h2 -6 route del 2001:db8:1::/64 2>/dev/null; true`
	sh(stopAll + "; rm -rf " + dir + " /var/lib/kea/kea-leases6.csv* /var/lib/dhcpcd/veth-ap.lease6; mkdir -p " + dir + " /run/kea /var/lib/kea /run/dhcpcd; chmod 750 /run/kea" +
		"; ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=0 net.ipv6.conf.veth-ap.autoconf=0" +
		"; ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace 2001:db8:1::/64 via 2001:db8:2::1" +
		// h2 sends complete UDP checksums: VPP's dhcpv6-proxy-to-client keeps a received buffer's checksum
		// offload flag and its old header offsets, so af_packet would corrupt the rewritten reply.
		"; ip netns exec h2 ethtool -K veth-bp tx off >/dev/null")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll+`
			ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=2 net.ipv6.conf.veth-ap.autoconf=1
			ip netns exec h2 ethtool -K veth-bp tx on >/dev/null`).Run()
	})
	// The "central" DHCPv6 server on h2 serves the LAN subnet; it answers relayed messages only.
	kea := `{"Dhcp6": {"interfaces-config": {"interfaces": ["veth-bp/2001:db8:2::2"]},
		"lease-database": {"type": "memfile", "persist": false},
		"preferred-lifetime": 300, "valid-lifetime": 600,
		"subnet6": [{"id": 1, "subnet": "2001:db8:1::/64", "pools": [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}]}],
		"loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "stdout"}], "severity": "DEBUG", "debuglevel": 40}]}}`
	sh("cat > " + dir + "/kea-dhcp6.conf <<'EOF'\n" + kea + "\nEOF")

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24", "2001:db8:2::1/64"}}},
	}
	c.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1", Mode: appconfig.RADHCPv6}}
	c.Network.DHCP.Relay = &appconfig.DHCPRelay{Interfaces: []string{"eth1"}, Servers: []string{"10.0.2.2", "2001:db8:2::2"}}
	c.Policy = &policy.Policy{SchemaVersion: 1, Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		if strings.Contains(err.Error(), "patch 0016 missing") {
			t.Skip("this VPP has no per-interface DHCP relay (patch 0016)")
		}
		t.Fatal(err)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	if st, _ := vpp.Dump(ctx); len(st.DHCPRelay) != 2 {
		t.Fatalf("read back: %v", st.DHCPRelay)
	}
	if out := sh("vppctl show dhcpv6 proxy"); !strings.Contains(out, "2001:db8:2::2") || !strings.Contains(out, "2001:db8:1::1") {
		t.Fatalf("DHCPv6 relay not configured: %s", out)
	}

	sh("ip netns exec h2 kea-dhcp6 -t " + dir + "/kea-dhcp6.conf >/dev/null")
	if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h2 kea-dhcp6 -c "+dir+"/kea-dhcp6.conf > "+dir+"/kea.log 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("kea: %v %s", err, o)
	}
	srv := radv.New(radv.Options{Poll: 100 * time.Millisecond, Interfaces: r.RouterAdverts,
		Open: func(dev string) (radv.Conn, error) { return radv.Open(ns, dev) }})
	sctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { srv.Run(sctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	_ = exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h2 timeout 40 tcpdump --immediate-mode -lni veth-bp -vv 'udp port 546 or udp port 547' > "+dir+"/tcpdump-h2.txt 2>&1").Run()
	_ = exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h1 timeout 40 tcpdump --immediate-mode -lni veth-ap -vve 'udp port 546 or udp port 547' > "+dir+"/tcpdump-h1.txt 2>&1").Run()
	sh("ip netns exec h1 dhcpcd -6 -b -f /dev/null -c /bin/true veth-ap >" + dir + "/dhcpcd.log 2>&1")

	var out string
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
		out = sh("ip -n h1 -6 addr show dev veth-ap scope global")
		if strings.Contains(out, "inet6 2001:db8:1::1") && strings.Contains(out, "/128") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no DHCPv6 lease through the relay: %s\nkea: %s\ndhcpcd: %s\ntcpdump: %s\nvpp: %s", out, sh("tail -20 "+dir+"/kea.log"),
				sh("tail -20 "+dir+"/dhcpcd.log"), sh("tail -6 "+dir+"/tcpdump-h2.txt; echo --- h1; tail -12 "+dir+"/tcpdump-h1.txt"), sh("vppctl show errors | grep -i dhcp; true"))
		}
	}
	// Kea saw a Relay-forward from eth1's address with eth1's address as link-address (VPP keeps
	// the client's source port, as for DHCPv4) and answered to it.
	// The capture's lines can trail the lease (one run in ten here they were not written yet when
	// h1 had its address), so wait for them a little.
	relayed := func(dump string) bool {
		return strings.Contains(dump, "2001:db8:1::1.546 > 2001:db8:2::2.547") &&
			strings.Contains(dump, "relay-fwd (linkaddr=2001:db8:1::1") && strings.Contains(dump, "2001:db8:2::2.547 > 2001:db8:1::1.547")
	}
	dump := sh("cat " + dir + "/tcpdump-h2.txt")
	for deadline := time.Now().Add(5 * time.Second); !relayed(dump) && time.Now().Before(deadline); dump = sh("cat " + dir + "/tcpdump-h2.txt") {
		time.Sleep(200 * time.Millisecond)
	}
	if !relayed(dump) {
		t.Errorf("relayed message not as expected:\n%s", dump)
	}

	// Relay off: VPP keeps no relay of either family.
	c.Network.DHCP.Relay = nil
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := vpp.Dump(ctx); len(st.DHCPRelay) != 0 {
		t.Fatalf("relay left behind: %v", st.DHCPRelay)
	}
}
