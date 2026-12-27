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

// TestLiveDHCPv6RelayBesideServer is TestLiveDHCPRelayBesideServer for DHCPv6 (VPP patch 0016,
// ADR-0166): eth1 relays to the central Kea DHCPv6 on h2 while the appliance's own Kea DHCPv6
// (in the data-plane namespace, on eth3's linux-cp device) serves eth3. h1 gets an address
// from the central pool, h4 one from the local pool, whose Solicits VPP punted.
func TestLiveDHCPv6RelayBesideServer(t *testing.T) {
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
	const dir = "/tmp/gc-kea6-relay-server"
	stopAll := `dhcpcd -6 -x veth-ap >/dev/null 2>&1; dhcpcd -6 -x veth-cp >/dev/null 2>&1; pkill -x kea-dhcp6; pkill -x dhcpcd; sleep 0.5
		for h in "h1 veth-ap" "h4 veth-cp"; do set -- $h; ip -n $1 -6 addr flush dev $2 scope global; ip -n $1 -6 route flush proto ra 2>/dev/null; done
		ip -n h2 -6 addr del 2001:db8:2::2/64 dev veth-bp 2>/dev/null; ip -n h2 -6 route del 2001:db8:1::/64 2>/dev/null; true`
	sh(stopAll + "; rm -rf " + dir + " /var/lib/kea/kea-leases6.csv* /var/lib/dhcpcd/veth-ap.lease6 /var/lib/dhcpcd/veth-cp.lease6; mkdir -p " + dir + " /run/kea /var/lib/kea /run/dhcpcd; chmod 750 /run/kea" +
		"; ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=0 net.ipv6.conf.veth-ap.autoconf=0" +
		"; ip netns exec h4 sysctl -qw net.ipv6.conf.veth-cp.accept_ra=0 net.ipv6.conf.veth-cp.autoconf=0" +
		"; ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace 2001:db8:1::/64 via 2001:db8:2::1" +
		// As in TestLiveDHCPv6Relay: complete checksums from h2 for VPP's rewritten relay replies.
		"; ip netns exec h2 ethtool -K veth-bp tx off >/dev/null")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll+`
			ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=2 net.ipv6.conf.veth-ap.autoconf=1
			ip netns exec h4 sysctl -qw net.ipv6.conf.veth-cp.accept_ra=2 net.ipv6.conf.veth-cp.autoconf=1
			ip netns exec h2 ethtool -K veth-bp tx on >/dev/null`).Run()
	})
	logger := `"loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "stdout"}], "severity": "DEBUG", "debuglevel": 40}]`
	central := `{"Dhcp6": {"interfaces-config": {"interfaces": ["veth-bp/2001:db8:2::2"]},
		"lease-database": {"type": "memfile", "persist": false}, "preferred-lifetime": 300, "valid-lifetime": 600,
		"subnet6": [{"id": 1, "subnet": "2001:db8:1::/64", "pools": [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}]}], ` + logger + `}}`
	local := `{"Dhcp6": {"interfaces-config": {"interfaces": ["eth3"]},
		"lease-database": {"type": "memfile", "persist": false}, "preferred-lifetime": 300, "valid-lifetime": 600,
		"subnet6": [{"id": 4, "subnet": "2001:db8:4::/64", "interface": "eth3", "pools": [{"pool": "2001:db8:4::500 - 2001:db8:4::5ff"}]}], ` + logger + `}}`
	sh("cat > " + dir + "/central.conf <<'EOF'\n" + central + "\nEOF")
	sh("cat > " + dir + "/local.conf <<'EOF'\n" + local + "\nEOF")

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24", "2001:db8:2::1/64"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.4.1/24", "2001:db8:4::1/64"}}},
	}
	c.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1", Mode: appconfig.RADHCPv6}, {Interface: "eth3", Mode: appconfig.RADHCPv6}}
	c.Network.DHCP.Relay = &appconfig.DHCPRelay{Interfaces: []string{"eth1"}, Servers: []string{"2001:db8:2::2"}}
	c.Network.DHCP.Server6 = &appconfig.DHCPServer6{Subnets: []appconfig.DHCPSubnet6{{
		Interface: "eth3", Subnet: "2001:db8:4::/64", Pools: []string{"2001:db8:4::500-2001:db8:4::5ff"}}}}
	c.Policy = &policy.Policy{SchemaVersion: 1, Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1", "eth3"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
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
	if st, _ := vpp.Dump(ctx); len(st.DHCPRelayItfs) != 1 || !st.DHCPRelayItfs[DHCPRelayItf{Interface: "eth1", V6: true}] {
		t.Fatalf("relay interfaces: %v", st.DHCPRelayItfs)
	}

	kea := func(netns, conf string) {
		sh("ip netns exec " + netns + " kea-dhcp6 -t " + dir + "/" + conf + " >/dev/null")
		if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
			"ip netns exec "+netns+" kea-dhcp6 -c "+dir+"/"+conf+" > "+dir+"/"+conf+".log 2>&1").CombinedOutput(); err != nil {
			t.Fatalf("kea %s: %v %s", conf, err, o)
		}
	}
	kea("h2", "central.conf")
	// Kea binds eth3's link-local address: not while duplicate address detection holds it.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		out := sh("ip -n dataplane -6 addr show dev eth3 scope link")
		if strings.Contains(out, "inet6 fe80") && !strings.Contains(out, "tentative") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eth3 has no usable link-local address: %s", out)
		}
	}
	kea("dataplane", "local.conf")
	srv := radv.New(radv.Options{Poll: 100 * time.Millisecond, Interfaces: r.RouterAdverts,
		Open: func(dev string) (radv.Conn, error) { return radv.Open(ns, dev) }})
	sctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { srv.Run(sctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	time.Sleep(time.Second)

	sh("ip netns exec h1 dhcpcd -6 -b -f /dev/null -c /bin/true veth-ap >" + dir + "/dhcpcd1.log 2>&1")
	sh("ip netns exec h4 dhcpcd -6 -b -f /dev/null -c /bin/true veth-cp >" + dir + "/dhcpcd4.log 2>&1")
	for _, h := range []struct{ host, dev, want string }{
		{"h1", "veth-ap", "inet6 2001:db8:1::1"}, // ::100-::1ff from the central server, relayed
		{"h4", "veth-cp", "inet6 2001:db8:4::5"}, // ::500-::5ff from the local server, punted
	} {
		var out string
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			out = sh("ip -n " + h.host + " -6 addr show dev " + h.dev + " scope global")
			if strings.Contains(out, h.want) && strings.Contains(out, "/128") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no DHCPv6 lease: %s\ncentral: %s\nlocal: %s\ndhcpcd: %s\nvpp: %s", h.host, out,
					sh("tail -20 "+dir+"/central.conf.log"), sh("tail -20 "+dir+"/local.conf.log"),
					sh("tail -n 20 "+dir+"/dhcpcd*.log"), sh("vppctl show errors | grep -i dhcp; true"))
			}
		}
	}
	if errs := sh("vppctl show errors | grep -i 'not a relay interface'; true"); !strings.Contains(errs, "punted") {
		t.Errorf("no punted Solicit counted: %s", errs)
	}
}
