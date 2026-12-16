package vpprender

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDHCP6 checks stateful DHCPv6 (DP-06, ADR-0078) on the dev VPP: the router
// advertisement in mode dhcpv6 carries the M flag and no autonomous prefix, so h1's client
// (dhcpcd) asks the Kea server the renderer configured in the data-plane namespace. The
// Solicit to ff02::1:2 is punted through linux-cp under a zone policy that denies by default,
// Kea's reply returns through VPP, and h1 holds a /128 from the pool and no SLAAC address,
// with the DNS server and the search domain.
func TestLiveDHCP6(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, false)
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
	const dir = "/tmp/gc-kea6"
	stopAll := `dhcpcd -6 -x veth-ap >/dev/null 2>&1; pkill -x kea-dhcp6; pkill -x dhcpcd; sleep 0.5
		ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h1 -6 route flush proto ra 2>/dev/null; true`
	sh(stopAll + "; rm -rf " + dir + " /run/kea/kea6-ctrl-socket* /var/lib/kea/kea-leases6.csv* /var/lib/dhcpcd/veth-ap.lease6; mkdir -p " + dir + " /run/kea /var/lib/kea /run/dhcpcd; chmod 750 /run/kea" +
		"; ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=0 net.ipv6.conf.veth-ap.autoconf=0")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll+`
			ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=2 net.ipv6.conf.veth-ap.autoconf=1
			ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad`).Run()
	})

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
	}
	c.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"eth1"}}
	c.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1", Mode: appconfig.RADHCPv6}}
	c.Network.DHCP.Server6 = &appconfig.DHCPServer6{Subnets: []appconfig.DHCPSubnet6{{
		Interface: "eth1", Subnet: "2001:db8:1::/64", Pools: []string{"2001:db8:1::100-2001:db8:1::1ff"},
		SearchDomains: []string{"corp.example"},
	}}}
	c.Policy = &policy.Policy{SchemaVersion: 1, Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}

	// Kea with the rendered configuration in the test directory (Kea keeps leases only under
	// /var/lib/kea); kea-dhcp6 -t
	// accepts it in the namespace first (the agent's Validate).
	kea := render.Kea6{ConfigPath: dir + "/kea-dhcp6.conf", ControlSocket: "/run/kea/kea6-ctrl-socket"}
	out, err := kea.Render(&render.Context{Config: c, Net: render.NewNetInfo(c)})
	if err != nil || !out.Enabled {
		t.Fatalf("render: %v %+v", err, out)
	}
	if err := os.WriteFile(ns[:len(ns)-len("/run/netns/dataplane")]+dir+"/kea-dhcp6.conf", bytes.Replace(out.Files[0].Content, []byte(`"syslog"`), []byte(`"stdout"`), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	sh("ip netns exec dataplane kea-dhcp6 -t " + dir + "/kea-dhcp6.conf >/dev/null")
	if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec dataplane kea-dhcp6 -c "+dir+"/kea-dhcp6.conf > "+dir+"/kea.log 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("kea: %v %s", err, o)
	}

	srv := radv.New(radv.Options{Poll: 100 * time.Millisecond, Interfaces: r.RouterAdverts,
		Open: func(dev string) (radv.Conn, error) { return radv.Open(ns, dev) }})
	sctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { srv.Run(sctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })

	for _, n := range []string{"dataplane", "h1"} {
		_ = exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
			"ip netns exec "+n+" timeout 40 tcpdump -lni any -vv 'udp port 546 or udp port 547 or icmp6' > "+dir+"/tcpdump-"+n+".txt 2>&1").Run()
	}
	// dhcpcd follows the advertisement's M flag (no static configuration of DHCPv6).
	sh("ip netns exec h1 dhcpcd -6 -b -f /dev/null -c /bin/true -o domain_name_servers -o domain_search veth-ap >" + dir + "/dhcpcd.log 2>&1")
	wait := func(what, script string, ok func(string) bool) string {
		t.Helper()
		var out string
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			out = sh(script)
			if ok(out) {
				return out
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %s\nkea: %s\ndhcpcd: %s", what, out, sh("cat "+dir+"/kea.log | tail -20"), sh("cat "+dir+"/dhcpcd.log | tail -20")+sh("tail -30 "+dir+"/tcpdump-h1.txt; echo ---; tail -30 "+dir+"/tcpdump-dataplane.txt"))
			}
		}
	}
	addrs := wait("DHCPv6 address", "ip -n h1 -6 addr show dev veth-ap scope global", func(s string) bool {
		return strings.Contains(s, "inet6 2001:db8:1::1") && strings.Contains(s, "/128")
	})
	if strings.Contains(addrs, "/64") {
		t.Fatalf("SLAAC address under mode dhcpv6: %s", addrs)
	}
	wait("lease file", "cat /var/lib/kea/kea-leases6.csv", func(s string) bool { return strings.Contains(s, "2001:db8:1::1") })
	// The options in Kea's reply (dhcpcd asks for DNS and the search list, as clients do).
	wait("reply options", "grep -o 'dhcp6 reply.*' "+dir+"/tcpdump-h1.txt || true", func(s string) bool {
		return strings.Contains(s, "DNS-server 2001:db8:1::1") && strings.Contains(s, "DNS-search-list corp.example.")
	})
}
