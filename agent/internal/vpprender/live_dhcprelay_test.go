package vpprender

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDHCPRelay checks the DHCP relay (ENG-02, ADR-0133) on the dev VPP: h1's client
// (dhcpcd) broadcasts on eth1, VPP relays to a Kea DHCPv4 server on h2 (10.0.2.2, behind eth2)
// under a zone policy that denies by default, and h1 gets an address from the pool of its own
// subnet (selected by the relay agent information's link selection), with the router option.
func TestLiveDHCPRelay(t *testing.T) {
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
	if strings.TrimSpace(sh("(command -v kea-dhcp4; command -v dhcpcd) | wc -l")) != "2" {
		t.Skip("kea-dhcp4 or dhcpcd missing in the dev container (tools/vpp-dev/Dockerfile)")
	}
	const dir = "/tmp/gc-kea4-relay"
	stopAll := `dhcpcd -4 -x veth-ap >/dev/null 2>&1; dhcpcd -4 -x veth-cp >/dev/null 2>&1; pkill -x kea-dhcp4; pkill -x dhcpcd; sleep 0.5
		ip -n h4 addr flush dev veth-cp; true`
	sh(stopAll + "; rm -rf " + dir + " /var/lib/kea/kea-leases4.csv* /var/lib/dhcpcd/veth-ap.lease /var/lib/dhcpcd/veth-cp.lease; mkdir -p " + dir + " /run/kea /var/lib/kea /run/dhcpcd; chmod 750 /run/kea")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll).Run() })
	// The "central" DHCP server on h2 serves both LAN subnets; it answers relayed requests only.
	kea := `{"Dhcp4": {"interfaces-config": {"interfaces": ["veth-bp"], "dhcp-socket-type": "udp"},
		"lease-database": {"type": "memfile", "persist": false},
		"valid-lifetime": 600,
		"subnet4": [{"id": 1, "subnet": "10.0.1.0/24", "pools": [{"pool": "10.0.1.100 - 10.0.1.110"}],
			"option-data": [{"name": "routers", "data": "10.0.1.1"}]},
			{"id": 4, "subnet": "10.0.4.0/24", "pools": [{"pool": "10.0.4.100 - 10.0.4.110"}],
			"option-data": [{"name": "routers", "data": "10.0.4.1"}]}],
		"loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "stdout"}], "severity": "DEBUG", "debuglevel": 40}]}}`
	sh("cat > " + dir + "/kea-dhcp4.conf <<'EOF'\n" + kea + "\nEOF")
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.4.1/24"}}},
	}
	// Two relayed subnets: one relay address (eth1's), the link selection tells them apart.
	c.Network.DHCP.Relay = &appconfig.DHCPRelay{Interfaces: []string{"eth1", "eth3"}, Servers: []string{"10.0.2.2"}}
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
	if out := sh("vppctl show dhcp proxy"); !strings.Contains(out, "10.0.2.2") || !strings.Contains(out, "10.0.1.1") {
		t.Fatalf("relay not configured: %s", out)
	}

	// Kea after VPP has brought h2's link up (it opens no socket on a link that is down).
	sh("ip netns exec h2 kea-dhcp4 -t " + dir + "/kea-dhcp4.conf >/dev/null")
	if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h2 kea-dhcp4 -c "+dir+"/kea-dhcp4.conf > "+dir+"/kea.log 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("kea: %v %s", err, o)
	}

	_ = exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h2 timeout 40 tcpdump -lni veth-bp -vv 'udp port 67 or udp port 68' > "+dir+"/tcpdump-h2.txt 2>&1").Run()
	sh("ip netns exec h1 dhcpcd -4 -b -f /dev/null -c /bin/true veth-ap >" + dir + "/dhcpcd.log 2>&1")
	sh("ip netns exec h4 dhcpcd -4 -b -f /dev/null -c /bin/true veth-cp >" + dir + "/dhcpcd4.log 2>&1")
	for _, c := range []struct{ host, dev, subnet string }{{"h1", "veth-ap", "10.0.1."}, {"h4", "veth-cp", "10.0.4."}} {
		var out string
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			out = sh("ip -n " + c.host + " -4 addr show dev " + c.dev)
			if strings.Contains(out, "inet "+c.subnet+"10") || strings.Contains(out, "inet "+c.subnet+"110") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no lease in %s0/24 through the relay: %s\nkea: %s\ndhcpcd: %s\ntcpdump: %s\nvpp: %s", c.host, c.subnet, out, sh("tail -20 "+dir+"/kea.log"),
					sh("tail -20 "+dir+"/dhcpcd*.log"), sh("tail -40 "+dir+"/tcpdump-h2.txt"), sh("vppctl show errors | grep -i dhcp; true"))
			}
		}
	}
	// Kea saw the relay: the request came from the relay address, which is giaddr (VPP keeps the
	// client's source port 68), and answered to it.
	if dump := sh("cat " + dir + "/tcpdump-h2.txt"); !strings.Contains(dump, "10.0.1.1.68 > 10.0.2.2.67") || !strings.Contains(dump, "Gateway-IP 10.0.1.1") ||
		!strings.Contains(dump, "10.0.2.2.67 > 10.0.1.1.67") {
		t.Errorf("relayed request not as expected:\n%s", dump)
	}
	if route := sh("ip -n h1 route show default"); !strings.Contains(route, "via 10.0.1.1") {
		t.Errorf("router option not applied: %s", route)
	}

	// Relay off: VPP keeps no relay.
	c.Network.DHCP.Relay = nil
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := vpp.Dump(ctx); len(st.DHCPRelay) != 0 {
		t.Fatalf("relay left behind: %v", st.DHCPRelay)
	}
}
