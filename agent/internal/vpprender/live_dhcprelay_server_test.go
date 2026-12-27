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

// TestLiveDHCPRelayBesideServer checks the per-interface relay (VPP patch 0016, ADR-0166) on
// the dev VPP: eth1 relays to the central Kea on h2 while the appliance's own Kea (in the
// data-plane namespace, on eth3's linux-cp device) serves eth3. Before the patch VPP took
// every DHCP request once a relay existed, and dropped those of the other interfaces.
//   - h1 (eth1) gets its lease through the relay, from the central server's pool;
//   - h4 (eth3) gets its lease from the local server's pool: VPP punted its requests;
//   - with the relay removed, a new h4 client still gets a lease (no restart of VPP).
func TestLiveDHCPRelayBesideServer(t *testing.T) {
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
	const dir = "/tmp/gc-kea4-relay-server"
	stopAll := `dhcpcd -4 -x veth-ap >/dev/null 2>&1; dhcpcd -4 -x veth-cp >/dev/null 2>&1; pkill -x kea-dhcp4; pkill -x dhcpcd; sleep 0.5
		ip -n h1 addr flush dev veth-ap; ip -n h4 addr flush dev veth-cp; true`
	sh(stopAll + "; rm -rf " + dir + " /var/lib/kea/kea-leases4.csv* /var/lib/dhcpcd/veth-ap.lease /var/lib/dhcpcd/veth-cp.lease; mkdir -p " + dir + " /run/kea /var/lib/kea /run/dhcpcd; chmod 750 /run/kea")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll).Run() })
	// The central server answers relayed requests (pool .100-.110); the local one serves eth3
	// directly (pool .150-.160), so each lease shows which server gave it.
	logger := `"loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "stdout"}], "severity": "DEBUG", "debuglevel": 40}]`
	central := `{"Dhcp4": {"interfaces-config": {"interfaces": ["veth-bp"], "dhcp-socket-type": "udp"},
		"lease-database": {"type": "memfile", "persist": false}, "valid-lifetime": 600,
		"subnet4": [{"id": 1, "subnet": "10.0.1.0/24", "pools": [{"pool": "10.0.1.100 - 10.0.1.110"}],
			"option-data": [{"name": "routers", "data": "10.0.1.1"}]}], ` + logger + `}}`
	local := `{"Dhcp4": {"interfaces-config": {"interfaces": ["eth3"]},
		"lease-database": {"type": "memfile", "persist": false}, "valid-lifetime": 600,
		"subnet4": [{"id": 4, "subnet": "10.0.4.0/24", "interface": "eth3", "pools": [{"pool": "10.0.4.150 - 10.0.4.160"}],
			"option-data": [{"name": "routers", "data": "10.0.4.1"}]}], ` + logger + `}}`
	sh("cat > " + dir + "/central.conf <<'EOF'\n" + central + "\nEOF")
	sh("cat > " + dir + "/local.conf <<'EOF'\n" + local + "\nEOF")

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.4.1/24"}}},
	}
	c.Network.DHCP.Relay = &appconfig.DHCPRelay{Interfaces: []string{"eth1"}, Servers: []string{"10.0.2.2"}}
	c.Network.DHCP.Server = &appconfig.DHCPServer{Subnets: []appconfig.DHCPSubnet{
		{Interface: "eth3", Subnet: "10.0.4.0/24", Pools: []string{"10.0.4.150-10.0.4.160"}}}}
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
	if out := sh("vppctl show dhcp proxy relay-interfaces"); !strings.Contains(out, "DHCPv4: only these interfaces relay") {
		t.Fatalf("relay interfaces: %s", out)
	}

	// Both servers after VPP has brought the links up (Kea opens no socket on a link that is down).
	kea := func(ns, conf string) {
		sh("ip netns exec " + ns + " kea-dhcp4 -t " + dir + "/" + conf + " >/dev/null")
		if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
			"ip netns exec "+ns+" kea-dhcp4 -c "+dir+"/"+conf+" > "+dir+"/"+conf+".log 2>&1").CombinedOutput(); err != nil {
			t.Fatalf("kea %s: %v %s", conf, err, o)
		}
	}
	kea("h2", "central.conf")
	kea("dataplane", "local.conf")
	time.Sleep(time.Second)

	lease := func(host, dev string, want ...string) {
		t.Helper()
		var out string
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			out = sh("ip -n " + host + " -4 addr show dev " + dev)
			for _, w := range want {
				if strings.Contains(out, "inet "+w) {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no lease %s*: %s\ncentral: %s\nlocal: %s\ndhcpcd: %s\nvpp: %s", host, want, out,
					sh("tail -20 "+dir+"/central.conf.log"), sh("tail -20 "+dir+"/local.conf.log"),
					sh("tail -n 20 "+dir+"/dhcpcd*.log"), sh("vppctl show errors | grep -i dhcp; true"))
			}
		}
	}
	sh("ip netns exec h1 dhcpcd -4 -b -f /dev/null -c /bin/true veth-ap >" + dir + "/dhcpcd1.log 2>&1")
	sh("ip netns exec h4 dhcpcd -4 -b -f /dev/null -c /bin/true veth-cp >" + dir + "/dhcpcd4.log 2>&1")
	lease("h1", "veth-ap", "10.0.1.10", "10.0.1.110") // .100-.110 from the central server, relayed
	lease("h4", "veth-cp", "10.0.4.15", "10.0.4.160") // .150-.160 from the local server, punted
	if errs := sh("vppctl show errors | grep -i 'not a relay interface'; true"); !strings.Contains(errs, "punted") {
		t.Errorf("no punted request counted: %s", errs)
	}

	// Relay off: the local server still gets new requests, without a VPP restart (before patch
	// 0016 the DHCP port stayed with the relay until then).
	sh("dhcpcd -4 -x veth-cp >/dev/null 2>&1; sleep 0.5; ip -n h4 addr flush dev veth-cp; rm -f /var/lib/dhcpcd/veth-cp.lease; true")
	c.Network.DHCP.Relay = nil
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := vpp.Dump(ctx); len(st.DHCPRelay) != 0 || len(st.DHCPRelayItfs) != 0 {
		t.Fatalf("relay left behind: %v %v", st.DHCPRelay, st.DHCPRelayItfs)
	}
	sh("ip netns exec h4 dhcpcd -4 -b -f /dev/null -c /bin/true veth-cp >" + dir + "/dhcpcd4b.log 2>&1")
	lease("h4", "veth-cp", "10.0.4.15", "10.0.4.160")
}
