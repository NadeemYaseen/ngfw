package vpprender

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveDHCPLeaseDNS checks that the DNS servers of a WAN DHCP lease are read back from VPP
// (ADR-0151): eth2 is a DHCP client of a Kea server on h2 that offers two DNS servers, and the
// renderer reports both for eth2 after its read-back.
func TestLiveDHCPLeaseDNS(t *testing.T) {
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
	if strings.TrimSpace(sh("command -v kea-dhcp4 | wc -l")) != "1" {
		t.Skip("kea-dhcp4 missing in the dev container (tools/vpp-dev/Dockerfile)")
	}
	const dir = "/tmp/gc-kea4-wan"
	stop := "pkill -x kea-dhcp4; sleep 0.5; true"
	sh(stop + "; rm -rf " + dir + " /var/lib/kea/kea-leases4.csv*; mkdir -p " + dir + " /run/kea /var/lib/kea; chmod 750 /run/kea")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", stop).Run() })
	// The ISP: h2 (10.0.2.2) leases eth2 an address, a router and two DNS servers.
	kea := `{"Dhcp4": {"interfaces-config": {"interfaces": ["veth-bp"]},
		"lease-database": {"type": "memfile", "persist": false},
		"valid-lifetime": 600,
		"subnet4": [{"id": 2, "subnet": "10.0.2.0/24", "pools": [{"pool": "10.0.2.100 - 10.0.2.110"}],
			"option-data": [{"name": "routers", "data": "10.0.2.2"}, {"name": "domain-name-servers", "data": "198.51.100.53, 192.0.2.53"}]}]}}`
	sh("cat > " + dir + "/kea-dhcp4.conf <<'EOF'\n" + kea + "\nEOF")
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{DHCPClient: true}},
	}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
		"ip netns exec h2 kea-dhcp4 -c "+dir+"/kea-dhcp4.conf > "+dir+"/kea.log 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("kea: %v %s", err, o)
	}
	want := []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("192.0.2.53")}
	var got map[string][]netip.Addr
	for deadline := time.Now().Add(45 * time.Second); ; time.Sleep(2 * time.Second) {
		if _, err := r.Resync(ctx); err != nil {
			t.Fatal(err)
		}
		if got = r.DHCPDNS(); slices.Equal(got["eth2"], want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lease DNS servers: %v\nvpp: %s\nkea: %s", got, sh("vppctl show dhcp client verbose"), sh("tail -20 "+dir+"/kea.log"))
		}
	}
	t.Logf("eth2's lease: DNS %v", got["eth2"])
}
