package vpprender

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveAFXDP: a data port taken with AF_XDP (ADR-0172), as on a machine without an IOMMU.
// eth1 is veth-a through AF_XDP, eth2 veth-b through af_packet. VPP forwards ping and TCP both
// ways, the read-back matches (VPP names the interface veth-a/<n>), and removing the port
// takes the XDP program off the kernel interface.
func TestLiveAFXDP(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	// VPP's kernel ports are in the container's namespace.
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", ctr).Output()
	if err != nil {
		t.Fatal(err)
	}
	vpp.HostNetns = "/proc/" + strings.TrimSpace(string(out)) + "/ns/net"

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a", XDP: true}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	// The kernel side starts down: the renderer must bring it up.
	sh("ip link set veth-a down")
	if err := r.Apply(ctx, cfg, nil); err != nil {
		if strings.Contains(err.Error(), "no af_xdp plugin") {
			t.Skip("this VPP has no af_xdp plugin")
		}
		t.Fatal(err)
	}
	ops, err := r.Resync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 0 {
		t.Fatalf("drift right after apply:\n%s", plan(ops))
	}
	hw := sh("vppctl -s /run/vpp/cli.sock show hardware-interfaces veth-a/0")
	if !strings.Contains(hw, "veth-a/0") {
		t.Fatalf("no AF_XDP interface veth-a/0 in VPP:\n%s\n%s", hw, sh("vppctl -s /run/vpp/cli.sock show interface"))
	}
	t.Logf("VPP: %s", firstLine(hw))
	if link := sh("ip -d link show veth-a"); !strings.Contains(link, "xdp") || !strings.Contains(link, ",UP") {
		t.Fatalf("veth-a: no XDP program or not up:\n%s", link)
	}
	if !ping("h1", "10.0.2.2") || !ping("h2", "10.0.1.2") {
		t.Fatalf("no ping through the AF_XDP port\n%s\n%s", sh("vppctl -s /run/vpp/cli.sock show errors"), sh("vppctl -s /run/vpp/cli.sock show interface"))
	}
	// TCP: h1's kernel hands veth-a partial checksums (veth's checksum offload), which XDP passes
	// on as they are; a NIC delivers whole ones. Turn the offload off for the test.
	sh("ip netns exec h1 ethtool -K veth-ap tx off")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "ip", "netns", "exec", "h1", "ethtool", "-K", "veth-ap", "tx", "on").Run()
	})
	if !tcp("h1", "10.0.2.2", "5000") || !tcp("h2", "10.0.1.2", "5000") {
		t.Fatalf("no TCP through the AF_XDP port\n%s", sh("vppctl -s /run/vpp/cli.sock show errors"))
	}

	// Removed: the kernel interface is the kernel's again, without the XDP program.
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if link := sh("ip -d link show veth-a"); strings.Contains(link, "prog/xdp") {
		t.Fatalf("XDP program left on veth-a:\n%s", link)
	}
	if strings.Contains(sh("vppctl -s /run/vpp/cli.sock show interface"), "veth-a/") {
		t.Fatal("AF_XDP interface left in VPP")
	}
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}
