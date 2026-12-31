package hostroute

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestStaleTunnel: a tunnel no longer wanted is deleted only once no process holds it open.
// On the lab appliance, removing vpn.openvpn deleted ovpn0 under the running OpenVPN, which then
// spun on the dead descriptor and ignored SIGTERM: the commit failed and its rollback too.
func TestStaleTunnel(t *testing.T) {
	want := []Tunnel{{Name: "ovpn1"}}
	attached := uint32(unix.IFF_UP | unix.IFF_LOWER_UP)
	tun := func(a netlink.LinkAttrs) netlink.Link { return &netlink.Tuntap{LinkAttrs: a} }
	for _, c := range []struct {
		name  string
		link  netlink.Link
		stale bool
	}{
		{"unwanted, detached", tun(netlink.LinkAttrs{Name: "ovpn0", Alias: TunnelAlias, RawFlags: unix.IFF_UP}), true},
		{"unwanted, still attached", tun(netlink.LinkAttrs{Name: "ovpn0", Alias: TunnelAlias, RawFlags: attached}), false},
		{"wanted", tun(netlink.LinkAttrs{Name: "ovpn1", Alias: TunnelAlias}), false},
		{"not the agent's", tun(netlink.LinkAttrs{Name: "tun9"}), false},
		// The TLS copy's devices (ADR-0182) have carrier while up and no process holds them.
		{"unwanted copy device, up", &netlink.Vxlan{LinkAttrs: netlink.LinkAttrs{Name: TLSCopyIf, Alias: TunnelAlias, RawFlags: attached}}, true},
		{"unwanted sink, up", &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: TLSSinkIf, Alias: TunnelAlias, RawFlags: attached}}, true},
		{"someone else's vxlan", &netlink.Vxlan{LinkAttrs: netlink.LinkAttrs{Name: "vx0", RawFlags: attached}}, false},
	} {
		if got := staleTunnel(c.link, want); got != c.stale {
			t.Errorf("%s: stale %v, want %v", c.name, got, c.stale)
		}
	}
}

// TestSyncTLSCopyDevices (root): the TLS copy's VXLAN and dummy devices are made as specified,
// without IPv6 or forwarding and up; a second sync changes nothing; a device of the name that
// differs is replaced; unwanted, both go.
func TestSyncTLSCopyDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "gc-hr-" + hex.EncodeToString(b)
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Skipf("ip netns add: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", name).Run() })
	path := "/run/netns/" + name
	ip := func(args ...string) string {
		out, _ := exec.Command("ip", append([]string{"-n", name}, args...)...).CombinedOutput()
		return string(out)
	}
	sysctl := func(key string) string {
		out, _ := exec.Command("ip", "netns", "exec", name, "sysctl", "-n", key).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	check := func() {
		t.Helper()
		v := ip("-d", "link", "show", TLSCopyIf)
		for _, s := range []string{"vxlan id 4085", "local 127.0.0.1", "dstport 4789", "nolearning", "mtu 9000", TLSCopyMAC, "alias " + TunnelAlias, "UP"} {
			if !strings.Contains(v, s) {
				t.Fatalf("%s: no %q in\n%s", TLSCopyIf, s, v)
			}
		}
		if d := ip("-d", "link", "show", TLSSinkIf); !strings.Contains(d, "dummy") || !strings.Contains(d, "mtu 9000") || !strings.Contains(d, "UP") {
			t.Fatalf("%s:\n%s", TLSSinkIf, d)
		}
		for _, dev := range []string{TLSCopyIf, TLSSinkIf} {
			if v6, fw := sysctl("net.ipv6.conf."+dev+".disable_ipv6"), sysctl("net.ipv4.conf."+dev+".forwarding"); v6 != "1" || fw != "0" {
				t.Fatalf("%s: disable_ipv6 %s, forwarding %s", dev, v6, fw)
			}
		}
	}
	if err := SyncTunnels(path, TLSCopyTunnels()); err != nil {
		t.Fatal(err)
	}
	check()
	idx := ip("-o", "link", "show", TLSCopyIf)
	if err := SyncTunnels(path, TLSCopyTunnels()); err != nil {
		t.Fatal(err)
	}
	if again := ip("-o", "link", "show", TLSCopyIf); strings.Fields(again)[0] != strings.Fields(idx)[0] {
		t.Fatalf("the second sync recreated the device: %s then %s", idx, again)
	}
	// Someone changed it: the next sync puts it right.
	ip("link", "set", TLSCopyIf, "mtu", "1400")
	if err := SyncTunnels(path, TLSCopyTunnels()); err != nil {
		t.Fatal(err)
	}
	check()
	if err := SyncTunnels(path, nil); err != nil {
		t.Fatal(err)
	}
	if l := ip("link", "show"); strings.Contains(l, TLSCopyIf) || strings.Contains(l, TLSSinkIf) {
		t.Fatalf("still there:\n%s", l)
	}
	// A device of that name that is not the agent's is left alone.
	ip("link", "add", TLSSinkIf, "type", "dummy")
	if err := SyncTunnels(path, TLSCopyTunnels()); err == nil || !strings.Contains(err.Error(), "not the agent's") {
		t.Fatalf("foreign device: %v", err)
	}
}
