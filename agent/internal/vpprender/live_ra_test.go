package vpprender

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveRA checks the IPv6 router advertisements (DP-06, ADR-0074) on the dev VPP: sent from
// eth1's linux-cp device, they give h1 a SLAAC address and a default route through a router
// address VPP answers; a solicitation from h1 is punted to the device and answered with the
// DNS server and search domain; removing the configuration takes the route away.
func TestLiveRA(t *testing.T) {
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
	ns := liveNetns(t)
	h1 := strings.TrimSuffix(ns, "dataplane") + "h1"
	sh(`ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h1 -6 route flush proto ra 2>/dev/null; ip -n h1 -6 route del default 2>/dev/null
		ip netns exec h1 sysctl -qw net.ipv6.conf.veth-ap.accept_ra=2 net.ipv6.conf.veth-ap.autoconf=1`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h1 -6 route flush proto ra
			ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad`).Run()
	})

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
	}
	c.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"eth1"}}
	c.Network.RouterAdverts = []appconfig.RouterAdvert{{Interface: "eth1", SearchDomains: []string{"corp.example"}}}
	// Under a zone policy: the ACLs pass neighbor discovery both ways.
	c.Policy = &policy.Policy{SchemaVersion: 1, Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	srv := radv.New(radv.Options{Poll: 100 * time.Millisecond, Interfaces: r.RouterAdverts,
		Open: func(dev string) (radv.Conn, error) { return radv.Open(ns, dev) }})
	sctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { srv.Run(sctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })

	wait := func(what, script string, ok func(string) bool) string {
		t.Helper()
		var out string
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			out = sh(script)
			if ok(out) {
				return out
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %s", what, out)
			}
		}
	}
	// SLAAC address and default route from the first (unsolicited) advertisement.
	wait("SLAAC address", "ip -n h1 -6 addr show dev veth-ap scope global", func(s string) bool {
		// Past duplicate address detection: a tentative address cannot send.
		return strings.Contains(s, "inet6 2001:db8:1:0:") && strings.Contains(s, "dynamic") && !strings.Contains(s, "tentative")
	})
	route := wait("default route", "ip -n h1 -6 route show default", func(s string) bool { return strings.Contains(s, "proto ra") })
	f := strings.Fields(route)
	if len(f) < 3 || f[1] != "via" || !strings.HasPrefix(f[2], "fe80::") {
		t.Fatalf("default route %q", route)
	}
	// The router address the kernel advertised from is VPP's: it answers (intra-zone).
	sh("ip netns exec h1 ping -6 -c 2 -W 2 " + f[2] + "%veth-ap >/dev/null")

	// A solicitation from h1 reaches the device through VPP's punt and is answered with the
	// DNS server and search domain.
	var ra []byte
	err := netns.Do(h1, func() error {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.BindToDevice(fd, "veth-ap"); err != nil {
			return err
		}
		var flt unix.ICMPv6Filter
		for i := range flt.Data {
			flt.Data[i] = ^uint32(0)
		}
		flt.Data[134>>5] &^= 1 << (134 & 31)
		if err := unix.SetsockoptICMPv6Filter(fd, unix.SOL_ICMPV6, unix.ICMPV6_FILTER, &flt); err != nil {
			return err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255); err != nil {
			return err
		}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 6}); err != nil {
			return err
		}
		ifi, err := net.InterfaceByName("veth-ap")
		if err != nil {
			return err
		}
		to := &unix.SockaddrInet6{Addr: netip.MustParseAddr("ff02::2").As16(), ZoneId: uint32(ifi.Index)}
		if err := unix.Sendto(fd, []byte{133, 0, 0, 0, 0, 0, 0, 0}, 0, to); err != nil {
			return err
		}
		buf := make([]byte, 1500)
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		ra = buf[:n]
		return nil
	})
	if err != nil {
		t.Fatalf("solicitation: %v", err)
	}
	dns := netip.MustParseAddr("2001:db8:1::1").As16()
	if ra[0] != 134 || binary.BigEndian.Uint16(ra[6:]) != 1800 || !bytes.Contains(ra, append([]byte{25, 3, 0, 0, 0, 0, 0x07, 0x08}, dns[:]...)) || !bytes.Contains(ra, []byte("\x04corp\x07example\x00")) {
		t.Fatalf("advertisement %x", ra)
	}

	// Removing the configuration ceases: the route goes.
	if err := r.Apply(ctx, &appconfig.Config{Network: appconfig.Network{Interfaces: c.Network.Interfaces}, Policy: c.Policy}, nil); err != nil {
		t.Fatal(err)
	}
	wait("route withdrawn", "ip -n h1 -6 route show default", func(s string) bool { return !strings.Contains(s, "proto ra") })
}
