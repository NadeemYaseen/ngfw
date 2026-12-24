package vpprender

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveVRRPPair: two VPPs on one segment form an HA pair (DP-09, ADR-0122). The primary
// owns the virtual address; disabling its tracked interface hands the address to the
// secondary within a second (100 ms advertisements), and it comes back when the interface
// returns. A client keeps reaching the virtual address throughout, and the read-back shows
// no drift (the master's virtual address is VRRP's, not a configured address).
//
// Setup: tools/vpp-dev/vpp-dev.sh <debs>; GC_VPP_NAME=gc-vpp2 tools/vpp-dev/vpp-dev.sh <debs>;
// tools/vpp-dev/ha-pair.sh; then GENCORE_VPP_SOCKET, GENCORE_VPP_CONTAINER (gc-vpp) and
// GENCORE_VPP_SOCKET2 (gc-vpp2's socket).
func TestLiveVRRPPair(t *testing.T) {
	sock1, sock2, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_SOCKET2"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock1 == "" || sock2 == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET, GENCORE_VPP_SOCKET2 and GENCORE_VPP_CONTAINER not set (tools/vpp-dev/ha-pair.sh)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	connect := func(sock string) *GoVPP {
		conn, err := core.Connect(socketclient.NewVppClient(sock))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(conn.Disconnect)
		vpp, err := NewGoVPP(ctx, conn)
		if err != nil {
			t.Fatal(err)
		}
		return vpp
	}
	vpp1, vpp2 := connect(sock1), connect(sock2)
	r1 := New(Options{Ports: map[string]Port{"eth1": {Host: "ha1"}, "eth2": {Host: "veth-a"}}, Dataplane: func() (Dataplane, error) { return vpp1, nil }})
	r2 := New(Options{Ports: map[string]Port{"eth1": {Host: "ha2"}}, Dataplane: func() (Dataplane, error) { return vpp2, nil }})
	node := func(role, addr string, tracked bool) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{addr}}}}
		g := appconfig.VRRPGroup{Interface: "eth1", VRID: 7, VIPs: []string{"192.168.50.1/24"}, AdvertisementMS: 100}
		if role == appconfig.HAPrimary {
			c.Network.Interfaces = append(c.Network.Interfaces, appconfig.Interface{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}, Disabled: !tracked}})
			g.Track = []appconfig.VRRPTrack{{Interface: "eth2"}}
		}
		c.HA = appconfig.HA{Mode: "active-passive", Role: role, PeerAddr: "192.168.50.9", VRRP: []appconfig.VRRPGroup{g}}
		return c
	}
	apply := func(r *Renderer, c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	apply(r1, &appconfig.Config{})
	apply(r2, &appconfig.Config{})
	t.Cleanup(func() {
		_ = r1.Apply(context.Background(), &appconfig.Config{}, nil)
		_ = r2.Apply(context.Background(), &appconfig.Config{}, nil)
	})
	state := func(vpp *GoVPP) (string, int) {
		st, err := vpp.VRRPStatus(ctx)
		if err != nil || len(st) != 1 {
			return "", 0
		}
		return st[0].State, st[0].Adjusted
	}
	waitFor := func(what string, ok func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for time.Since(start) < 10*time.Second {
			if ok() {
				return time.Since(start)
			}
			time.Sleep(50 * time.Millisecond)
		}
		s1, a1 := state(vpp1)
		s2, a2 := state(vpp2)
		t.Fatalf("%s: node1 %s (%d), node2 %s (%d)", what, s1, a1, s2, a2)
		return 0
	}
	roles := func(m1, m2 string) func() bool {
		return func() bool {
			s1, _ := state(vpp1)
			s2, _ := state(vpp2)
			return s1 == m1 && s2 == m2
		}
	}
	// A client right after a transition may lose its first packet to ARP: up to three tries.
	ping := func() bool {
		for range 3 {
			if exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "netns", "exec", "hc", "ping", "-c", "1", "-W", "1", "192.168.50.1").Run() == nil {
				return true
			}
		}
		return false
	}

	apply(r1, node(appconfig.HAPrimary, "192.168.50.2/24", true))
	apply(r2, node(appconfig.HASecondary, "192.168.50.3/24", false))
	waitFor("primary master", roles(VRRPMaster, VRRPBackup))
	if !ping() {
		dbg, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", "vppctl -s /run/vpp/cli.sock show vrrp vr; vppctl -s /run/vpp/cli.sock show int addr; ip netns exec hc ping -c1 -W1 192.168.50.2; ip -n hc neigh; vppctl -s /run/vpp/cli.sock show errors").CombinedOutput()
		t.Fatalf("client cannot reach the virtual address:\n%s", dbg)
	}
	out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "-n", "hc", "neigh", "show", "192.168.50.1").Output()
	if !strings.Contains(string(out), "00:00:5e:00:01:07") {
		t.Fatalf("virtual address not on the virtual MAC: %s", out)
	}
	// linux-cp (lcp-sync) mirrors the virtual address to the master's eth1 in the data-plane
	// namespace, so the services there (DNS, DHCP) can answer on it (ADR-0122 §3).
	lcpHas := func() bool {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "-n", "dataplane", "-4", "addr", "show", "dev", "eth1").Output()
		return strings.Contains(string(out), "192.168.50.1/24")
	}
	waitFor("virtual address on the master's linux-cp device", lcpHas)
	// The master's dump shows the virtual address on eth1; it is not drift.
	for _, r := range []*Renderer{r1, r2} {
		if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
			t.Fatalf("drift on a settled pair: %v\n%s", err, plan(ops))
		}
	}
	st1, _ := vpp1.VRRPStatus(ctx)
	if st1[0].Priority != 200 || st1[0].Adjusted != 200 || st1[0].Tracked[0] != "eth2" {
		t.Fatalf("primary status %+v", st1)
	}

	// The tracked interface goes down: priority 50, the secondary (100) takes over.
	apply(r1, node(appconfig.HAPrimary, "192.168.50.2/24", false))
	took := waitFor("secondary takes over", roles(VRRPBackup, VRRPMaster))
	waitFor("virtual address gone from the backup's linux-cp device", func() bool { return !lcpHas() })
	if _, a := state(vpp1); a != 50 {
		t.Fatalf("adjusted priority %d", a)
	}
	t.Logf("takeover %v after the tracked interface went down", took)
	if took > 2*time.Second {
		t.Errorf("takeover took %v (100 ms advertisements)", took)
	}
	if !ping() {
		t.Fatal("client cannot reach the virtual address on the secondary")
	}
	if ops, err := r2.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("drift on the new master: %v\n%s", err, plan(ops))
	}

	// It comes back: the primary preempts.
	apply(r1, node(appconfig.HAPrimary, "192.168.50.2/24", true))
	waitFor("primary takes the group back", roles(VRRPMaster, VRRPBackup))
	if !ping() {
		t.Fatal("client cannot reach the virtual address after the primary returned")
	}

	// The primary stops (no HA): the secondary holds the address.
	apply(r1, &appconfig.Config{})
	waitFor("secondary alone", func() bool { s, _ := state(vpp2); return s == VRRPMaster })
	if !ping() {
		t.Fatal("client cannot reach the virtual address with the primary gone")
	}
}
