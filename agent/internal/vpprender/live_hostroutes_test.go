package vpprender

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// liveNetns is the data-plane namespace of the tools/vpp-dev container, as the host sees it.
func liveNetns(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", os.Getenv("GENCORE_VPP_CONTAINER")).Output()
	if err != nil {
		t.Fatal(err)
	}
	return "/proc/" + strings.TrimSpace(string(out)) + "/root/run/netns/dataplane"
}

// TestLiveHostRoutes: the appliance's own traffic follows the static routes (DP-14, ADR-0026
// addendum 2026-12-04). A partner network (198.51.100.0/24, on h2's loopback) lies behind h2;
// a process in the data-plane namespace reaches it only through the mirrored kernel route.
func TestLiveHostRoutes(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := sh("ip -n h2 addr replace 198.51.100.1/32 dev lo"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "ip", "-n", "h2", "addr", "del", "198.51.100.1/32", "dev", "lo").Run()
	})
	ns := liveNetns(t)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(ns, want, rules)
		}})
	cfg := func(withRoute bool) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{
			{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
			{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		}
		if withRoute {
			c.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "198.51.100.0/24", NextHop: "10.0.2.2"}, {Prefix: "203.0.113.0/24", Blackhole: true}}
		}
		return c
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg(false), nil); err != nil {
		t.Fatal(err)
	}
	reach := func() bool {
		_, err := sh("ip netns exec dataplane ping -c2 -W1 198.51.100.1")
		return err == nil
	}
	if reach() {
		t.Fatal("the namespace reaches the partner network without a route")
	}

	if err := r.Apply(ctx, cfg(true), nil); err != nil {
		t.Fatal(err)
	}
	if e := r.Status().HostRoutesError; e != "" {
		t.Fatalf("host routes: %s", e)
	}
	kernel, _ := sh("ip -n dataplane route show proto 247")
	t.Logf("kernel routes:\n%s", kernel)
	if !strings.Contains(kernel, "198.51.100.0/24 via 10.0.2.2 dev eth2") || !strings.Contains(kernel, "blackhole 203.0.113.0/24") {
		t.Fatalf("kernel routes:\n%s", kernel)
	}
	if !reach() {
		t.Fatal("the namespace does not reach the partner network through the mirrored route")
	}
	// linux-cp copies the kernel route back into VPP; the agent's route stays in charge, and the
	// renderer does not see the copy as drift.
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("resync: %v %v", err, ops)
	}

	if err := r.Apply(ctx, cfg(false), nil); err != nil {
		t.Fatal(err)
	}
	if kernel, _ := sh("ip -n dataplane route show proto 247"); kernel != "" {
		t.Fatalf("kernel routes left:\n%s", kernel)
	}
	if fib, _ := sh("vppctl show ip fib 198.51.100.0/24"); strings.Contains(fib, "10.0.2.2") {
		t.Fatalf("route left in VPP:\n%s", fib)
	}
}
