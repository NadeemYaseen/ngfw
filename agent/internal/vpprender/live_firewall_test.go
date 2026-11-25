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
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveFirewall sends real traffic through VPP between the test hosts h1 (behind veth-a,
// zone lan) and h2 (behind veth-b, zone wan) of tools/vpp-dev (ADR-0027). It needs
// GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (the container name, gc-vpp).
func TestLiveFirewall(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// Test hosts: addresses, default routes, and listeners on tcp/5000 and 5001 that answer "hi".
	if out, err := sh(`for h in 1 2; do ip -n h$h addr flush dev veth-$( [ $h = 1 ] && echo a || echo b )p; done
		ip -n h1 addr add 10.0.1.2/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1
		ip -n h2 addr add 10.0.2.2/24 dev veth-bp; ip -n h2 route replace default via 10.0.2.1
		pkill -x nc 2>/dev/null; true`); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "pkill -x nc; ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp").Run()
	})
	for _, h := range []string{"h1", "h2"} {
		for _, port := range []string{"5000", "5001"} {
			cmd := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", h, "sh", "-c",
				"while :; do echo hi | nc -l -N -p "+port+" >/dev/null 2>&1; done")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("listener: %v %s", err, out)
			}
		}
	}
	ping := func(from, to string) bool {
		_, err := sh("ip netns exec " + from + " ping -c2 -W1 " + to)
		return err == nil
	}
	tcp := func(from, to, port string) bool {
		out, _ := sh("echo x | ip netns exec " + from + " nc -w2 -N " + to + " " + port)
		return strings.Contains(out, "hi")
	}

	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Disconnect()
	vpp, err := NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := func(open string) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{
			{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
			{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		}
		if open == "" {
			return c
		}
		c.Policy = &policy.Policy{SchemaVersion: 1,
			Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
			ServiceObjects: []policy.ServiceObject{{Name: "svc", Protocol: policy.ProtoTCP, Ports: open}},
			Rules: []policy.Rule{
				{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
				{ID: "2", Name: "publish", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"svc"}, Action: policy.ActionAllow},
			},
			Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
		return c
	}
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	type check struct {
		name string
		got  func() bool
		want bool
	}
	expect := func(stage string, cs []check) {
		t.Helper()
		for _, c := range cs {
			if got := c.got(); got != c.want {
				t.Errorf("%s: %s = %t, want %t", stage, c.name, got, c.want)
			}
		}
	}
	apply(&appconfig.Config{})
	apply(cfg(""))
	expect("no policy", []check{
		{"lan→wan ping", func() bool { return ping("h1", "10.0.2.2") }, true},
		{"wan→lan ping", func() bool { return ping("h2", "10.0.1.2") }, true},
	})
	apply(cfg("5000"))
	expect("policy, 5000 published", []check{
		{"lan→wan ping (replies via sessions)", func() bool { return ping("h1", "10.0.2.2") }, true},
		{"lan→wan tcp/5001", func() bool { return tcp("h1", "10.0.2.2", "5001") }, true},
		{"wan→lan ping", func() bool { return ping("h2", "10.0.1.2") }, false},
		{"wan→lan tcp/5000", func() bool { return tcp("h2", "10.0.1.2", "5000") }, true},
		{"wan→lan tcp/5001", func() bool { return tcp("h2", "10.0.1.2", "5001") }, false},
		{"lan→appliance ping", func() bool { return ping("h1", "10.0.1.1") }, true},
		{"wan→appliance ping", func() bool { return ping("h2", "10.0.2.1") }, true},
	})
	apply(cfg("5001")) // replaced in place
	expect("policy, 5001 published", []check{
		{"wan→lan tcp/5000", func() bool { return tcp("h2", "10.0.1.2", "5000") }, false},
		{"wan→lan tcp/5001", func() bool { return tcp("h2", "10.0.1.2", "5001") }, true},
		{"lan→wan tcp/5000", func() bool { return tcp("h1", "10.0.2.2", "5000") }, true},
	})
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	apply(cfg(""))
	expect("policy removed", []check{{"wan→lan ping", func() bool { return ping("h2", "10.0.1.2") }, true}})
	apply(&appconfig.Config{})
	if st, _ := vpp.Dump(ctx); len(st.ACLs)+len(st.Interfaces) != 0 {
		t.Fatalf("left behind: %d ACLs, %d interfaces", len(st.ACLs), len(st.Interfaces))
	}
}
