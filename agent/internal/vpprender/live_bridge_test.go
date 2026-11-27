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

	"github.com/gencore/ngfw/pkg/policy"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveBridge bridges the two tools/vpp-dev ports on a real VPP (DP-05, ADR-0047): the test
// hosts h1 and h2 share one subnet across the bridge (switched, so they reach each other), the
// BVI answers on its address and passes the firewall like any interface, and dissolving the
// bridge returns the ports to L3. Needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER.
func TestLiveBridge(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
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
	ports := map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}
	r := New(Options{Ports: ports, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	converge := func(cfg *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		ops, err := r.Resync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(ops) != 0 {
			t.Fatalf("VPP drifted right after apply:\n%s", plan(ops))
		}
	}
	converge(&appconfig.Config{})
	if out, err := sh(`ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp
		ip -n h1 addr add 10.66.0.11/24 dev veth-ap; ip -n h2 addr add 10.66.0.12/24 dev veth-bp`); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	defer func() {
		_ = r.Apply(context.Background(), &appconfig.Config{}, nil)
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp").Run()
	}()
	ping := func(from, to string) bool {
		_, err := sh("ip netns exec " + from + " ping -c2 -W1 -i0.3 " + to)
		return err == nil
	}

	bridged := &appconfig.Config{}
	bridged.Network.Interfaces = []appconfig.Interface{{Name: "eth1"}, {Name: "eth2"}}
	bridged.Network.Bridges = []appconfig.Bridge{{Name: "lanbr", Members: []string{"eth1", "eth2"},
		IPConfig: appconfig.IPConfig{Addresses: []string{"10.66.0.1/24"}}}}
	bridged.Policy = &policy.Policy{SchemaVersion: 1, Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"lanbr"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	converge(bridged)
	if !ping("h1", "10.66.0.12") {
		t.Fatal("h1 cannot reach h2 across the bridge")
	}
	if !ping("h2", "10.66.0.1") {
		t.Fatal("h2 cannot reach the bridge address")
	}
	if bs, err := vpp.dumpBridges(ctx); err != nil || bs["lanbr"] == nil || len(bs["lanbr"].members) != 2 {
		t.Fatalf("bridge domain read back: %v %+v", err, bs)
	}
	// Dissolve: the ports return to L3, and the hosts are no longer switched together.
	routed := &appconfig.Config{}
	routed.Network.Interfaces = []appconfig.Interface{{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.66.0.1/24"}}}, {Name: "eth2"}}
	converge(routed)
	if ping("h1", "10.66.0.12") {
		t.Fatal("h1 still reaches h2 after the bridge was removed")
	}
	if !ping("h1", "10.66.0.1") {
		t.Fatal("h1 cannot reach eth1's address after the bridge was removed")
	}
	converge(bridged) // and back
}
