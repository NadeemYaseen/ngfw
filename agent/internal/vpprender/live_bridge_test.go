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
	// The BVI's input ACL must not judge what the appliance sends into the bridge: with the
	// intra-zone action deny, a host still reaches the bridge address (ACL plugin's L2 features
	// on the BVI, ADR-0176).
	plainDeny := *bridged
	pd := *bridged.Policy
	pd.Zones = []policy.Zone{{Name: "lan", Interfaces: []string{"lanbr"}, IntraZoneAction: policy.ActionDeny}}
	plainDeny.Policy = &pd
	converge(&plainDeny)
	if !ping("h1", "10.66.0.1") {
		t.Fatal("intra-zone deny: h1 cannot reach the bridge address")
	}
	// Filtering (ADR-0176): with lan's intra-zone action deny, h1 and h2 no longer reach each
	// other across the bridge, but still reach the bridge address. A rule from lan to lan lets
	// h1 ping h2 (the replies pass on both members) and not the other way round.
	filtering := *bridged
	filtering.Network.Bridges = []appconfig.Bridge{bridged.Network.Bridges[0]}
	filtering.Network.Bridges[0].Filtering = true
	pol := *bridged.Policy
	pol.Zones = []policy.Zone{{Name: "lan", Interfaces: []string{"lanbr"}, IntraZoneAction: policy.ActionDeny}}
	filtering.Policy = &pol
	converge(&filtering)
	if ping("h1", "10.66.0.12") {
		t.Fatal("filtering bridge: h1 reaches h2 though the intra-zone action is deny")
	}
	if !ping("h1", "10.66.0.1") {
		t.Fatal("filtering bridge: h1 cannot reach the bridge address")
	}
	pol2 := pol
	pol2.AddressObjects = []policy.AddressObject{{Name: "h2", Type: policy.AddressPrefix, Values: []string{"10.66.0.12/32"}}}
	pol2.ServiceObjects = []policy.ServiceObject{{Name: "ping", Protocol: policy.ProtoICMP}}
	pol2.Rules = []policy.Rule{{ID: "1", Name: "ping h2", Enabled: true, From: []string{"lan"}, To: []string{"lan"}, Dst: []string{"h2"},
		Services: []string{"ping"}, Action: policy.ActionAllow}}
	filtering.Policy = &pol2
	converge(&filtering)
	if !ping("h1", "10.66.0.12") {
		t.Fatal("filtering bridge: the rule does not let h1 ping h2")
	}
	if ping("h2", "10.66.0.11") {
		t.Fatal("filtering bridge: h2 pings h1 though no rule allows it")
	}
	converge(bridged) // filtering off: switched freely again
	if !ping("h2", "10.66.0.11") {
		t.Fatal("h2 cannot reach h1 after filtering was turned off")
	}

	// Dissolve: the ports return to L3, and the hosts are no longer switched together.
	routed := &appconfig.Config{}
	routed.Network.Interfaces = []appconfig.Interface{{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.66.0.1/24"}}}, {Name: "eth2"}}
	converge(routed)
	// h1 learned the BVI's MAC for 10.66.0.1; eth1 answers with its own now.
	if out, err := sh("ip -n h1 neigh flush all"); err != nil {
		t.Fatalf("neigh flush: %v %s", err, out)
	}
	if ping("h1", "10.66.0.12") {
		t.Fatal("h1 still reaches h2 after the bridge was removed")
	}
	if !ping("h1", "10.66.0.1") {
		t.Fatal("h1 cannot reach eth1's address after the bridge was removed")
	}
	converge(bridged) // and back
}
