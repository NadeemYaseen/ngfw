package vpprender

import (
	"context"
	"os"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveVPP reconciles against a real VPP (ADR-0026 §6). It runs only when
// GENCORE_VPP_SOCKET names the binary API socket of a disposable VPP that has kernel
// interfaces veth-a and veth-b (tools/vpp-dev/vpp-dev.sh sets one up). It changes that VPP.
func TestLiveVPP(t *testing.T) {
	sock := os.Getenv("GENCORE_VPP_SOCKET")
	if sock == "" {
		t.Skip("GENCORE_VPP_SOCKET not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Disconnect()
	vpp, err := NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	livePorts := map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}

	// The real renderer path: apply, read back, repeat until VPP matches.
	applied := 0
	r := New(Options{Ports: livePorts, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	converge := func(cfg *appconfig.Config) []Op {
		t.Helper()
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		applied = r.Status().Operations
		ops, err := r.Resync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(ops) != 0 {
			t.Fatalf("VPP drifted right after apply:\n%s", plan(ops))
		}
		return []Op{}
	}

	cfg := demoConfig()
	cfg.Network.Interfaces[2].DHCPClient = false
	cfg.Network.Interfaces[2].Addresses = []string{"10.0.2.1/24"}
	converge(&appconfig.Config{}) // start clean
	converge(cfg)
	t.Logf("initial apply: %d operations", applied)

	// VRF move, VLAN re-creation, route and address changes.
	next := demoConfig()
	next.Network.Interfaces[2].Addresses = []string{"10.0.2.1/24"}
	next.Network.Interfaces[2].DHCPClient = false
	next.Network.Interfaces[2].MTU = 1400
	next.Network.VRFs = append(next.Network.VRFs, appconfig.VRF{Name: "red", TableID: 7})
	next.Network.Interfaces[1].VRF = "red"
	next.Network.Interfaces[1].Disabled = true
	next.Network.VLANs[0].ID = 30
	next.Network.StaticRoutes = []appconfig.StaticRoute{
		{Prefix: "0.0.0.0/0", NextHop: "10.0.1.254", VRF: "red"},
		{Prefix: "2001:db8:99::/48", Blackhole: true},
		{Prefix: "192.0.2.0/24", Interface: "eth2", NextHop: "10.0.2.254", Metric: 3},
	}
	converge(next)
	converge(cfg)
	converge(cfg)
	if n := applied; n != 0 {
		t.Fatalf("second reconcile not idempotent: %d operations", n)
	}

	// DHCP client on, then teardown leaves no owned objects.
	dhcpCfg := demoConfig()
	converge(dhcpCfg)
	converge(&appconfig.Config{})
	st, _ := vpp.Dump(ctx)
	if len(st.Interfaces)+len(st.Routes)+len(st.Tables) != 0 {
		t.Fatalf("left behind: %+v", st)
	}
}
