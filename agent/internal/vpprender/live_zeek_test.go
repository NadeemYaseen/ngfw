package vpprender

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveZeekMirror checks the Zeek sensor's mirror on the dev VPP (IDS-10, ADR-0126): the
// renderer creates gc-zeek in the dataplane netns and mirrors the monitored zone into it, next
// to the IDS mirror of the same interface, and packets from h1 reach it. Needs
// GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (tools/vpp-dev/vpp-dev.sh).
func TestLiveZeekMirror(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET or GENCORE_VPP_CONTAINER not set")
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
	sh := func(cmd string) string {
		out, err := exec.Command("docker", "exec", ctr, "sh", "-c", cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		return string(out)
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "dmz", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "r1", Name: "lan to dmz", Enabled: true, From: []string{"lan"}, To: []string{"dmz"}, Action: policy.ActionAllow, IPSProfile: "watch"}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	c.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "watch", Mode: "ids"}}
	c.Security.Zeek = appconfig.Zeek{Enabled: true, Zones: []string{"lan"}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("drift after apply (%v):\n%s", err, plan(ops))
	}
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Zeek.Enabled || len(st.Zeek.Mirror) != 1 || !st.Zeek.Mirror["eth1"] {
		t.Fatalf("zeek mirror read back: %+v", st.Zeek)
	}
	if !st.IDS.Mirror["eth1"] && st.IPS.Steer["eth1"] == SteerOff {
		t.Fatalf("eth1 is not inspected next to the Zeek mirror: ids %+v ips %+v", st.IDS, st.IPS)
	}
	t.Logf("span:\n%s", sh("vppctl -s /run/vpp/cli.sock show interface span"))

	sh("ip netns exec dataplane ip link set gc-zeek up")
	rx := func() int {
		m := regexp.MustCompile(`RX:.*\n\s*\d+\s+(\d+)`).FindStringSubmatch(sh("ip -n dataplane -s link show gc-zeek"))
		if m == nil {
			t.Fatal("no RX counters for gc-zeek")
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	sh("ip -n h1 addr replace 10.0.1.2/24 dev veth-ap")
	before := rx()
	sh("ip netns exec h1 ping -c 5 -i 0.2 -W 1 10.0.1.1 || true")
	if got := rx() - before; got < 5 {
		t.Fatalf("gc-zeek received %d packets for 5 pings to the interface (want at least 5: requests in, replies out)", got)
	}

	// Off: the TAP goes, the IDS mirror stays.
	c.Security.Zeek.Enabled = false
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if st, err = vpp.Dump(ctx); err != nil || st.Zeek.Enabled || len(st.Zeek.Mirror) != 0 {
		t.Fatalf("zeek left (%v): %+v", err, st.Zeek)
	}
	if out, _ := exec.Command("docker", "exec", ctr, "ip", "-n", "dataplane", "link", "show", "gc-zeek").CombinedOutput(); !regexp.MustCompile(`does not exist|Cannot find`).Match(out) {
		t.Fatalf("gc-zeek still in the netns: %s", out)
	}
}
