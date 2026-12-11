package vpprender

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/macmap"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDevices: a rule by MAC address (FW-13, ADR-0072) blocks the device once VPP has seen
// it, and follows it to a new address within 5 s, as the agent's 2 s loop does.
func TestLiveDevices(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	mac := sh("cat /sys/class/net/veth-ap/address 2>/dev/null || ip netns exec h1 cat /sys/class/net/veth-ap/address")
	devices := macmap.New(macmap.Options{Neighbors: func(ctx context.Context) ([]macmap.Binding, error) {
		ns, err := vpp.Neighbors(ctx)
		var out []macmap.Binding
		for _, n := range ns {
			out = append(out, macmap.Binding{MAC: n.MAC, Addr: n.Addr})
		}
		return out, err
	}})
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, MAC: devices.Lookup,
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AddressObjects: []policy.AddressObject{{Name: "tablet", Type: policy.AddressMAC, Values: []string{strings.ToUpper(mac)}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "tablet offline", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Src: []string{"tablet"}, Action: policy.ActionDeny},
			{ID: "2", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })

	// blockedWithin sends traffic (VPP learns the neighbor from its ARP), runs the agent's 2 s
	// loop until the rule follows the device, then checks a new connection is refused. Open
	// connections keep their session, as with any rule change.
	blockedWithin := func(stage, addr string) {
		t.Helper()
		start := time.Now()
		_ = ping("h1", "10.0.2.2")
		holds := func() bool {
			return slices.ContainsFunc(devices.Lookup(mac), func(a netip.Addr) bool { return a.String() == addr })
		}
		for !devices.Refresh(ctx, r.MACs()) || !holds() {
			if time.Since(start) > 15*time.Second {
				t.Fatalf("%s: device never seen at %s (addresses %v)", stage, addr, devices.Lookup(mac))
			}
			time.Sleep(2 * time.Second)
		}
		if _, err := r.Resync(ctx); err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		t.Logf("%s: rule follows the device after %v", stage, d.Round(100*time.Millisecond))
		if d > 5*time.Second {
			t.Errorf("%s: took %v, want within 5 s", stage, d)
		}
		if tcp("h1", "10.0.2.2", "5000") {
			t.Errorf("%s: new connection from the device allowed", stage)
		}
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("device blocked before it was seen")
	}
	blockedWithin("first seen", "10.0.1.2")
	// The device gets a new address.
	sh("ip -n h1 addr flush dev veth-ap; ip -n h1 addr add 10.0.1.3/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1")
	blockedWithin("new address", "10.0.1.3")
	if got := devices.Lookup(mac); len(got) != 2 {
		t.Errorf("addresses %v, want the old (kept for a while) and the new", got)
	}
}
