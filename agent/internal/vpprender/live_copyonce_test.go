package vpprender

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// IDS between two inspected zones (IDS-11): gsteer sends Suricata one copy of each packet, at
// the interface it arrives on, not a second one where it leaves through the other inspected
// interface (GSTEER_BUFFER_F_DONE). SPAN, the fallback without gsteer, mirrors both
// interfaces' rx and tx and so sends such traffic twice (ADR-0033 addendum 2026-12-27).
//
// Needs GENCORE_VPP_CONTAINER (tools/vpp-dev/vpp-dev.sh) with gsteer. A tc redirect echoes the
// copies as Suricata would, so gsteer counts Suricata as healthy and sends copies.
func TestLiveIPSCopyOnce(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if s, err := vpp.SteerStatus(ctx); err != nil || s == nil {
		t.Skipf("this VPP has no gsteer: %v", err)
	}
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "detect", Mode: "ids"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "dmz", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan to dmz", Enabled: true, From: []string{"lan"}, To: []string{"dmz"}, Action: policy.ActionAllow, IPSProfile: "detect"},
			{ID: "2", Name: "dmz to lan", Enabled: true, From: []string{"dmz"}, To: []string{"lan"}, Action: policy.ActionAllow, IPSProfile: "detect"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = sh("ip netns exec dataplane tc qdisc del dev " + IPSTxHostIf + " clsact 2>/dev/null; true")
		_ = r.Apply(ctx, &appconfig.Config{}, nil)
	})
	st, err := vpp.SteerStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Interfaces["eth1"] == SteerOff || st.Interfaces["eth2"] == SteerOff {
		t.Fatalf("both zones' interfaces must be inspected: %v", st.Interfaces)
	}
	if out := sh("ip -n dataplane link set " + IPSTxHostIf + " up; ip -n dataplane link set " + IPSRxHostIf + " up; " +
		"ip netns exec dataplane tc qdisc add dev " + IPSTxHostIf + " clsact && " +
		"ip netns exec dataplane tc filter add dev " + IPSTxHostIf + " ingress matchall action mirred egress redirect dev " + IPSRxHostIf + " && echo ok"); !strings.HasSuffix(out, "ok") {
		t.Fatalf("echo: %s", out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if st, err = vpp.SteerStatus(ctx); err == nil && st.Healthy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gsteer never saw the echo healthy: %+v %v", st, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Neighbours first, so that the counted pings are only the echo requests and replies; the
	// count starts after the warm-up's own copies.
	_ = sh("ip netns exec h1 ping -c 1 -W 1 10.0.2.2")
	time.Sleep(time.Second)
	if st, err = vpp.SteerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	before := st.Counters.Sent
	const n = 20
	if out := sh("ip netns exec h1 ping -q -c " + strconv.Itoa(n) + " -i 0.05 -W 1 10.0.2.2"); !strings.Contains(out, strconv.Itoa(n)+" received") {
		t.Fatalf("ping between the zones: %s", out)
	}
	time.Sleep(300 * time.Millisecond)
	if st, err = vpp.SteerStatus(ctx); err != nil {
		t.Fatal(err)
	}
	// One copy of each request (at eth1) and each reply (at eth2): 2n. A second copy at the
	// egress interface would make 4n.
	if got := st.Counters.Sent - before; got != 2*n {
		t.Fatalf("copies sent for %d requests and %d replies: %d, want %d (4n = %d would be duplicates) (%+v)", n, n, got, 2*n, 4*n, st.Counters)
	} else {
		t.Logf("copies sent for %d requests and %d replies: %d", n, n, got)
	}
}
