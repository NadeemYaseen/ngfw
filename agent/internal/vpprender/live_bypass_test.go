package vpprender

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveIPSBypass checks IPS flow bypass in gdpi (IDS-04, ADR-0090) with real traffic between
// the tools/vpp-dev hosts: a flow of a profile with bypass_after_mb is bypassed once it carried
// that much, a small flow is not, and the counters and the policy read back. No Suricata is
// needed: gdpi decides the inspection mark whether or not gsteer sends the packets anywhere.
func TestLiveIPSBypass(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if _, ok, err := vpp.bypassCounts(ctx); err != nil || !ok {
		t.Skipf("this VPP's gdpi predates IPS flow bypass (ADR-0090): %v", err)
	}
	sh := func(args ...string) string {
		out, _ := exec.CommandContext(ctx, "docker", append([]string{"exec", ctr}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{
		{Name: "full", Mode: "ids"},
		{Name: "light", Mode: "ids", BypassAfterMB: 1, BypassApps: []string{"YouTube"}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "light"},
			{ID: "2", Name: "wan in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Action: policy.ActionAllow, IPSProfile: "full"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	counts := func() (bySize uint64) {
		cs, err := vpp.BypassCounts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			if c.Profile == 1 {
				if c.IPSBypass.Bytes != 1<<20 || c.IPSBypass.Apps != "YouTube" {
					t.Fatalf("policy read back: %+v", c)
				}
				return c.BySize
			}
		}
		t.Fatalf("profile 1 not in the dump: %+v", cs)
		return 0
	}
	before := counts()
	// A small connection is not bypassed.
	if !tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("a connection does not pass")
	}
	if n := counts(); n != before {
		t.Fatalf("a small flow was bypassed: %d -> %d", before, n)
	}
	// 2 MiB from h1 to h2: bypassed after the first MiB.
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "timeout", "20", "nc", "-l", "-p", "5003").CombinedOutput(); err != nil {
		t.Fatalf("listener: %v %s", err, out)
	}
	time.Sleep(300 * time.Millisecond)
	sh("ip", "netns", "exec", "h1", "sh", "-c", "dd if=/dev/zero bs=64k count=32 2>/dev/null | timeout 15 nc -q 1 10.0.2.2 5003")
	deadline := time.Now().Add(5 * time.Second)
	for counts() == before && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if n := counts(); n != before+1 {
		t.Fatalf("flows bypassed by size: %d -> %d", before, n)
	}
	flows := sh("vppctl", "-s", "/run/vpp/cli.sock", "show", "gdpi", "flows", "verbose")
	if !strings.Contains(flows, "IPS bypassed (size)") {
		t.Fatalf("show gdpi flows verbose:\n%s", flows)
	}
	t.Log(sh("vppctl", "-s", "/run/vpp/cli.sock", "show", "gdpi"))
}
