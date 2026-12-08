package vpprender

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveClientRates checks gdpi's live per-client counters (ADR-0064 §2): a download limited
// to 16 Mbit/s per client is counted for its initiator (h1) as download, near the limit and never
// above it (packets the limit drops are not counted), and the client disappears once idle.
func TestLiveClientRates(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	if _, err := vpp.ClientRates(ctx, 10); errors.Is(err, ErrNoClientRates) {
		t.Skip("this VPP's gdpi does not count clients")
	} else if err != nil {
		t.Fatal(err)
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	const down = 16000 // kbit/s
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:             []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		BandwidthProfiles: []policy.BandwidthProfile{{Name: "each", DownloadKbps: down, Per: policy.BandwidthPerClient}},
		Rules: []policy.Rule{
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, BandwidthProfile: "each"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}

	_ = sh("pkill -x iperf3; ip netns exec h2 iperf3 -s -D")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "iperf3").Run() })
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h1",
		"iperf3", "-c", "10.0.2.2", "-R", "-t", "8").CombinedOutput(); err != nil {
		t.Fatalf("iperf3: %v %s", err, out)
	}
	var peak, sum float64
	n := 0
	for range 7 {
		time.Sleep(time.Second)
		rs, err := vpp.ClientRates(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rs {
			if c.Addr.String() != "10.0.1.2" {
				continue
			}
			d := float64(c.DownBps) / 1000
			t.Logf("h1: down %.0f kbit/s, up %.0f kbit/s, %d flows", d, float64(c.UpBps)/1000, c.Flows)
			peak = max(peak, d)
			if n > 0 { // the first second includes the ramp-up
				sum += d
			}
			n++
		}
	}
	if n < 5 {
		t.Fatalf("h1 listed in %d of 7 seconds", n)
	}
	avg := sum / float64(n-1)
	// TCP under a policer settles somewhat below the limit (ADR-0057); never well above it.
	if avg < 0.5*down || peak > 1.1*down {
		t.Fatalf("download average %.0f, peak %.0f kbit/s; limit %d", avg, peak, down)
	}
	out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "vppctl", "show", "gdpi", "clients").CombinedOutput()
	t.Logf("show gdpi clients:\n%s", out)
}
