package vpprender

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveQueues checks queues (DP-16, ADR-0066 §1) with real TCP traffic between the
// tools/vpp-dev hosts, over a 20 ms round trip as in TestLiveQoS:
//   - a queue for every LAN client holds its limit within 5% (at least 90% reached);
//   - a queue for the one client overrides it (the most specific prefix wins);
//   - a rule's limit below the queue's applies on top (both budgets are spent);
//   - a table of 20,000 prefixes is programmed and read back;
//   - without queues the client is unlimited again.
func TestLiveQueues(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI || st.NoQoS || st.NoQueues {
		t.Skip("this VPP's gdpi has no queues (ADR-0066)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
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
	const everyone, single, rule = 16000, 6000, 4000 // kbit/s, download
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AddressObjects: []policy.AddressObject{{Name: "h1", Type: policy.AddressPrefix, Values: []string{"10.0.1.2/32"}}},
		Queues: []policy.Queue{
			{Name: "everyone", Enabled: true, Addresses: []string{policy.AnyClient}, Zones: []string{"lan"}, DownloadKbps: everyone, UploadKbps: everyone / 2},
		},
		Rules: []policy.Rule{
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	apply := func() {
		t.Helper()
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
			t.Fatalf("not idempotent: %v %v", ops, err)
		}
	}
	apply()
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if st, err = vpp.Dump(ctx); err != nil || len(st.QoS.Queues) == 0 || len(st.QoS.Classes) != 1 {
		t.Fatalf("queues not read back: %+v %v", st.QoS, err)
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}

	if out := sh("ip netns exec h2 tc qdisc replace dev veth-bp root netem delay 20ms limit 10000 && echo ok"); !strings.Contains(out, "ok") {
		t.Fatalf("netem on h2 (needs the sch_netem module): %s", out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "ip", "netns", "exec", "h2", "tc", "qdisc", "del", "dev", "veth-bp", "root").Run()
	})
	_ = sh("pkill -x iperf3; ip netns exec h2 iperf3 -s -D")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "iperf3").Run() })
	time.Sleep(time.Second)
	measure := func(reverse bool) float64 {
		t.Helper()
		args := "ip netns exec h1 iperf3 -c 10.0.2.2 -t 8 -O 2 -J"
		if reverse {
			args += " -R"
		}
		var res struct {
			End struct {
				SumReceived struct {
					BitsPerSecond float64 `json:"bits_per_second"`
				} `json:"sum_received"`
			} `json:"end"`
			Error string `json:"error"`
		}
		out := sh(args)
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.Error != "" {
			t.Fatalf("iperf3: %v %s %s", err, res.Error, out[:min(len(out), 300)])
		}
		return res.End.SumReceived.BitsPerSecond / 1000
	}
	check := func(name string, reverse bool, limit float64) {
		t.Helper()
		got := measure(reverse)
		t.Logf("%s: %.0f kbit/s (limit %.0f)", name, got, limit)
		if got > limit*1.05 || got < limit*0.90 {
			t.Errorf("%s: %.0f kbit/s, limit %.0f (want 90%%..105%%)", name, got, limit)
		}
	}
	check("everyone, download", true, everyone)
	check("everyone, upload", false, everyone/2)

	// The single client's queue is more specific than the LAN's.
	cfg.Policy.Queues = append(cfg.Policy.Queues, policy.Queue{Name: "h1", Enabled: true, Addresses: []string{"h1"}, DownloadKbps: single})
	apply()
	check("single client, download", true, single)
	t.Logf("%s", sh("vppctl -s /run/vpp/cli.sock show gdpi queues"))

	// A rule's limit below the queue's: both budgets are spent, the lower one holds.
	cfg.Policy.BandwidthProfiles = []policy.BandwidthProfile{{Name: "capped", DownloadKbps: rule}}
	cfg.Policy.Rules[0].BandwidthProfile = "capped"
	apply()
	check("rule under the queue, download", true, rule)
	cfg.Policy.BandwidthProfiles, cfg.Policy.Rules[0].BandwidthProfile = nil, ""

	// A large table: 20,000 host prefixes elsewhere in the LAN's networks, in one message.
	values := make([]string, 0, 20000)
	for i := range 20000 {
		values = append(values, fmt.Sprintf("172.16.%d.%d/32", i/250, i%250+1))
	}
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "many", Type: policy.AddressPrefix, Values: values})
	cfg.Policy.Queues = append(cfg.Policy.Queues, policy.Queue{Name: "many", Enabled: true, Addresses: []string{"many"}, DownloadKbps: 1000})
	start := time.Now()
	apply()
	if st, err = vpp.Dump(ctx); err != nil || len(st.QoS.Queues) < 20002 {
		t.Fatalf("large table: %d entries read back, %v", len(st.QoS.Queues), err)
	}
	t.Logf("20,000-prefix table applied and read back in %s", time.Since(start))
	check("single client with a large table, download", true, single)

	// No queues: unlimited again, and nothing left in gdpi.
	cfg.Policy.Queues = nil
	apply()
	if got := measure(true); got < everyone*2 {
		t.Errorf("without queues: %.0f kbit/s, still limited", got)
	}
	if st, err = vpp.Dump(ctx); err != nil || len(st.QoS.Queues) != 0 || len(st.QoS.Classes) != 0 {
		t.Fatalf("queues left: %+v %v", st.QoS, err)
	}
}
