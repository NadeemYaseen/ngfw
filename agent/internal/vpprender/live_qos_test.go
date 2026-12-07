package vpprender

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveQoS checks bandwidth limits and marking (DP-08, ADR-0057) with real TCP traffic between
// the tools/vpp-dev hosts: a rule's upload and download limits hold within 5%, and TCP reaches
// at least 90% of them over a 20 ms round trip (98% measured on 2026-12-07), its packets carry
// the DSCP on the wire, and gdpi counts passed and dropped packets per direction.
func TestLiveQoS(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI || st.NoQoS {
		t.Skip("this VPP's gdpi has no QoS (ADR-0057)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	const up, down = 8000, 16000 // kbit/s
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	dscp := uint8(10)
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:             []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		BandwidthProfiles: []policy.BandwidthProfile{{Name: "capped", UploadKbps: up, DownloadKbps: down}},
		Rules: []policy.Rule{
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, BandwidthProfile: "capped", DSCP: &dscp},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	if st, err = vpp.Dump(ctx); err != nil || len(st.QoS.Classes) != 1 || len(st.QoS.Points) == 0 {
		t.Fatalf("QoS not read back: %+v %v", st.QoS, err)
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}

	// DSCP on the wire: the SYNs as h2 receives them (connect until the capture runs).
	_ = sh("rm -f /tmp/qos.txt")
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c",
		"timeout 8 tcpdump -l -c 1 -nv -i any 'tcp dst port 5000 and tcp[tcpflags] & tcp-syn != 0' > /tmp/qos.txt 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("tcpdump: %v %s", err, out)
	}
	capture := ""
	for range 6 {
		time.Sleep(time.Second)
		tcp("h1", "10.0.2.2", "5000")
		if capture = sh("cat /tmp/qos.txt"); strings.Contains(capture, "Flags [S]") {
			break
		}
	}
	if !strings.Contains(capture, "tos 0x28") { // DSCP 10 << 2
		t.Errorf("DSCP 10 not on the wire: %s", capture)
	}

	// Throughput, each direction: iperf3 from h1 (the initiator) to h2, over a 20 ms round trip
	// as an Internet link has. A policer's TCP rate depends on it: over the veth pair's few
	// microseconds one connection reaches only 70-90% of the limit and the test would be flaky;
	// at 20 ms the lab measured 92-97% (guide section 12).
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
	for _, c := range []struct {
		name    string
		reverse bool
		limit   float64
	}{{"upload", false, up}, {"download", true, down}} {
		got := measure(c.reverse)
		t.Logf("%s: %.0f kbit/s (limit %.0f)", c.name, got, c.limit)
		if got > c.limit*1.05 || got < c.limit*0.90 {
			t.Errorf("%s: %.0f kbit/s, limit %.0f (want 90%%..105%%)", c.name, got, c.limit)
		}
	}
	qs, _, err := vpp.QoSStats(ctx)
	if err != nil || len(qs) != 1 {
		t.Fatalf("stats: %v %v", qs, err)
	}
	q := qs[0]
	if q.PassedBytes[0] == 0 || q.PassedBytes[1] == 0 || q.DroppedPackets[0] == 0 || q.DroppedPackets[1] == 0 || q.Budgets != 1 {
		t.Errorf("counters: %+v", q)
	}
	t.Logf("%+v\n%s", q, sh("vppctl -s /run/vpp/cli.sock show gdpi qos"))

	// Per client: the budget is made on the first packet of h1's flows (ADR-0057 §4).
	cfg.Policy.BandwidthProfiles[0].Per = policy.BandwidthPerClient
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	got := measure(true)
	t.Logf("download per client: %.0f kbit/s (limit %d)", got, down)
	if got > down*1.05 || got < down*0.90 {
		t.Errorf("download per client: %.0f kbit/s, limit %d", got, down)
	}
	if qs, _, err = vpp.QoSStats(ctx); err != nil || len(qs) != 1 || qs[0].Budgets != 1 || qs[0].DroppedPackets[1] == 0 {
		t.Errorf("per-client stats: %+v %v", qs, err)
	}
}
