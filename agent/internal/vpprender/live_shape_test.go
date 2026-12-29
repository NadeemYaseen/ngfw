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

// TestLiveShaping checks shaping and priority queues (DP-12, ADR-0059) with real traffic between
// the tools/vpp-dev hosts, eth2 (h2's side) shaped:
//   - TCP reaches the shaped rate within 5% in each direction (overhead 0, so the rate counts IP
//     bytes; TCP's payload is 1448 of each 1500);
//   - under congestion by 8 TCP flows, a voice (EF) UDP stream under its share loses nearly
//     nothing, while the same stream as best effort gets only its fair share;
//   - a rule's priority puts unmarked traffic in the voice class.
func TestLiveShaping(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoShape {
		t.Skip("this VPP has no gshape (ADR-0059)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	const up, down = 20000, 10000 // kbit/s
	zero := uint16(0)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Network.Shapers = []appconfig.Shaper{{Interface: "eth2", UploadKbps: up, DownloadKbps: down, OverheadBytes: &zero}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{{Name: "rtp", Protocol: policy.ProtoUDP, Ports: "5203"}},
		Rules: []policy.Rule{
			{ID: "r-voice", Name: "voice", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"rtp"}, Action: policy.ActionAllow, Priority: policy.PriorityVoice},
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	if st, err = vpp.Dump(ctx); err != nil || len(st.Shapers) != 2 {
		t.Fatalf("shapers not read back: %+v %v", st.Shapers, err)
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}

	_ = sh("pkill -x iperf3; for p in 5201 5202 5203; do ip netns exec h2 iperf3 -s -p $p -D; done")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "iperf3").Run() })
	time.Sleep(time.Second)
	type result struct {
		End struct {
			SumReceived struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
			Sum struct {
				BitsPerSecond float64 `json:"bits_per_second"`
				LostPercent   float64 `json:"lost_percent"`
			} `json:"sum"`
		} `json:"end"`
		Error string `json:"error"`
	}
	iperf := func(args string) result {
		var res result
		out := sh("ip netns exec h1 iperf3 -c 10.0.2.2 -J " + args)
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.Error != "" {
			t.Fatalf("iperf3 %s: %v %s %s", args, err, res.Error, out[:min(len(out), 300)])
		}
		return res
	}
	// Rates: goodput is 1448/1500 of the IP rate.
	for _, c := range []struct {
		name  string
		args  string
		limit float64
	}{{"upload", "-t 8 -O 2", up}, {"download", "-t 8 -O 2 -R", down}} {
		got := iperf(c.args).End.SumReceived.BitsPerSecond / 1000 * 1500 / 1448
		t.Logf("%s: %.0f kbit/s of IP packets (shaped at %.0f)", c.name, got, c.limit)
		if got > c.limit*1.05 || got < c.limit*0.95 {
			t.Errorf("%s: %.0f kbit/s, shaped at %.0f (want within 5%%)", c.name, got, c.limit)
		}
	}

	// Congestion: 8 TCP flows fill the upload; a 4 Mbit/s UDP stream beside them.
	udp := func(port, tos string) float64 {
		bulk := exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "netns", "exec", "h1", "iperf3", "-c", "10.0.2.2", "-p", "5202", "-t", "11", "-P", "8")
		if err := bulk.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = bulk.Wait() }()
		time.Sleep(2 * time.Second)
		args := "-p " + port + " -u -b 4M -t 6"
		if tos != "" {
			args += " --tos " + tos
		}
		return iperf(args).End.Sum.LostPercent
	}
	voiceLoss := udp("5201", "0xb8")
	beLoss := udp("5201", "")
	ruleLoss := udp("5203", "")
	t.Logf("UDP loss beside 8 TCP flows: EF %.1f%%, unmarked %.1f%%, unmarked by a voice rule %.1f%%", voiceLoss, beLoss, ruleLoss)
	if voiceLoss > 1 {
		t.Errorf("voice (EF) under its share lost %.1f%%", voiceLoss)
	}
	if beLoss < 20 {
		t.Errorf("best effort beside 8 flows lost only %.1f%%: no congestion?", beLoss)
	}
	if ruleLoss > 1 {
		t.Errorf("voice by rule priority lost %.1f%%", ruleLoss)
	}

	// ECN (RFC 8290 §4.1): with ECN-capable TCP the queue is kept short by marking, not
	// dropping. h1's TCP asks for ECN; h2's accepts it (the kernel default).
	marks := func() (m, d uint64) {
		stats, _, _ := vpp.ShaperStats(ctx)
		for _, s := range stats {
			if s.Interface == "eth2" && s.Direction == "upload" {
				m, d = s.Tins[2].ECNMarks, s.Tins[2].CoDelDrops
			}
		}
		return m, d
	}
	m0, d0 := marks()
	_ = sh("ip netns exec h1 sysctl -qw net.ipv4.tcp_ecn=1")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "ip", "netns", "exec", "h1", "sysctl", "-qw", "net.ipv4.tcp_ecn=2").Run()
	})
	ecnRate := iperf("-p 5202 -t 8 -O 2 -P 8").End.SumReceived.BitsPerSecond / 1000 * 1500 / 1448
	m1, d1 := marks()
	t.Logf("ECN-capable TCP: %.0f kbit/s, %d marked, %d dropped by CoDel", ecnRate, m1-m0, d1-d0)
	if m1 == m0 {
		t.Error("no packet of ECN-capable TCP was marked")
	}
	if d1-d0 > (m1-m0)/10 {
		t.Errorf("CoDel dropped %d ECN-capable packets beside %d marks", d1-d0, m1-m0)
	}
	if ecnRate > up*1.05 {
		t.Errorf("ECN-capable TCP at %.0f kbit/s, shaped at %d", ecnRate, up)
	}

	stats, ok, err := vpp.ShaperStats(ctx)
	if err != nil || !ok || len(stats) != 2 {
		t.Fatalf("stats: %+v %v %v", stats, ok, err)
	}
	for _, s := range stats {
		if s.Interface == "eth2" && s.Direction == "upload" {
			if s.Tins[0].SentPackets == 0 || s.Tins[2].SentPackets == 0 || s.Tins[2].CoDelDrops+s.Tins[2].OverflowDrops == 0 {
				t.Errorf("upload counters: %+v", s.Tins)
			}
			t.Logf("upload: %+v", s.Tins)
		}
	}
	t.Logf("%s", sh("vppctl -s /run/vpp/cli.sock show gshape"))
}
