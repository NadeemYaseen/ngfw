package vpprender

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDPIEndRecord checks gdpi's end-of-flow records (DPI-05, ADR-0101) with real traffic
// between the tools/vpp-dev hosts: a TCP connection closed by FINs and one refused with a RST each
// produce one end record within the closed-flow timeout (10 s, then the 2 s expiry pass), with
// the reason, the FIN/RST bits, the initiator's tuple and both directions' totals. Records are
// captured on the export link and decoded with the agent's collector decoder.
func TestLiveDPIEndRecord(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	_ = sh("pkill -x tcpdump; rm -f /tmp/gdpi.pcap")
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-i", "any", "-w", "/tmp/gdpi.pcap", "udp and src port 4740").CombinedOutput(); err != nil {
		t.Fatalf("tcpdump: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "tcpdump").Run() })
	time.Sleep(time.Second)

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		Flows: FlowOptions{Enabled: true, Active: 15, Passive: 60}})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI {
		t.Skip("this VPP has no gdpi plugin")
	}

	dec := ipfix.NewDecoder(ipfix.LabPEN)
	var ends []ipfix.Record
	decode := func() (templates int) {
		ends = ends[:0]
		dec = ipfix.NewDecoder(ipfix.LabPEN)
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/gdpi.pcap")) {
			msg, err := dec.Decode(p)
			if err != nil || msg.ObservationDomain != 2 {
				continue
			}
			templates += msg.Templates
			for _, rec := range msg.Records {
				if rec.Kind == ipfix.KindEnd {
					ends = append(ends, rec)
				}
			}
		}
		return templates
	}
	// gdpi's templates go out when the exporter is set up; the first packet resolving the
	// collector's neighbour is dropped, so wait for the 20 s resend if needed.
	for wait := time.Now().Add(30 * time.Second); decode() < 4; time.Sleep(time.Second) {
		if time.Now().After(wait) {
			t.Fatalf("gdpi templates on the export link: %d of 4 (classification and end, both families)", decode())
		}
	}

	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}
	if tcp("h1", "10.0.2.2", "5002") {
		t.Fatal("port without a listener answered")
	}
	byPort := map[uint16]ipfix.Record{}
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		decode()
		clear(byPort)
		for _, e := range ends {
			if e.Src == netip.MustParseAddr("10.0.1.2") && e.Dst == netip.MustParseAddr("10.0.2.2") {
				byPort[e.DstPort] = e
			}
		}
		if len(byPort) == 2 {
			break
		}
	}
	fin, ok := byPort[5000]
	if !ok {
		t.Fatalf("no end record of the closed connection; ends: %+v", ends)
	}
	if fin.EndReason != 3 || fin.TCPFlags&0x01 == 0 || fin.TCPFlags&0x04 != 0 || fin.Proto != 6 || fin.SessionID == 0 ||
		fin.InitPackets < 3 || fin.RespPackets < 2 || fin.InitOctets == 0 || fin.RespOctets == 0 ||
		fin.FlowStart.IsZero() || fin.FlowEnd.Before(fin.FlowStart) || time.Since(fin.FlowEnd) > time.Minute {
		t.Fatalf("FIN end record: %+v", fin)
	}
	rst, ok := byPort[5002]
	if !ok {
		t.Fatalf("no end record of the refused connection; ends: %+v", ends)
	}
	if rst.EndReason != 3 || rst.TCPFlags&0x04 == 0 || rst.RespPackets == 0 {
		t.Fatalf("RST end record: %+v", rst)
	}
	// Each flow ended once.
	n := 0
	for _, e := range ends {
		if e.DstPort == 5000 && e.Src == fin.Src && e.SrcPort == fin.SrcPort {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d end records of one connection", n)
	}
	t.Logf("FIN: %d/%d packets, %d/%d bytes, %v; RST: %d/%d packets", fin.InitPackets, fin.RespPackets, fin.InitOctets, fin.RespOctets,
		fin.FlowEnd.Sub(fin.FlowStart), rst.InitPackets, rst.RespPackets)
}
