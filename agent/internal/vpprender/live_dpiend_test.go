package vpprender

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDPIEndRecord checks gdpi's end-of-flow records (DPI-05, ADR-0101) with real traffic
// between the tools/vpp-dev hosts: a TCP connection closed by FINs and one refused with a RST each
// produce one end record within the closed-flow timeout (10 s, then the 2 s expiry pass), with
// the reason, the FIN/RST bits, the initiator's tuple and both directions' totals. Records are
// captured on the export link and decoded with the agent's collector decoder. A TLS handshake's
// records carry the client's JA4 fingerprint (DPI-03, ADR-0102).
func TestLiveDPIEndRecord(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	_ = sh("pkill -x tcpdump; rm -f /tmp/gdpi.pcap")
	// -s and -B: a burst of export packets must not overflow the capture ring (live_flows6_test.go).
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-s", "2048", "-B", "8192", "-i", "any", "-w", "/tmp/gdpi.pcap", "udp and src port 4740").CombinedOutput(); err != nil {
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
	var ends, classified []ipfix.Record
	decode := func() (templates int) {
		ends, classified = ends[:0], classified[:0]
		dec = ipfix.NewDecoder(ipfix.LabPEN)
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/gdpi.pcap")) {
			msg, err := dec.Decode(p)
			if err != nil || msg.ObservationDomain != 2 {
				continue
			}
			templates += msg.Templates
			for _, rec := range msg.Records {
				switch rec.Kind {
				case ipfix.KindEnd:
					ends = append(ends, rec)
				case ipfix.KindContext:
					classified = append(classified, rec)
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

	// Only flows from here on are this test's: other tests' flows to the same ports end on the
	// idle timeout while this one runs, and their end records arrive here too.
	began := time.Now().Add(-time.Second)
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}
	if tcp("h1", "10.0.2.2", "5002") {
		t.Fatal("port without a listener answered")
	}
	// A TLS 1.3 handshake with a server name: its client hello has a JA4.
	_ = sh(`cd /tmp && [ -f live-tls.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout live-tls.pem -out live-tls.pem -days 2 -subj /CN=test 2>/dev/null`)
	t.Cleanup(func() { _ = sh("pkill -x openssl; true") })
	_ = sh("pkill -x openssl; true")
	if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2",
		"openssl", "s_server", "-quiet", "-accept", "8443", "-cert", "/tmp/live-tls.pem", "-naccept", "2").CombinedOutput(); err != nil {
		t.Fatalf("s_server: %v %s", err, b)
	}
	for range 20 {
		if strings.Contains(sh("ip netns exec h2 ss -ltn"), ":8443") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	// A second one names a service: on nDPI 6's LGPL core the application comes from Gencore's
	// server name through nDPI's host lists (DPI-11, ADR-0137).
	for _, name := range []string{"ja4.example", "www.youtube.com"} {
		if out := sh("echo | timeout 5 ip netns exec h1 openssl s_client -connect 10.0.2.2:8443 -servername " + name + " 2>&1"); !strings.Contains(out, "Certificate chain") {
			t.Fatalf("TLS handshake (%s): %s", name, out)
		}
	}
	byPort := map[uint16]ipfix.Record{}
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		decode()
		clear(byPort)
		for _, e := range ends {
			if e.Src == netip.MustParseAddr("10.0.1.2") && e.Dst == netip.MustParseAddr("10.0.2.2") && !e.FlowStart.Before(began) {
				byPort[e.DstPort] = e
			}
		}
		if len(byPort) == 3 {
			break
		}
	}
	// JA4: t (TCP), version, d (a server name), cipher and extension counts, ALPN, two hashes.
	ja4 := regexp.MustCompile(`^t1[0-3]d\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	var tls, youtube ipfix.Record
	for _, c := range classified {
		if c.DstPort == 8443 && c.SNI == "ja4.example" {
			tls = c
		}
		if c.DstPort == 8443 && c.SNI == "www.youtube.com" {
			youtube = c
		}
	}
	if !ja4.MatchString(tls.JA4) || tls.AppName != "TLS" {
		t.Fatalf("classification record of the TLS connection: JA4 %q, application %q (%+v)", tls.JA4, tls.AppName, tls)
	}
	if youtube.AppName != "TLS.YouTube" || !ja4.MatchString(youtube.JA4) {
		t.Fatalf("classification record of the TLS connection to www.youtube.com: application %q (%+v)", youtube.AppName, youtube)
	}
	// The end record of the first TLS connection (two ended on port 8443).
	var tlsEnd ipfix.Record
	for deadline := time.Now().Add(10 * time.Second); tlsEnd.SrcPort == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
		decode()
		for _, e := range ends {
			if e.DstPort == 8443 && e.SrcPort == tls.SrcPort {
				tlsEnd = e
			}
		}
	}
	if tlsEnd.JA4 != tls.JA4 {
		t.Fatalf("end record of the TLS connection: %+v", tlsEnd)
	}
	for _, c := range classified {
		if c.DstPort == 5000 && c.JA4 != "" {
			t.Fatalf("a JA4 on a flow without TLS: %+v", c)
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
		if e.DstPort == 5000 && e.Src == fin.Src && e.SrcPort == fin.SrcPort && !e.FlowStart.Before(began) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d end records of one connection", n)
	}
	// Per-application counters in the stats segment (DPI-03, ADR-0104): the TLS connection is
	// counted under TLS, at least the packets and bytes its end record reports, and the names come
	// with the counters.
	stats := vppconn.NewStats(filepath.Join(filepath.Dir(os.Getenv("GENCORE_VPP_SOCKET")), "stats.sock"))
	t.Cleanup(stats.Close)
	var tlsApp vppconn.AppCounter
	apps, err := stats.AppCounters(ctx)
	for _, a := range apps {
		if a.Name == "TLS" {
			tlsApp = a
		}
	}
	if err != nil || tlsApp.Flows == 0 || tlsApp.Packets < tlsEnd.InitPackets+tlsEnd.RespPackets ||
		tlsApp.Bytes < tlsEnd.InitOctets+tlsEnd.RespOctets {
		t.Fatalf("application counters %+v %v; TLS end record %d+%d packets, %d+%d bytes", apps, err,
			tlsEnd.InitPackets, tlsEnd.RespPackets, tlsEnd.InitOctets, tlsEnd.RespOctets)
	}
	t.Logf("TLS counters: %d flows, %d packets, %d bytes", tlsApp.Flows, tlsApp.Packets, tlsApp.Bytes)
	t.Logf("JA4 %s; FIN: %d/%d packets, %d/%d bytes, %v; RST: %d/%d packets", tls.JA4, fin.InitPackets, fin.RespPackets, fin.InitOctets, fin.RespOctets,
		fin.FlowEnd.Sub(fin.FlowStart), rst.InitPackets, rst.RespPackets)
}
