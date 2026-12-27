package vpprender

import (
	"context"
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

// TestLiveFlowRecordsBothFamilies checks flow records of both families on one interface (TEL-03,
// patch 0015, ADR-0029 addendum): with flow export on, every observed interface records IPv4 and
// IPv6 flows; a TCP connection of each family through the firewall gives flowprobe records under
// two templates, decoded by the agent's collector decoder, with the right addresses and ports.
func TestLiveFlowRecordsBothFamilies(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	hosts := `ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace default via 2001:db8:2::1`
	if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", hosts).CombinedOutput(); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h2 -6 addr flush dev veth-bp scope global").Run()
	})
	_ = sh("pkill -x tcpdump; rm -f /tmp/flows.pcap")
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-i", "any", "-w", "/tmp/flows.pcap", "udp and dst port 4739").CombinedOutput(); err != nil {
		t.Fatalf("tcpdump: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "tcpdump").Run() })
	time.Sleep(time.Second)

	// Short timers: an active flow is reported after 2 s, so the test does not wait for its end.
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		Flows: FlowOptions{Enabled: true, Active: 2, Passive: 10}})
	c := conformanceConfig(&policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}})
	c.Network.Interfaces[0].Addresses = append(c.Network.Interfaces[0].Addresses, "2001:db8:1::1/64")
	c.Network.Interfaces[1].Addresses = append(c.Network.Interfaces[1].Addresses, "2001:db8:2::1/64")
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Flows.Observe["eth1"] || !st.Flows.Observe["eth2"] {
		t.Fatalf("observed interfaces (both families): %v", st.Flows.Observe)
	}
	if out := sh("vppctl show flowprobe feature"); strings.Count(out, " ip4 rx tx") != 2 || strings.Count(out, " ip6 rx tx") != 2 {
		t.Fatalf("flowprobe features: %s", out)
	}

	// The templates go out when flowprobe is enabled, and data before its template cannot be
	// decoded. The first packet resolving the collector's neighbour is dropped, so wait for the
	// 20 s resend if needed: both families' templates before any traffic.
	templatesSeen := func() (n int) {
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/flows.pcap")) {
			if msg, err := dec.Decode(p); err == nil && msg.ObservationDomain == 1 {
				n += msg.Templates
			}
		}
		return n
	}
	for wait := time.Now().Add(30 * time.Second); templatesSeen() < 2; time.Sleep(time.Second) {
		if time.Now().After(wait) {
			t.Fatalf("flowprobe templates on the export link: %d of 2 (IPv4 and IPv6)", templatesSeen())
		}
	}
	began := time.Now().Add(-time.Second)
	if got := probe("h1", "tcp", "10.0.2.2:5002"); !strings.HasPrefix(got, "ok") {
		t.Fatalf("IPv4 connection: %q", got)
	}
	if got := probe("h1", "tcp", "[2001:db8:2::2]:5002"); !strings.HasPrefix(got, "ok") {
		t.Fatalf("IPv6 connection: %q", got)
	}
	h1v4, h2v4 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	h1v6, h2v6 := netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::2")
	var v4, v6 *ipfix.Record
	templates := 0
	for deadline := time.Now().Add(30 * time.Second); (v4 == nil || v6 == nil) && time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		templates = 0
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/flows.pcap")) {
			msg, err := dec.Decode(p)
			if err != nil || msg.ObservationDomain != 1 {
				continue
			}
			templates += msg.Templates
			for i := range msg.Records {
				x := &msg.Records[i]
				if x.Kind != ipfix.KindFlow || x.DstPort != 5002 || x.Proto != 6 || x.FlowStart.Before(began) {
					continue
				}
				switch {
				case x.Src == h1v4 && x.Dst == h2v4:
					v4 = x
				case x.Src == h1v6 && x.Dst == h2v6:
					v6 = x
				}
			}
		}
	}
	if v4 == nil || v6 == nil {
		t.Fatalf("flow records: IPv4 %+v, IPv6 %+v (%d templates)", v4, v6, templates)
	}
	if v4.IPVersion != 4 || v6.IPVersion != 6 || v4.Packets == 0 || v6.Packets == 0 || v4.Bytes == 0 || v6.Bytes == 0 {
		t.Fatalf("flow records: IPv4 %+v, IPv6 %+v", v4, v6)
	}
	t.Logf("IPv4 flow %d packets %d bytes; IPv6 flow %d packets %d bytes", v4.Packets, v4.Bytes, v6.Packets, v6.Bytes)
}
