package vpprender

import (
	"context"
	"encoding/binary"
	"fmt"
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
	// A small snapshot length and a larger buffer: at the default 256 KiB snapshot the capture
	// ring holds about eight packets, and the exporter sends its templates in one burst (seven
	// gdpi, two flowprobe), so the last of them (the IPv6 template or data) was dropped by the
	// kernel. Export packets are at most the path MTU.
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-s", "2048", "-B", "8192", "-i", "any", "-w", "/tmp/flows.pcap", "udp and dst port 4739").CombinedOutput(); err != nil {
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
	// 20 s resends if needed (two periods): both families' templates (two distinct IDs; one family's template
	// sent twice is not enough) before any traffic.
	templatesSeen := func() int {
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		ids := map[uint16]bool{}
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/flows.pcap")) {
			if msg, err := dec.Decode(p); err == nil && msg.ObservationDomain == 1 {
				for _, id := range msg.TemplateIDs {
					ids[id] = true
				}
			}
		}
		return len(ids)
	}
	for wait := time.Now().Add(50 * time.Second); templatesSeen() < 2; time.Sleep(time.Second) {
		if time.Now().After(wait) {
			t.Fatalf("flowprobe templates on the export link: %d of 2 (IPv4 and IPv6)", templatesSeen())
		}
	}
	_ = sh("vppctl clear trace; vppctl trace add af-packet-input 100")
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
	var seen []string // port 5002 records that did not match, for the failure message
	var undecodable, decodeErrs int
	var lastErr string
	var ids, dataIDs map[uint16]bool
	// A short connection is exported after the passive timeout (10 s) and flowprobe's walk:
	// 17-19 s on the dev VPP, sometimes past 30 s.
	for deadline := time.Now().Add(90 * time.Second); (v4 == nil || v6 == nil) && time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		templates, undecodable, ids, dataIDs, decodeErrs = 0, 0, map[uint16]bool{}, map[uint16]bool{}, 0
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/flows.pcap")) {
			msg, err := dec.Decode(p)
			if err != nil {
				decodeErrs++
				lastErr = fmt.Sprintf("%v (set ids %v)", err, setIDs(p))
				continue
			}
			if msg.ObservationDomain != 1 {
				continue
			}
			templates += msg.Templates
			undecodable += msg.Undecodable
			for _, id := range msg.TemplateIDs {
				ids[id] = true
			}
			for i := range msg.Records {
				dataIDs[msg.Records[i].TemplateID] = true
			}
			for i := range msg.Records {
				x := &msg.Records[i]
				if x.Kind != ipfix.KindFlow || x.DstPort != 5002 || x.Proto != 6 {
					continue
				}
				if x.FlowStart.Before(began) {
					if len(seen) < 8 {
						seen = append(seen, fmt.Sprintf("%s→%s start %s (began %s)", x.Src, x.Dst, x.FlowStart.Format(time.RFC3339Nano), began.Format(time.RFC3339Nano)))
					}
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
		t.Fatalf("flow records: IPv4 %+v, IPv6 %+v (%d templates, IDs %v; data under %v; %d undecodable sets; %d packets not decoded, last: %s); earlier port 5002 records: %v\nvpp errors:\n%s\nflowprobe:\n%s", v4, v6, templates, ids, dataIDs, undecodable, decodeErrs, lastErr, seen,
			sh("vppctl show errors | grep -iE 'flowprobe|ipfix|ip4-output|ip6-output|drop'"), sh("vppctl show flowprobe feature; vppctl show flowprobe params; vppctl show interface features host-veth-a | grep -iE 'arc|flowprobe|output'; vppctl show trace | grep -E '^[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]+: (flowprobe|host-veth|ip4-output|ip6-output|ip4-rewrite|ip6-rewrite|gfw|gsteer|gdpi)' | sort | uniq -c | sort -rn | head -30"))
	}
	if v4.IPVersion != 4 || v6.IPVersion != 6 || v4.Packets == 0 || v6.Packets == 0 || v4.Bytes == 0 || v6.Bytes == 0 {
		t.Fatalf("flow records: IPv4 %+v, IPv6 %+v", v4, v6)
	}
	t.Logf("IPv4 flow %d packets %d bytes; IPv6 flow %d packets %d bytes; records %s after the traffic", v4.Packets, v4.Bytes, v6.Packets, v6.Bytes,
		time.Since(began).Round(time.Second))
}

// setIDs lists the set IDs of an IPFIX message (for a failure message).
func setIDs(p []byte) []uint16 {
	var out []uint16
	for off := 16; off+4 <= len(p); {
		id, n := binary.BigEndian.Uint16(p[off:]), int(binary.BigEndian.Uint16(p[off+2:]))
		out = append(out, id)
		if n < 4 {
			break
		}
		off += n
	}
	return out
}
