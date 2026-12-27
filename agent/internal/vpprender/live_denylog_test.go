package vpprender

import (
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/vppapi/gfw"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDenyLog checks denied-connection logging (FW-12, ADR-0056) with real traffic between the
// tools/vpp-dev hosts: a logged deny rule produces one IPFIX record per attempt naming its ACL
// entry (SYN retries deduplicated), unlogged denies produce none, and a flood of denied
// attempts is held to the record budget. Records are captured on the export link and decoded
// with the agent's collector decoder.
func TestLiveDenyLog(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	if s, err := vpp.DenyLogStats(ctx); err != nil || !s.Available {
		t.Skip("this VPP has no gfw plugin (ADR-0056)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	// Capture gfw's stream from the start, so its templates are in it.
	_ = sh("pkill -x tcpdump; rm -f /tmp/gfw.pcap")
	// -s and -B: a burst of export packets must not overflow the capture ring (live_flows6_test.go).
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-s", "2048", "-B", "8192", "-i", "any", "-w", "/tmp/gfw.pcap", "udp and src port 4741").CombinedOutput(); err != nil {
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
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{{Name: "telnet", Protocol: policy.ProtoTCP, Ports: "5001"},
			{Name: "high", Protocol: policy.ProtoUDP, Ports: "6000-6999"}},
		Rules: []policy.Rule{
			{ID: "r-telnet", Name: "no telnet", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"telnet"}, Action: policy.ActionDeny, Log: policy.LogStart},
			{ID: "r-high", Name: "no high udp", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"high"}, Action: policy.ActionDeny, Log: policy.LogStart},
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	// lan → wan is allowed except the two logged denies; wan → lan falls to the unlogged default.
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	st, err := vpp.Dump(ctx)
	if err != nil || !st.DenyLog.Enabled || len(st.DenyLog.Points) == 0 {
		t.Fatalf("deny log not read back: %+v %v", st.DenyLog, err)
	}

	// A record budget small enough to exceed by hand: 5/s, burst 5.
	if _, err := gfw.NewServiceClient(vpp.conn).GfwDenyLogSet(ctx, &gfw.GfwDenyLogSet{Enable: true, RecordsPerSecond: 5, Burst: 5}); err != nil {
		t.Fatal(err)
	}
	// Wait for gfw's templates: the export link was just created, and the packet that resolves its
	// neighbour is dropped, as everywhere in VPP.
	decode := func() []ipfix.Record {
		var recs []ipfix.Record
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/gfw.pcap")) {
			if msg, err := dec.Decode(p); err == nil && msg.ObservationDomain == 3 {
				recs = append(recs, msg.Records...)
				if msg.Templates > 0 {
					recs = append(recs, ipfix.Record{}) // a marker: a template was seen
				}
			}
		}
		return recs
	}
	for wait := time.Now().Add(30 * time.Second); len(decode()) == 0; time.Sleep(time.Second) {
		if time.Now().After(wait) {
			t.Fatal("no gfw template on the export link")
		}
	}
	before, _ := vpp.DenyLogStats(ctx)

	if tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("denied port reachable")
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}
	if ping("h2", "10.0.1.2") {
		t.Fatal("wan → lan ping passes the default deny")
	}
	time.Sleep(1200 * time.Millisecond) // refill the budget
	start := time.Now()
	_ = sh(`ip netns exec h1 sh -c 'for p in $(seq 6000 6199); do echo x | nc -u -w0 10.0.2.2 $p; done'`)
	flood := time.Since(start)

	after, _ := vpp.DenyLogStats(ctx)
	logged := after.Logged - before.Logged
	if after.NotLogged == before.NotLogged {
		t.Errorf("the unlogged default deny was not counted: %+v", after)
	}
	if after.Deduplicated == before.Deduplicated {
		t.Errorf("SYN retries were not deduplicated: %+v", after)
	}
	limit := uint64(5 + 5*flood.Seconds() + 1 /* telnet */ + 2)
	if after.RateLimited-before.RateLimited < 100 || logged > limit {
		t.Fatalf("flood of 200 attempts in %v: %d logged (limit %d), %d rate-limited", flood, logged, limit, after.RateLimited-before.RateLimited)
	}

	// The records on the wire: decode the capture until the template has come (VPP resends it
	// every 20 s).
	inACL, _ := vpp.ACLIndex(inTag("eth1"))
	var telnet, high int
	deadline := time.Now().Add(30 * time.Second)
	for {
		telnet, high = 0, 0
		for _, rec := range decode() {
			if rec.Kind != ipfix.KindDeny {
				continue
			}
			rule := r.DeniedRule(rec.ACLIndex, rec.ACLEntry, vpp.ACLIndex)
			if rec.ACLIndex != inACL || rec.Src != netip.MustParseAddr("10.0.1.2") || rec.Direction != 0 || rec.Packets != 1 {
				t.Fatalf("record %+v", rec)
			}
			switch {
			case rec.Proto == 6 && rec.DstPort == 5001 && rule == "r-telnet":
				telnet++
			case rec.Proto == 17 && rec.DstPort >= 6000 && rec.DstPort < 6200 && rule == "r-high":
				high++
			default:
				t.Fatalf("unexpected record (rule %q): %+v", rule, rec)
			}
		}
		if (telnet > 0 && high > 0) || time.Now().After(deadline) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if telnet != 1 {
		t.Fatalf("telnet attempt: %d records, want 1 (retries deduplicated)", telnet)
	}
	if high == 0 || uint64(high) > limit {
		t.Fatalf("flood: %d records on the wire, limit %d", high, limit)
	}
	t.Logf("flood of 200 in %v: %d records, %d rate-limited; %s", flood, high, after.RateLimited-before.RateLimited,
		sh("vppctl -s /run/vpp/cli.sock show gfw | head -4"))
}

// pcapUDP returns the UDP payloads of a pcap file (base64), for the link types tcpdump -i any
// writes (Linux cooked v1 and v2) and Ethernet.
func pcapUDP(t *testing.T, b64 string) [][]byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < 24 {
		return nil
	}
	var off int
	switch binary.LittleEndian.Uint32(raw[20:24]) {
	case 1:
		off = 14
	case 113:
		off = 16
	case 276:
		off = 20
	default:
		t.Fatalf("pcap link type %d", binary.LittleEndian.Uint32(raw[20:24]))
	}
	var out [][]byte
	for p := 24; p+16 <= len(raw); {
		n := int(binary.LittleEndian.Uint32(raw[p+8 : p+12]))
		p += 16
		if p+n > len(raw) {
			break
		}
		pkt := raw[p : p+n]
		p += n
		if len(pkt) < off+20 {
			continue
		}
		ip := pkt[off:]
		ihl := int(ip[0]&0x0f) * 4
		if ip[0]>>4 != 4 || ip[9] != 17 || len(ip) < ihl+8 {
			continue
		}
		out = append(out, ip[ihl+8:])
	}
	return out
}
