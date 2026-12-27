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

// TestLiveDenyLogV2: while gfw v2 enforces, its denies are the deny log's (FW-09): one record
// per denied connection, naming the logged rule by the zone pair's ACL entry, or the default by
// no entry; and a flow is attributed to its rule by its zone pair (MatchRule).
func TestLiveDenyLogV2(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	if s, err := vpp.GfwV2Stats(ctx); err != nil || !s.Available {
		t.Skip("this VPP's gfw has no v2 (ADR-0130)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	_ = sh("pkill -x tcpdump; rm -f /tmp/gfw2.pcap")
	// -s and -B: a burst of export packets must not overflow the capture ring (live_flows6_test.go).
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-s", "2048", "-B", "8192", "-i", "any", "-w", "/tmp/gfw2.pcap", "udp and src port 4741").CombinedOutput(); err != nil {
		t.Fatalf("tcpdump: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "tcpdump").Run() })
	time.Sleep(time.Second)

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		Flows: FlowOptions{Enabled: true, Active: 15, Passive: 60}})
	cfg := &appconfig.Config{}
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{{Name: "telnet", Protocol: policy.ProtoTCP, Ports: "5001"}},
		Rules: []policy.Rule{
			{ID: "r-telnet", Name: "no telnet", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"telnet"}, Action: policy.ActionDeny, Log: policy.LogStart},
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny, Log: policy.LogStart}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	st, err := vpp.Dump(ctx)
	if err != nil || st.GfwV2.Mode != GfwV2Enforce {
		t.Fatalf("v2 not enforcing: %v %v", st.GfwV2.Mode, err)
	}
	pairTag := v2Tag("lan", "wan")
	var lanWan GfwV2Pair
	for _, p := range st.GfwV2.Pairs {
		if p.ACL == pairTag {
			lanWan = p
		}
	}
	if len(lanWan.Logged) == 0 || !lanWan.LogDefault {
		t.Fatalf("lan>wan pair's deny logging not read back: %+v", lanWan)
	}
	decode := func() []ipfix.Record {
		var recs []ipfix.Record
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/gfw2.pcap")) {
			if msg, err := dec.Decode(p); err == nil && msg.ObservationDomain == 3 {
				recs = append(recs, msg.Records...)
				if msg.Templates > 0 {
					recs = append(recs, ipfix.Record{})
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
	if got := r.MatchRule("eth1", "eth2", 6, netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2"), 40000, 5000); got != "r-out" {
		t.Errorf("allowed flow attributed to %q, want r-out", got)
	}
	pairACL, _ := vpp.ACLIndex(pairTag)
	var telnet, deflt int
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(2 * time.Second) {
		telnet, deflt = 0, 0
		for _, rec := range decode() {
			if rec.Kind != ipfix.KindDeny {
				continue
			}
			switch rule := r.DeniedRule(rec.ACLIndex, rec.ACLEntry, vpp.ACLIndex); {
			case rec.Proto == 6 && rec.DstPort == 5001 && rule == "r-telnet" && rec.ACLIndex == pairACL:
				telnet++
			case rec.Src == netip.MustParseAddr("10.0.2.2") && rule == OriginDefault:
				deflt++
			default:
				t.Fatalf("unexpected record (rule %q): %+v", rule, rec)
			}
		}
		if (telnet > 0 && deflt > 0) || time.Now().After(deadline) {
			break
		}
	}
	// One record per connection: SFDP keeps the denied session, so SYN retries are not judged again.
	if telnet != 1 || deflt == 0 {
		t.Fatalf("records: telnet %d (want 1), default %d (want some)", telnet, deflt)
	}
	after, _ := vpp.DenyLogStats(ctx)
	t.Logf("deny records: telnet %d, default %d; gfw logged +%d", telnet, deflt, after.Logged-before.Logged)

	// Closing one connection without NAT (FW-05): its session goes; a stale handle is refused.
	_ = sh(`ip netns exec h1 sh -c 'echo x | nc -u -w0 -p 41000 10.0.2.2 7000'`)
	find := func() (GfwV2Session, bool) {
		ss, err := vpp.GfwV2Sessions(ctx, 10000)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ss {
			if x.Proto == 17 && x.SrcPort == 41000 && x.DstPort == 7000 {
				return x, true
			}
		}
		return GfwV2Session{}, false
	}
	x, ok := find()
	if !ok {
		t.Fatal("the UDP connection has no session")
	}
	if err := vpp.GfwV2SessionClose(ctx, x.Index, x.SessionID+1); err != ErrSessionGone {
		t.Fatalf("closing with a stale session id: %v", err)
	}
	if _, ok := find(); !ok {
		t.Fatal("a stale handle closed the session")
	}
	if err := vpp.GfwV2SessionClose(ctx, x.Index, x.SessionID); err != nil {
		t.Fatal(err)
	}
	for wait := time.Now().Add(3 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, ok := find(); !ok {
			break
		}
		if time.Now().After(wait) {
			t.Fatal("the closed session is still there")
		}
	}
	if err := vpp.GfwV2SessionClose(ctx, x.Index, x.SessionID); err != ErrSessionGone {
		t.Fatalf("closing it again: %v", err)
	}
}
