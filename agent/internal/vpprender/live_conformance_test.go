package vpprender

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Firewall conformance suite (FW-07). It drives real traffic through a real VPP (tools/vpp-dev)
// with the probe tool (tools/conformance/probe) in the test hosts' namespaces: h1 10.0.1.2 on
// the lan side, h2 10.0.2.2 on the wan side. Each case states the behaviour the stage-1
// firewall guarantees; a change of behaviour (for example reject becoming a real reject in the
// session engine, FW-08) must show up here. Needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER.

// conformanceHosts prepares the hosts (liveHosts) and starts probe servers: TCP 5002-5004 and
// UDP 6000-6001 on both hosts.
func conformanceHosts(t *testing.T, withRouteBack bool) (context.Context, *GoVPP, func(host string, args ...string) string) {
	t.Helper()
	ctx, vpp, _, _ := liveHosts(t, withRouteBack)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	bin := filepath.Join(t.TempDir(), "probe")
	build := exec.Command("go", "build", "-o", bin, "../../../tools/conformance/probe")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the probe: %v %s", err, out)
	}
	if out, err := exec.Command("docker", "cp", bin, ctr+":/usr/local/bin/probe").CombinedOutput(); err != nil {
		t.Fatalf("copying the probe: %v %s", err, out)
	}
	for _, h := range []string{"h1", "h2"} {
		for _, srv := range [][]string{{"tcp-serve", "5002"}, {"tcp-serve", "5003"}, {"tcp-serve", "5004"}, {"udp-serve", "6000"}, {"udp-serve", "6001"}} {
			args := append([]string{"exec", "-d", ctr, "ip", "netns", "exec", h, "probe"}, srv...)
			if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
				t.Fatalf("probe server: %v %s", err, out)
			}
		}
	}
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "probe").Run() })
	time.Sleep(300 * time.Millisecond)
	run := func(host string, args ...string) string {
		cmd := append([]string{"exec", ctr, "ip", "netns", "exec", host, "probe"}, args...)
		out, _ := exec.CommandContext(ctx, "docker", cmd...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	return ctx, vpp, run
}

// conformanceEngine is the firewall engine the suite runs on (FW-07 runs against any engine):
// GENCORE_CONFORMANCE_ENGINE=v2-shadow adds gfw v2 beside stage 1 (ADR-0130), which must
// change no verdict.
func conformanceEngine() string { return os.Getenv("GENCORE_CONFORMANCE_ENGINE") }

func conformanceConfig(p *policy.Policy) *appconfig.Config {
	c := &appconfig.Config{}
	c.Security.FirewallEngine = conformanceEngine()
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	c.Policy = p
	return c
}

func tcpSvc(name, ports string) policy.ServiceObject {
	return policy.ServiceObject{Name: name, Protocol: policy.ProtoTCP, Ports: ports}
}

type conformanceCase struct {
	name string
	got  func() string
	// want is a regular expression the probe's answer must match.
	want string
}

// knownGaps are cases the product does not meet yet, by case name: the task that closes the gap
// and the answer seen today. Such a case is reported, not failed, while it answers as recorded;
// when the behaviour changes it fails, so the entry is removed on purpose with the fix.
var knownGaps = map[string]struct{ task, today string }{}

// v2Judging, on the v2-shadow and v2 engines, checks that gfw v2 judged the connections of the
// cases run between it and the returned check: shadow mode must see the traffic without
// changing any verdict, and v2 alone must give stage 1's verdicts (FW-10, ADR-0139).
func v2Judging(t *testing.T, ctx context.Context, vpp *GoVPP) func() {
	t.Helper()
	mode := map[string]uint8{appconfig.FirewallEngineV2Shadow: GfwV2Shadow, appconfig.FirewallEngineV2: GfwV2Enforce}[conformanceEngine()]
	if mode == GfwV2Off {
		return func() {}
	}
	before, err := vpp.GfwV2Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		after, err := vpp.GfwV2Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if after.Mode != mode || after.Judged <= before.Judged {
			t.Errorf("gfw v2: mode %d, judged %d → %d: it did not see the traffic", after.Mode, before.Judged, after.Judged)
		}
		t.Logf("gfw v2 mode %d: judged %d, (would) deny %d, out of state %d, ICMP errors %d, other %d, judged without a session %d (denied %d)",
			mode, after.Judged-before.Judged, after.DenyRule+after.DenyDefault-before.DenyRule-before.DenyDefault,
			after.DenyState-before.DenyState, after.UnjudgedICMPError-before.UnjudgedICMPError, after.UnjudgedOther-before.UnjudgedOther,
			after.SPJudged-before.SPJudged, after.SPDenied-before.SPDenied)
	}
}

func runCases(t *testing.T, stage string, cases []conformanceCase) {
	t.Helper()
	for _, c := range cases {
		got := c.got()
		if g, ok := knownGaps[c.name]; ok && regexp.MustCompile("^(?:"+g.today+")$").MatchString(got) {
			t.Logf("KNOWN GAP (%s) %s: %s = %q, want %s", g.task, stage, c.name, got, c.want)
			continue
		}
		if !regexp.MustCompile("^(?:" + c.want + ")$").MatchString(got) {
			t.Errorf("%s: %s = %q, want %s", stage, c.name, got, c.want)
		}
	}
}

func TestLiveConformanceStateful(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	pol := func(lanOut bool) *policy.Policy {
		p := &policy.Policy{SchemaVersion: 1,
			Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
			ServiceObjects: []policy.ServiceObject{tcpSvc("pub", "5002"), tcpSvc("rej", "5003"), tcpSvc("blocked", "5004"), tcpSvc("pub-closed", "5005")},
			Rules: []policy.Rule{
				{ID: "deny", Name: "no 5004 out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"blocked"}, Action: policy.ActionDeny},
				{ID: "rej", Name: "reject 5003 in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"rej"}, Action: policy.ActionReject},
				{ID: "pub", Name: "publish 5002", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub", "pub-closed"}, Action: policy.ActionAllow},
			},
			Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
		if lanOut {
			p.Rules = append(p.Rules, policy.Rule{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow})
		}
		return p
	}
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	apply(&appconfig.Config{})
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	apply(conformanceConfig(pol(true)))

	judged := v2Judging(t, ctx, vpp)
	defer judged()
	runCases(t, "stateful", []conformanceCase{
		// Outbound and the replies of its sessions.
		{"lan→wan TCP, no address translation", func() string { return probe("h1", "tcp", "10.0.2.2:5002") }, `ok from 10\.0\.1\.2:\d+`},
		{"lan→wan UDP, reply through the session", func() string { return probe("h1", "udp", "10.0.2.2:6000") }, `ok from 10\.0\.1\.2:\d+`},
		// Unsolicited inbound is dropped silently: no RST or ICMP that would reveal the host.
		{"wan→lan UDP unsolicited", func() string { return probe("h2", "udp", "10.0.1.2:6000") }, `timeout`},
		{"wan→lan TCP not published", func() string { return probe("h2", "tcp", "10.0.1.2:5004") }, `timeout`},
		{"wan→lan TCP published", func() string { return probe("h2", "tcp", "10.0.1.2:5002") }, `ok from 10\.0\.2\.2:\d+`},
		// Rule order: a deny above the general allow wins.
		{"lan→wan TCP denied by an earlier rule", func() string { return probe("h1", "tcp", "10.0.2.2:5004") }, `timeout`},
		// Stage 1 enforces reject as a silent drop (warning at commit); the session engine
		// (FW-08) is to answer with RST / ICMP unreachable.
		{"wan→lan TCP reject rule", func() string { return probe("h2", "tcp", "10.0.1.2:5003") }, `timeout`},
		// ICMP errors about an allowed flow reach its sender (related traffic).
		{"lan→wan UDP to a closed port: port unreachable comes back", func() string { return probe("h1", "udp", "10.0.2.2:6999") }, `unreachable`},
		// TCP state: the RST of an allowed flow reaches the sender, both ways, so a client
		// fails fast instead of waiting for a timeout.
		{"lan→wan TCP to a closed port: the RST comes back", func() string { return probe("h1", "tcp", "10.0.2.2:5099") }, `refused`},
		{"wan→lan TCP published, nothing listening: the RST comes back", func() string { return probe("h2", "tcp", "10.0.1.2:5005") }, `refused`},
		// Half-close: after the client's FIN the server still sends (the session is not torn
		// down at the first FIN).
		{"lan→wan TCP half-close: data after the FIN", func() string { return probe("h1", "halfclose", "10.0.2.2:5002") }, `ok echo bye`},
		// A connection reset by its client does not block a new one on the same ports.
		{"lan→wan TCP reset, then a new connection from the same port", func() string { return probe("h1", "rst-reuse", "10.0.2.2:5002", "41000") }, `ok from 10\.0\.1\.2:41000`},
	})

	// Out-of-state TCP (packet crafter): segments that belong to no connection are dropped
	// before they reach a LAN host, whatever their flags. The control shows the sniffer sees
	// segments that are allowed.
	crafted := func(sniffHost string, port, flags, craftHost, from, to string) func() string {
		return func() string {
			got := make(chan string, 1)
			go func() { got <- probe(sniffHost, "sniff-tcp", port, flags, "1500") }()
			time.Sleep(300 * time.Millisecond)
			probe(craftHost, "craft-tcp", from, to, flags)
			return <-got
		}
	}
	synAck := func() string {
		got := make(chan string, 1)
		go func() { got <- probe("h1", "sniff-tcp", "42001", "SA", "1500") }()
		time.Sleep(300 * time.Millisecond)
		probe("h1", "craft-tcp", "10.0.1.2:42001", "10.0.2.2:5002", "S")
		return <-got
	}
	runCases(t, "out-of-state TCP", []conformanceCase{
		{"control: lan→wan crafted SYN, the server's SYN-ACK comes back", synAck, `seen SA from 10\.0\.2\.2:5002`},
		{"wan→lan unsolicited SYN-ACK", crafted("h1", "42002", "SA", "h2", "10.0.2.2:5002", "10.0.1.2:42002"), `nothing`},
		{"wan→lan unsolicited ACK", crafted("h1", "42003", "A", "h2", "10.0.2.2:5002", "10.0.1.2:42003"), `nothing`},
		{"wan→lan unsolicited RST", crafted("h1", "42004", "R", "h2", "10.0.2.2:5002", "10.0.1.2:42004"), `nothing`},
		{"wan→lan unsolicited FIN-ACK", crafted("h1", "42005", "AF", "h2", "10.0.2.2:5002", "10.0.1.2:42005"), `nothing`},
		// A published port takes new connections; a mid-stream segment with no connection is
		// still out of state.
		{"wan→lan ACK to a published port without a connection", crafted("h1", "5002", "A", "h2", "10.0.2.2:43000", "10.0.1.2:5002"), `nothing`},
	})

	// Policy change: an established connection continues; new ones follow the new policy.
	held := make(chan string, 1)
	go func() { held <- probe("h1", "hold", "10.0.2.2:5002", "4") }()
	time.Sleep(1500 * time.Millisecond)
	apply(conformanceConfig(pol(false)))
	runCases(t, "after removing lan out", []conformanceCase{
		{"new lan→wan TCP", func() string { return probe("h1", "tcp", "10.0.2.2:5002") }, `timeout`},
		{"connection opened before the change", func() string { return <-held }, `alive \d+`},
	})
	apply(conformanceConfig(pol(true)))
	runCases(t, "restored", []conformanceCase{
		{"new lan→wan TCP", func() string { return probe("h1", "tcp", "10.0.2.2:5002") }, `ok from 10\.0\.1\.2:\d+`},
	})
}

func TestLiveConformanceNAT(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, false) // h2 has no route back: replies need NAT
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	p := &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AddressObjects: []policy.AddressObject{{Name: "wan-ip", Type: policy.AddressPrefix, Values: []string{"10.0.2.1/32"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("fwd", "8080"), tcpSvc("pub", "5002")},
		Rules: []policy.Rule{
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "pub", Name: "published", Enabled: true, From: []string{"wan", "lan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
		},
		NATRules: []policy.NATRule{
			{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"},
				Translate: policy.NATTranslate{Interface: "eth2"}},
			{ID: "fwd", Name: "8080 to h1", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "wan-ip", Service: "fwd"},
				Translate: policy.NATTranslate{Address: "10.0.1.2", Port: 5002}},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, conformanceConfig(p), nil); err != nil {
		t.Fatal(err)
	}

	// RFC 4787 REQ-1, endpoint-independent mapping: one inside address and port keeps one
	// outside port whatever the destination, so applications behind NAT can be reached back.
	a := probe("h1", "udp", "10.0.2.2:6000", "40000")
	b := probe("h1", "udp", "10.0.2.2:6001", "40000")
	mapped := regexp.MustCompile(`^ok from 10\.0\.2\.1:(\d+)$`)
	ma, mb := mapped.FindStringSubmatch(a), mapped.FindStringSubmatch(b)
	if ma == nil || mb == nil || ma[1] != mb[1] {
		t.Errorf("endpoint-independent mapping: %q and %q (want the same 10.0.2.1 port)", a, b)
	}
	// RFC 5382 REQ-1, the same for TCP: one inside address and port, one outside port.
	ta := probe("h1", "tcp", "10.0.2.2:5002", "1500", "42000")
	tb := probe("h1", "tcp", "10.0.2.2:5003", "1500", "42000")
	ma, mb = mapped.FindStringSubmatch(ta), mapped.FindStringSubmatch(tb)
	if ma == nil || mb == nil || ma[1] != mb[1] {
		t.Errorf("TCP endpoint-independent mapping: %q and %q (want the same 10.0.2.1 port)", ta, tb)
	}
	// RFC 5382 REQ-5 and RFC 4787 REQ-5: session timeouts at least the minimums (established TCP
	// 2 h 4 min, transitory TCP 4 min, UDP 2 min). VPP's defaults meet them; an upgrade that
	// changes them must show up here.
	out, err := exec.CommandContext(ctx, "docker", "exec", os.Getenv("GENCORE_VPP_CONTAINER"), "vppctl", "show", "nat", "timeouts").CombinedOutput()
	if err != nil {
		t.Fatalf("nat timeouts: %v %s", err, out)
	}
	for name, minimum := range map[string]int{"tcp-established": 7440, "tcp-transitory": 240, "udp": 120} {
		m := regexp.MustCompile(name + ` timeout: (\d+)sec`).FindSubmatch(out)
		if m == nil {
			t.Errorf("no %s timeout in %q", name, out)
			continue
		}
		if v, _ := strconv.Atoi(string(m[1])); v < minimum {
			t.Errorf("%s timeout %d s, RFC minimum %d s", name, v, minimum)
		}
	}
	runCases(t, "NAT", []conformanceCase{
		{"lan→wan TCP masqueraded", func() string { return probe("h1", "tcp", "10.0.2.2:5002") }, `ok from 10\.0\.2\.1:\d+`},
		{"lan→wan TCP to a closed port: the RST comes back through NAT", func() string { return probe("h1", "tcp", "10.0.2.2:5099") }, `refused`},
		{"lan→wan TCP half-close through NAT", func() string { return probe("h1", "halfclose", "10.0.2.2:5002") }, `ok echo bye`},
		{"lan→wan TCP reset, then a new connection from the same port through NAT", func() string { return probe("h1", "rst-reuse", "10.0.2.2:5002", "43000") }, `ok from 10\.0\.2\.1:\d+`},
		// RFC 5508: the ICMP error is translated back to the inside host.
		{"lan→wan UDP to a closed port: port unreachable through NAT", func() string { return probe("h1", "udp", "10.0.2.2:6999") }, `unreachable`},
		{"port forward wan:8080 → h1:5002", func() string { return probe("h2", "tcp", "10.0.2.1:8080") }, `ok from 10\.0\.2\.2:\d+`},
		// RFC 4787 REQ-9 / RFC 5382 REQ-8, hairpinning: an inside host reaches a forwarded port on
		// the outside address (here its own), the server sees the outside address as the source,
		// and the reply comes from the public port (VPP patch 0004, ADR-0028 addendum).
		{"hairpin lan → wan:8080 → lan", func() string { return probe("h1", "tcp", "10.0.2.1:8080") }, `ok from 10\.0\.2\.1:\d+`},
		{"hairpin UDP to a port not forwarded: not translated", func() string { return probe("h1", "udp", "10.0.2.1:6000") }, `timeout|unreachable`},
		// Nothing else on the outside address answers from the inside network.
		{"wan→NAT address, port not forwarded", func() string { return probe("h2", "tcp", "10.0.2.1:9999") }, `timeout|refused`},
	})
	// The policy decides hairpin connections like the connection they become (lan → lan to
	// 10.0.1.2:5002): without lan in the published rule, the default denies them, also though
	// the public address is the appliance's own (the preamble).
	p.Rules[1].From = []string{"wan"}
	if err := r.Apply(ctx, conformanceConfig(p), nil); err != nil {
		t.Fatal(err)
	}
	p.Zones[0].IntraZoneAction = policy.ActionDeny
	if err := r.Apply(ctx, conformanceConfig(p), nil); err != nil {
		t.Fatal(err)
	}
	runCases(t, "hairpin not allowed", []conformanceCase{
		{"hairpin lan → wan:8080 → lan", func() string { return probe("h1", "tcp", "10.0.2.1:8080") }, `timeout`},
		{"port forward wan:8080 → h1:5002", func() string { return probe("h2", "tcp", "10.0.2.1:8080") }, `ok from 10\.0\.2\.2:\d+`},
		{"lan→wan TCP masqueraded", func() string { return probe("h1", "tcp", "10.0.2.2:5002") }, `ok from 10\.0\.2\.1:\d+`},
	})
}

// TestLiveConformanceTCPIdle: an established TCP connection silent for longer than
// policy.defaults.session_timeouts.tcp_established loses its session, and a shorter silence
// does not (FW-07, ADR-0177). Skipped on a VPP whose ACL plugin cannot take the timeouts (no
// patch 0020).
func TestLiveConformanceTCPIdle(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	cur := NewState()
	if err := vpp.dumpACLTimeouts(ctx, cur); err != nil {
		t.Fatal(err)
	}
	if cur.NoACLTimeouts && conformanceEngine() != appconfig.FirewallEngineV2 {
		t.Skip("VPP's ACL plugin has no session timeout API (patch 0020)")
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	p := &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny,
			// The ACL plugin checks its lists every half timeout and queues an active session
			// again: a silent one goes between 60 and 90 s after its last packet.
			SessionTimeouts: &policy.SessionTimeouts{TCPEstablished: 60, TCPClosing: 10}}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, conformanceConfig(p), nil); err != nil {
		t.Fatal(err)
	}
	if err := vpp.dumpACLTimeouts(ctx, cur); err != nil || !cur.NoACLTimeouts && (cur.ACLTimeouts[1] != 60 || cur.ACLTimeouts[2] != 10) {
		t.Fatalf("ACL plugin timeouts read back: %v %v", cur.ACLTimeouts, err)
	}
	short := make(chan string, 1)
	go func() { short <- probe("h1", "idle", "10.0.2.2:5002", "5") }()
	runCases(t, "TCP idle", []conformanceCase{
		{"silent 100 s, past 1.5 times the 60 s idle timeout: the session is gone", func() string { return probe("h1", "idle", "10.0.2.2:5002", "100") }, `expired: .*`},
		{"silent 5 s: the connection lives", func() string { return <-short }, `alive`},
	})
}

// TestLiveConformanceIPv6: the stateful guarantees hold for IPv6 (h1 2001:db8:1::2 on the lan
// side, h2 2001:db8:2::2 on the wan side), with neighbour discovery and ICMPv6 errors working
// through the firewall.
func TestLiveConformanceIPv6(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	hosts := `ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace default via 2001:db8:2::1`
	if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", hosts).CombinedOutput(); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h2 -6 addr flush dev veth-bp scope global").Run()
	})
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := conformanceConfig(&policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("pub", "5002"), tcpSvc("blocked", "5004")},
		Rules: []policy.Rule{
			{ID: "deny", Name: "no 5004 out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"blocked"}, Action: policy.ActionDeny},
			{ID: "pub", Name: "publish 5002", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}})
	c.Network.Interfaces[0].Addresses = append(c.Network.Interfaces[0].Addresses, "2001:db8:1::1/64")
	c.Network.Interfaces[1].Addresses = append(c.Network.Interfaces[1].Addresses, "2001:db8:2::1/64")
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	judged := v2Judging(t, ctx, vpp)
	defer judged()
	runCases(t, "IPv6", []conformanceCase{
		{"lan→wan TCP", func() string { return probe("h1", "tcp", "[2001:db8:2::2]:5002") }, `ok from \[2001:db8:1::2\]:\d+`},
		{"lan→wan UDP, reply through the session", func() string { return probe("h1", "udp", "[2001:db8:2::2]:6000") }, `ok from \[2001:db8:1::2\]:\d+`},
		{"wan→lan UDP unsolicited", func() string { return probe("h2", "udp", "[2001:db8:1::2]:6000") }, `timeout`},
		{"wan→lan TCP not published", func() string { return probe("h2", "tcp", "[2001:db8:1::2]:5004") }, `timeout`},
		{"wan→lan TCP published", func() string { return probe("h2", "tcp", "[2001:db8:1::2]:5002") }, `ok from \[2001:db8:2::2\]:\d+`},
		{"lan→wan TCP denied by an earlier rule", func() string { return probe("h1", "tcp", "[2001:db8:2::2]:5004") }, `timeout`},
		{"lan→wan TCP to a closed port: the RST comes back", func() string { return probe("h1", "tcp", "[2001:db8:2::2]:5099") }, `refused`},
		{"lan→wan TCP half-close: data after the FIN", func() string { return probe("h1", "halfclose", "[2001:db8:2::2]:5002") }, `ok echo bye`},
		// ICMPv6 errors about an allowed flow reach its sender (related traffic).
		{"lan→wan UDP to a closed port: ICMPv6 port unreachable comes back", func() string { return probe("h1", "udp", "[2001:db8:2::2]:6999") }, `unreachable`},
	})
}

// TestLiveConformanceUsersSchedules: user-based rules (ADR-0050) and time-based rules (ADR-0049)
// end to end. A user rule allows h1 out only while alice is logged in at h1's address; a
// schedule rule allows tcp/5003 out until its window ends. The agent re-applies on login
// changes and when a schedule starts or ends (Resync), as here.
func TestLiveConformanceUsersSchedules(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	var mu sync.Mutex
	logins := map[string]netip.Addr{}
	users := func(names []string) []netip.Addr {
		mu.Lock()
		defer mu.Unlock()
		var out []netip.Addr
		for _, n := range names {
			if a, ok := logins[n]; ok {
				out = append(out, a)
			}
		}
		return out
	}
	login := func(user, addr string) {
		mu.Lock()
		if addr == "" {
			delete(logins, user)
		} else {
			logins[user] = netip.MustParseAddr(addr)
		}
		mu.Unlock()
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		Users: users})
	end := time.Now().Add(20 * time.Second).UTC()
	c := conformanceConfig(&policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("web", "5002"), tcpSvc("timed", "5003")},
		Schedules: []policy.Schedule{{Name: "window", Absolute: &policy.Absolute{
			Start: end.Add(-time.Hour).Format(time.RFC3339), End: end.Format(time.RFC3339)}}},
		Rules: []policy.Rule{
			{ID: "u", Name: "alice out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"web"}, Users: []string{"alice"}, Action: policy.ActionAllow},
			{ID: "s", Name: "timed out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"timed"}, Schedule: "window", Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}})
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	open := r.ActiveSchedules(time.Now())
	if open != "window" {
		t.Fatalf("active schedules while the window is open: %q", open)
	}
	resync := func() {
		t.Helper()
		if _, err := r.Resync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	web := func() string { return probe("h1", "tcp", "10.0.2.2:5002") }
	timed := func() string { return probe("h1", "tcp", "10.0.2.2:5003") }

	runCases(t, "nobody logged in, window open", []conformanceCase{
		{"user rule", web, `timeout`},
		{"schedule rule", timed, `ok from 10\.0\.1\.2:\d+`},
	})
	login("alice", "10.0.1.2")
	resync()
	runCases(t, "alice at h1", []conformanceCase{{"user rule", web, `ok from 10\.0\.1\.2:\d+`}})
	login("alice", "10.0.1.99")
	resync()
	runCases(t, "alice elsewhere", []conformanceCase{{"user rule", web, `timeout`}})
	login("alice", "")
	resync()
	runCases(t, "alice logged out", []conformanceCase{{"user rule", web, `timeout`}})

	// The window ends: the agent sees the active schedules change and re-applies. A connection
	// opened inside the window is held across its end.
	if time.Until(end) < 2*time.Second {
		t.Fatalf("the window closed before the test reached it (%s left)", time.Until(end))
	}
	held := make(chan string, 1)
	secs := strconv.Itoa(int(time.Until(end).Seconds()) + 3)
	go func() { held <- probe("h1", "hold", "10.0.2.2:5003", secs) }()
	time.Sleep(time.Until(end) + 500*time.Millisecond)
	if after := r.ActiveSchedules(time.Now()); after == open {
		t.Fatalf("active schedules unchanged at the end of the window: %q", after)
	}
	resync()
	runCases(t, "window closed", []conformanceCase{
		{"schedule rule, new connection", timed, `timeout`},
		// As with any policy change, a connection opened inside the window continues.
		{"schedule rule, connection opened inside the window", func() string { return <-held }, `alive \d+`},
	})
}

// TestLiveConformanceAccessControl: network access control (FW-15, ADR-0112) in VPP. h1 in the
// controlled lan zone reaches nothing beyond the appliance until it is authorized; an allow
// rule naming it changes nothing until then. Once authorized (the agent recompiles at once)
// its connections pass within the 5-second acceptance limit; once revoked, new ones stop.
func TestLiveConformanceAccessControl(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	var mu sync.Mutex
	var allowed []netip.Addr
	authorize := func(as ...netip.Addr) {
		mu.Lock()
		allowed = as
		mu.Unlock()
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		Authorized: func() []netip.Addr {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(allowed)
		}})
	c := conformanceConfig(&policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("web", "5002")},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"web"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}})
	c.Identity = &appconfig.Identity{AccessControl: &appconfig.AccessControl{Zones: []string{"lan"}, Mode: appconfig.AccessApproval}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	web := func() string { return probe("h1", "tcp", "10.0.2.2:5002") }
	runCases(t, "unknown device", []conformanceCase{
		{"lan→wan TCP allowed by a rule, device not authorized", web, `timeout`},
		// The wan side is not controlled: h2's own traffic is untouched by lan's control.
		{"wan→lan TCP, nothing allows it", func() string { return probe("h2", "tcp", "10.0.1.2:5002") }, `timeout`},
	})
	start := time.Now()
	authorize(netip.MustParseAddr("10.0.1.2"))
	if _, err := r.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	runCases(t, "approved", []conformanceCase{{"lan→wan TCP", web, `ok from 10\.0\.1\.2:\d+`}})
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("approval took %s to take effect (limit 5 s)", d)
	} else {
		t.Logf("approval effective after %s", d.Round(time.Millisecond))
	}
	// A connection opened while approved ends with the revocation (ADR-0169).
	held := make(chan string, 1)
	go func() { held <- probe("h1", "hold", "10.0.2.2:5002", "4") }()
	time.Sleep(1500 * time.Millisecond)
	authorize(netip.MustParseAddr("10.0.1.99"))
	if _, err := r.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	runCases(t, "revoked, another device approved", []conformanceCase{
		{"lan→wan TCP", web, `timeout`},
		{"connection opened while approved", func() string { return <-held }, `broken after \d+.*`},
	})
	authorize(netip.MustParseAddr("10.0.1.2"))
	if _, err := r.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	runCases(t, "approved again", []conformanceCase{{"lan→wan TCP", web, `ok from 10\.0\.1\.2:\d+`}})
}

// TestLiveFloodProtection: zone flood protection (FW-06, ADR-0134) with engine v1, which runs
// gfw v2 in shadow mode for it: a SYN flood into the wan zone is cut to its maximum rate, and a
// lan source cannot hold more sessions than its limit.
func TestLiveFloodProtection(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	if s, err := vpp.GfwV2Stats(ctx); err != nil || !s.Available {
		t.Skip("this VPP's gfw has no v2 (ADR-0130)")
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := conformanceConfig(&policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{
			{Name: "lan", Interfaces: []string{"eth1"}, Protection: &policy.ZoneProtection{Flood: &policy.FloodProtection{MaxSessionsPerSource: 4}}},
			{Name: "wan", Interfaces: []string{"eth2"}, Protection: &policy.ZoneProtection{Flood: &policy.FloodProtection{
				SYN: &policy.FloodThreshold{Alarm: 10, Activate: 20, Maximum: 40}}}},
		},
		ServiceObjects: []policy.ServiceObject{tcpSvc("pub", "5002")},
		Rules: []policy.Rule{
			{ID: "pub", Name: "publish 5002", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}})
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	// Sessions h1 still holds from an earlier test or run count against its new limit.
	h1 := netip.MustParseAddr("10.0.1.2")
	closeSessionsFrom(ctx, t, vpp, h1)
	if got := probe("h1", "tcp", "10.0.2.2:5002"); !strings.HasPrefix(got, "ok") {
		t.Fatalf("lan → wan before any flood: %q", got)
	}

	// 300 connections at once into wan: about the maximum rate gets through.
	got := probe("h2", "burst", "10.0.1.2:5002", "300", "200")
	var k, n int
	if _, err := fmt.Sscanf(got, "ok %d of %d", &k, &n); err != nil || k < 1 || k > 120 {
		t.Fatalf("SYN flood: %q, want a few dozen of 300 through", got)
	}
	fs, err := vpp.GfwV2Flood(ctx)
	if err != nil || len(fs) != 2 {
		t.Fatalf("flood state: %+v %v", fs, err)
	}
	wan := fs[1]
	if wan.Maximum[0] != 40 || wan.MaxDrops[0]+wan.RedDrops[0] == 0 || !wan.Alarming[0] {
		t.Fatalf("wan flood state %+v", wan)
	}
	t.Logf("SYN flood: %d of %d through; dropped %d at random, %d over the maximum", k, n, wan.RedDrops[0], wan.MaxDrops[0])

	// A lan source holds 4 sessions at most. h1's sessions so far (the probe above, and those
	// of an earlier run, which count until SFDP removes them) are closed first, so the limit
	// sees the burst alone.
	closeSessionsFrom(ctx, t, vpp, h1)
	got = probe("h1", "burst", "10.0.2.2:5003", "8", "1500")
	if got != "ok 4 of 8" {
		t.Fatalf("per-source limit: %q, want 4 of 8", got)
	}
	fs, _ = vpp.GfwV2Flood(ctx)
	if fs[0].MaxPerSource != 4 || fs[0].SourceDrops < 4 {
		t.Fatalf("lan flood state %+v", fs[0])
	}
}

// TestLiveGfwV2ALG: the FTP ALG (ADR-0138) in shadow mode. Passive FTP works as before; in
// active mode the server's data connection, which the zone default denies, is judged by v2 as
// an ALG allow (stage 1, which has no ALG, still drops it until v2 enforces, FW-10); a PORT
// naming another host (bounce) is refused; disabled_algs turns the ALG off.
func TestLiveGfwV2ALG(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	if s, err := vpp.GfwV2Stats(ctx); err != nil || !s.Available {
		t.Skip("this VPP's gfw has no v2 (ADR-0130)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if out, err := exec.Command("docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "probe", "ftp-serve", "21").CombinedOutput(); err != nil {
		t.Fatalf("ftp server: %v %s", err, out)
	}
	time.Sleep(200 * time.Millisecond)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	pol := &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	c := conformanceConfig(pol)
	c.Security.FirewallEngine = appconfig.FirewallEngineV2Shadow
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	before, _ := vpp.GfwV2Stats(ctx)

	if got := probe("h1", "ftp-pasv", "10.0.2.2:21"); got != "ok data" {
		t.Fatalf("passive FTP: %q", got)
	}
	// Active: stage 1 (no ALG) drops the server's connection; v2 allows it as expected.
	if got := probe("h1", "ftp-port", "10.0.2.2:21"); got != "timeout" {
		t.Fatalf("active FTP under stage 1: %q, want timeout", got)
	}
	sessions, err := vpp.GfwV2Sessions(ctx, 10000)
	if err != nil {
		t.Fatal(err)
	}
	h1, h2 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	found := false
	for _, x := range sessions {
		if x.Src == h2 && x.Dst == h1 && x.Proto == 6 && x.Verdict == GfwV2VerdictALG {
			found = true
		}
	}
	if !found {
		now, _ := vpp.GfwV2Stats(ctx)
		t.Fatalf("no ALG-allowed data connection among %d sessions %+v; stats %+v", len(sessions), sessions, now)
	}
	// A PORT naming another host is refused.
	_ = probe("h1", "ftp-port", "10.0.2.2:21", "10.0.1.99")
	after, _ := vpp.GfwV2Stats(ctx)
	if after.ALGExpected-before.ALGExpected != 2 || after.ALGAllowed-before.ALGAllowed != 1 || after.ALGRefused-before.ALGRefused != 1 {
		t.Fatalf("ALG counters: expected %d allowed %d refused %d", after.ALGExpected-before.ALGExpected,
			after.ALGAllowed-before.ALGAllowed, after.ALGRefused-before.ALGRefused)
	}

	// Turned off: nothing is announced.
	pol.Defaults.DisabledALGs = []string{policy.ALGFTP}
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	_ = probe("h1", "ftp-port", "10.0.2.2:21")
	if off, _ := vpp.GfwV2Stats(ctx); off.ALGExpected != after.ALGExpected {
		t.Fatalf("ALG off still announced %d", off.ALGExpected-after.ALGExpected)
	}
}

// AGT-11 (ADR-0141): connections imported from the HA peer run on without a SYN.
//   - Imported before their packets come (the usual failover): a mid-stream segment from either
//     side takes the session over.
//   - Imported late (a failover within the sync interval): the node first denies the segments
//     as out of state; the import takes that session over and the connection, retransmitting,
//     keeps going.
//
// The second is played with a held connection whose session is removed from SFDP, as a node
// that had no export lacks it; the control removes it without an import and the connection
// breaks.
// A UDP session keeps its zone's UDP timeout whatever its payload (FW-08): SFDP's TCP check
// once ran on every session and read UDP payload bytes as TCP flags. The probe's answer ("from
// 10.0.1.2:…") has 0x31 where the flags would be, FIN among them, and ended the session at once.
func TestLiveGfwV2UDPTimeout(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	p := &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	c := conformanceConfig(p)
	c.Security.FirewallEngine = appconfig.FirewallEngineV2
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	out := probe("h1", "udp", "10.0.2.2:6000")
	if !strings.HasPrefix(out, "ok from 10.0.1.2:") {
		t.Fatalf("udp: %s", out)
	}
	sport, _ := strconv.Atoi(out[strings.LastIndex(out, ":")+1:])
	time.Sleep(3 * time.Second)
	ss, err := vpp.GfwV2Sessions(ctx, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ss {
		if x.Proto == protoUDP && x.SrcPort == uint16(sport) && x.DstPort == 6000 {
			return
		}
	}
	t.Fatalf("the UDP session from port %d ended within 3 s (UDP timeout %d s)", sport, policy.DefaultUDP)
}

func TestLiveGfwV2Import(t *testing.T) {
	ctx, vpp, probe := conformanceHosts(t, true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	p := &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	c := conformanceConfig(p)
	c.Security.FirewallEngine = appconfig.FirewallEngineV2
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	lan, ok := r.GfwV2ZoneIndex("lan")
	if !ok {
		t.Fatal("no lan zone index")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	vppctl := func(args ...string) string {
		out, _ := exec.CommandContext(ctx, "docker", append([]string{"exec", ctr, "vppctl", "-s", "/run/vpp/cli.sock"}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	src, dst := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	// Crafted connections go to a port nothing else uses, from client ports drawn per run (below
	// the ephemeral range): sessions of an earlier run on the same VPP live on (their timeout is
	// the established one) and must not meet this run's.
	const crafted = 5007
	base := uint16(20000 + time.Now().UnixNano()%10000)
	p0, p1, p2, p3 := base, base+1, base+2, base+3
	imp := func(sport, dport uint16) (int, int) {
		t.Helper()
		n, again, refused, err := vpp.GfwV2Import(ctx, []GfwV2Import{{Zone: lan, Proto: protoTCP, Src: src, Dst: dst, SrcPort: sport, DstPort: dport}})
		if err != nil || refused != 0 {
			t.Fatalf("import %d: refused %d, %v", sport, refused, err)
		}
		return n, again
	}
	before, err := vpp.GfwV2Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Both hosts' neighbour entries first: a crafted segment is a single packet, and the
	// first one toward an unresolved neighbour is dropped while VPP resolves it.
	if got := probe("h1", "udp", "10.0.2.2:6000"); !strings.HasPrefix(got, "ok") {
		t.Fatalf("lan→wan UDP first: %s", got)
	}
	if n, _ := imp(p1, crafted); n != 1 {
		t.Fatalf("%d not imported", p1)
	}
	if n, _ := imp(p2, crafted); n != 1 {
		t.Fatalf("%d not imported", p2)
	}
	if n, again := imp(p1, crafted); n != 0 || again != 1 { // the peer's full export again
		t.Fatalf("%d again: %d imported, %d refreshed", p1, n, again)
	}
	segment := func(sniffHost string, port uint16, craftHost, from, to string) string {
		got := make(chan string, 1)
		go func() { got <- probe(sniffHost, "sniff-tcp", fmt.Sprint(port), "A", "1500") }()
		time.Sleep(300 * time.Millisecond)
		probe(craftHost, "craft-tcp", from, to, "A")
		return <-got
	}
	lanEnd := func(p uint16) string { return fmt.Sprintf("10.0.1.2:%d", p) }
	wanEnd := fmt.Sprintf("10.0.2.2:%d", crafted)
	runCases(t, "imported before its packets", []conformanceCase{
		{"lan→wan ACK, not imported: out of state", func() string { return segment("h2", crafted, "h1", lanEnd(p0), wanEnd) }, `nothing`},
		{"lan→wan ACK of an imported connection", func() string { return segment("h2", crafted, "h1", lanEnd(p1), wanEnd) }, `seen A from 10\.0\.1\.2:` + fmt.Sprint(p1)},
		{"wan→lan ACK of an imported connection (its reply side first)", func() string { return segment("h1", p2, "h2", wanEnd, lanEnd(p2)) }, `seen A from 10\.0\.2\.2:` + fmt.Sprint(crafted)},
	})
	// The CLI (support) does the same.
	cliImport := func() string {
		return vppctl("gfw", "v2", "import", "zone", fmt.Sprint(lan), "tcp", "10.0.1.2", fmt.Sprint(p3), "10.0.2.2", fmt.Sprint(crafted))
	}
	if a, b := cliImport(), cliImport(); a != "imported" || b != "refreshed" {
		t.Errorf("CLI import: %q then %q", a, b)
	}

	// held runs a connection lan→wan for 5 s (a request every 200 ms); 1 s in, during acts on its
	// session: the one judged since the hold started.
	held := func(during func(x GfwV2Session)) string {
		got := make(chan string, 1)
		start := time.Now().Add(-100 * time.Millisecond)
		go func() { got <- probe("h1", "hold", "10.0.2.2:5002", "5") }()
		time.Sleep(time.Second)
		ss, err := vpp.GfwV2Sessions(ctx, 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ss {
			if x.Proto == protoTCP && x.DstPort == 5002 && x.Dst == dst && x.State == 1 && x.JudgedAt.After(start) {
				during(x)
				return <-got
			}
		}
		<-got
		return "no session found"
	}
	// removed kills the session and waits for the connection's next segment to be denied as out
	// of state on a new one.
	removed := func(x GfwV2Session) bool {
		vppctl("kill", "sfdp", "session", "index", fmt.Sprint(x.Index))
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			ss, _ := vpp.GfwV2Sessions(ctx, 1<<16)
			for _, y := range ss {
				if y.Proto == protoTCP && y.SrcPort == x.SrcPort && y.DstPort == 5002 && y.Verdict == GfwV2VerdictState {
					return true
				}
			}
		}
		t.Errorf("connection from port %d: no out-of-state denial after its session was removed", x.SrcPort)
		return false
	}
	runCases(t, "imported after its packets", []conformanceCase{
		{"control: a held connection, its session kept", func() string { return held(func(GfwV2Session) {}) }, `alive \d+`},
		{"its session removed, no import: the connection breaks", func() string {
			got := held(func(x GfwV2Session) { removed(x) })
			return regexp.MustCompile(`^broken after \d+`).FindString(got)
		}, `broken after \d+`},
		{"its session removed, then imported: the connection keeps going", func() string {
			return held(func(x GfwV2Session) {
				if removed(x) {
					if n, _ := imp(x.SrcPort, 5002); n != 1 {
						t.Errorf("late import of %d not taken", x.SrcPort)
					}
				}
			})
		}, `alive \d+`},
	})

	after, err := vpp.GfwV2Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d := func(a, b uint64) uint64 { return a - b }
	if d(after.Imported, before.Imported) != 4 || d(after.ImportRefreshed, before.ImportRefreshed) != 2 ||
		d(after.ImportTookOver, before.ImportTookOver) != 1 || d(after.Adopted, before.Adopted) != 3 {
		t.Errorf("imported %d, refreshed %d, took over %d, adopted %d; want 4, 2, 1, 3", d(after.Imported, before.Imported),
			d(after.ImportRefreshed, before.ImportRefreshed), d(after.ImportTookOver, before.ImportTookOver), d(after.Adopted, before.Adopted))
	}
	// An import into a zone that does not exist is refused.
	if _, _, refused, err := vpp.GfwV2Import(ctx, []GfwV2Import{{Zone: 250, Proto: protoTCP, Src: src, Dst: dst, SrcPort: 1, DstPort: 2}}); err != nil || refused != 1 {
		t.Errorf("unknown zone: refused %d, %v", refused, err)
	}
}

// closeSessionsFrom closes the gfw v2 sessions src opened and waits until they are gone.
func closeSessionsFrom(ctx context.Context, t *testing.T, vpp *GoVPP, src netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sessions, err := vpp.GfwV2Sessions(ctx, 10000)
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, x := range sessions {
			if x.Src == src {
				open++
				if err := vpp.GfwV2SessionClose(ctx, x.Index, x.SessionID); err != nil && !errors.Is(err, ErrSessionGone) {
					t.Fatal(err)
				}
			}
		}
		if open == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions from %s still open", open, src)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
