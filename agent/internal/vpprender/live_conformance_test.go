package vpprender

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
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

func conformanceConfig(p *policy.Policy) *appconfig.Config {
	c := &appconfig.Config{}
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
var knownGaps = map[string]struct{ task, today string }{
	"hairpin lan → wan:8080 → lan": {"FW-03 hairpinning (stage-1 NAT translates only on the outside interface, ADR-0028)", `timeout|refused`},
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
			ServiceObjects: []policy.ServiceObject{tcpSvc("pub", "5002"), tcpSvc("rej", "5003"), tcpSvc("blocked", "5004")},
			Rules: []policy.Rule{
				{ID: "deny", Name: "no 5004 out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"blocked"}, Action: policy.ActionDeny},
				{ID: "rej", Name: "reject 5003 in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"rej"}, Action: policy.ActionReject},
				{ID: "pub", Name: "publish 5002", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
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
	runCases(t, "NAT", []conformanceCase{
		{"lan→wan TCP masqueraded", func() string { return probe("h1", "tcp", "10.0.2.2:5002") }, `ok from 10\.0\.2\.1:\d+`},
		// RFC 5508: the ICMP error is translated back to the inside host.
		{"lan→wan UDP to a closed port: port unreachable through NAT", func() string { return probe("h1", "udp", "10.0.2.2:6999") }, `unreachable`},
		{"port forward wan:8080 → h1:5002", func() string { return probe("h2", "tcp", "10.0.2.1:8080") }, `ok from 10\.0\.2\.2:\d+`},
		// RFC 4787 REQ-9, hairpinning: an inside host reaches a forwarded port on the outside
		// address. A known gap today (knownGaps).
		{"hairpin lan → wan:8080 → lan", func() string { return probe("h1", "tcp", "10.0.2.1:8080") }, `ok from .*`},
		// Nothing else on the outside address answers from the inside network.
		{"wan→NAT address, port not forwarded", func() string { return probe("h2", "tcp", "10.0.2.1:9999") }, `timeout|refused`},
	})
}
