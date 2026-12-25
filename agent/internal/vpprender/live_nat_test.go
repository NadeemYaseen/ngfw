package vpprender

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// liveSh runs a shell script in the dev VPP container.
func liveSh(ctx context.Context, script string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", os.Getenv("GENCORE_VPP_CONTAINER"), "sh", "-c", script).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// natLiveConfig: h1 (10.0.1.2) on eth1 in zone lan, h2 (10.0.2.2) on eth2 in zone wan; rules
// allow lan → wan and wan → lan tcp/5000 only. Neither Internet host routes back to the LAN.
func natLiveConfig(rules []policy.NATRule, objs ...policy.AddressObject) *appconfig.Config {
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AddressObjects: objs,
		ServiceObjects: []policy.ServiceObject{{Name: "app", Protocol: policy.ProtoTCP, Ports: "5000"}, {Name: "pub", Protocol: policy.ProtoTCP, Ports: "8080"}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "2", Name: "app in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"app"}, Action: policy.ActionAllow},
		},
		NATRules: rules,
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	return c
}

// TestLiveNATStatic checks 1:1 NAT and a port forward on extra public addresses (addresses no
// interface holds; nat44-ed answers ARP for them), FW-03.
func TestLiveNATStatic(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, false)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	check := func(stage, name string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s = %t, want %t", stage, name, got, want)
		}
	}
	h1 := policy.AddressObject{Name: "h1", Type: policy.AddressPrefix, Values: []string{"10.0.1.2/32"}}
	fwd := policy.AddressObject{Name: "fwd-ip", Type: policy.AddressPrefix, Values: []string{"10.0.2.51/32"}}
	cfg := natLiveConfig([]policy.NATRule{
		{ID: "n1", Name: "h1 1:1", Enabled: true, Type: policy.NATStatic, Match: policy.NATMatch{Src: "h1", ToZone: "wan"}, Translate: policy.NATTranslate{Address: "10.0.2.50"}},
		{ID: "n2", Name: "fwd", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "fwd-ip", Service: "pub"}, Translate: policy.NATTranslate{Address: "10.0.1.2", Port: 5000}},
	}, h1, fwd)
	apply(&appconfig.Config{})
	apply(cfg)
	_, _ = liveSh(ctx, "ip -n h2 neigh flush all")
	check("1:1", "wan → 10.0.2.50:5000 (policy allows 5000)", tcp("h2", "10.0.2.50", "5000"), true)
	check("1:1", "wan → 10.0.2.50:5001 (policy does not)", tcp("h2", "10.0.2.50", "5001"), false)
	check("1:1", "wan ping 10.0.2.50 (policy does not allow it)", ping("h2", "10.0.2.50"), false)
	check("1:1", "h1 → wan (leaves as 10.0.2.50)", tcp("h1", "10.0.2.2", "5001"), true)
	check("forward", "wan → 10.0.2.51:8080 → h1:5000", tcp("h2", "10.0.2.51", "8080"), true)
	ss, err := vpp.NATSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range ss {
		if s.Inside.Addr().String() == "10.0.1.2" && s.Remote.String() == "10.0.2.2:5001" {
			found = s.Outside.Addr().String() == "10.0.2.50" && s.Outside.Port() == s.Inside.Port()
		}
	}
	if !found {
		t.Errorf("h1's connection did not leave as 10.0.2.50 with its own port: %+v", ss)
	}
	if out, _ := liveSh(ctx, "ip -n h2 neigh show 10.0.2.50"); !strings.Contains(out, "lladdr") {
		t.Errorf("no ARP answer for the extra address: %q", out)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	// The reverse form names the public address; changing it moves the mapping.
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects, policy.AddressObject{Name: "pub2", Type: policy.AddressPrefix, Values: []string{"10.0.2.52/32"}})
	cfg.Policy.NATRules[0] = policy.NATRule{ID: "n1", Name: "h1 1:1", Enabled: true, Type: policy.NATStatic, Match: policy.NATMatch{Dst: "pub2", FromZone: "wan"}, Translate: policy.NATTranslate{Address: "10.0.1.2"}}
	apply(cfg)
	check("moved", "wan → 10.0.2.52:5000", tcp("h2", "10.0.2.52", "5000"), true)
	check("moved", "wan → 10.0.2.50:5000 (old address)", tcp("h2", "10.0.2.50", "5000"), false)
	apply(&appconfig.Config{})
	if st, _ := vpp.Dump(ctx); st.NAT.used() || len(st.ACLs)+len(st.Interfaces) != 0 {
		t.Fatalf("left behind: %+v", st.NAT)
	}
}

// TestLiveNATSeveral checks two source NAT rules, one per Internet link: each link's traffic
// leaves with that link's address (nat44-ed chooses by egress interface), FW-03. h2 (eth2) and
// h4 (eth3) only reach their own subnet, so a wrong address gets no answer.
func TestLiveNATSeveral(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, false)
	if out, err := liveSh(ctx, `ip -n h4 addr flush dev veth-cp; ip -n h4 addr add 10.0.4.2/24 dev veth-cp
		ip -n h1 addr add 10.0.1.3/24 dev veth-ap; ip -n h1 addr add 10.0.1.4/24 dev veth-ap; ip -n h1 addr add 10.0.1.5/24 dev veth-ap
		true`); err != nil {
		t.Fatalf("h4: %v %s", err, out)
	}
	cmd := exec.CommandContext(ctx, "docker", "exec", "-d", os.Getenv("GENCORE_VPP_CONTAINER"), "ip", "netns", "exec", "h4", "sh", "-c",
		"echo $$ > /run/gc-listen-h4-5001.pid; while :; do echo hi | nc -l -N -p 5001 >/dev/null 2>&1; done")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("listener: %v %s", err, out)
	}
	t.Cleanup(func() { _, _ = liveSh(context.Background(), "ip -n h4 addr flush dev veth-cp") })
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := natLiveConfig([]policy.NATRule{
		{ID: "n1", Name: "wan out", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}},
		{ID: "n2", Name: "wan2 out", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{ToZone: "wan2"}, Translate: policy.NATTranslate{Address: "10.0.4.1"}},
	})
	cfg.Network.Interfaces = append(cfg.Network.Interfaces, appconfig.Interface{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.4.1/24"}}})
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "wan2", Interfaces: []string{"eth3"}})
	cfg.Policy.Rules[0].To = []string{"wan", "wan2"}
	cfg.Policy.Defaults.NATSessionLimit = 1000
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	from := func(src, to string) bool {
		out, _ := liveSh(ctx, "echo x | ip netns exec h1 nc -w2 -N -s "+src+" "+to+" 5001")
		return strings.Contains(out, "hi")
	}
	for _, src := range []string{"10.0.1.2", "10.0.1.3", "10.0.1.4", "10.0.1.5"} {
		if !from(src, "10.0.2.2") {
			t.Errorf("%s → h2 (by eth2) got no answer", src)
		}
		if !from(src, "10.0.4.2") {
			t.Errorf("%s → h4 (by eth3) got no answer", src)
		}
	}
	ss, err := vpp.NATSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, s := range ss {
		want := map[string]string{"10.0.2.2": "10.0.2.1", "10.0.4.2": "10.0.4.1"}[s.Remote.Addr().String()]
		if want != "" && strings.HasPrefix(s.Inside.Addr().String(), "10.0.1.") && s.Outside.Addr().String() != want {
			t.Errorf("session %s → %s left as %s, want %s", s.Inside, s.Remote, s.Outside, want)
		}
		if want != "" && strings.HasPrefix(s.Inside.Addr().String(), "10.0.1.") {
			seen++
		}
	}
	if seen < 8 {
		t.Errorf("%d sessions of the 8 connections listed", seen)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}

	// Session limit (per thread): 1000 sessions, then new flows that need NAT are dropped.
	if out, err := liveSh(ctx, "vppctl show nat44 summary"); err != nil || !strings.Contains(out, "max translations per thread: 1000 fib 0") {
		t.Errorf("limit not set: %v %s", err, out)
	}
	if out, err := liveSh(ctx, `ip netns exec h1 sh -c 'p=20000; while [ $p -lt 21200 ]; do echo x | nc -u -w0 -p $p 10.0.2.2 9 2>/dev/null; p=$((p+1)); done'`); err != nil {
		t.Fatalf("flows: %v %s", err, out)
	}
	// The limit holds per thread: with workers, the earlier connections' sessions may sit on
	// another thread than these flows'.
	out, _ := liveSh(ctx, "vppctl show nat44 sessions | grep -- '-------- thread'")
	most := -1
	for _, m := range regexp.MustCompile(`thread \d+ \S+: (\d+) sessions`).FindAllStringSubmatch(out, -1) {
		if n, _ := strconv.Atoi(m[1]); n > most {
			most = n
		}
	}
	if most > 1000 || most < 900 {
		t.Errorf("%d sessions on the fullest thread with a limit of 1000 per thread\n%s", most, out)
	}
	if errs, _ := liveSh(ctx, "vppctl show errors"); !strings.Contains(strings.ToLower(errs), "maximum sessions exceeded") {
		t.Errorf("no drop for the session limit:\n%s", errs)
	}
	cfg.Policy.Defaults.NATSessionLimit = 0
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if out, _ := liveSh(ctx, "vppctl show nat44 summary"); !strings.Contains(out, fmt.Sprintf("max translations per thread: %d fib 0", natSessions)) {
		t.Errorf("limit not restored: %s", out)
	}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
}
