package vpprender

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveFirewall sends real traffic through VPP between the test hosts h1 (behind veth-a,
// zone lan) and h2 (behind veth-b, zone wan) of tools/vpp-dev (ADR-0027). It needs
// GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (the container name, gc-vpp).
// liveHosts prepares the tools/vpp-dev test hosts h1 (10.0.1.2 behind veth-a) and h2 (10.0.2.2
// behind veth-b) with listeners on tcp/5000 and 5001, and connects to VPP. withRouteBack gives
// h2 a route to h1's subnet; without it h2 behaves like an Internet host and only NAT reaches it.
func liveHosts(t *testing.T, withRouteBack bool) (ctx context.Context, vpp *GoVPP, ping func(from, to string) bool, tcp func(from, to, port string) bool) {
	t.Helper()
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// Test hosts: addresses, default routes, and listeners on tcp/5000 and 5001 that answer "hi".
	if out, err := sh(`for h in 1 2; do ip -n h$h addr flush dev veth-$( [ $h = 1 ] && echo a || echo b )p; done
		ip -n h1 addr add 10.0.1.2/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1
		ip -n h2 addr add 10.0.2.2/24 dev veth-bp; ip -n h2 route replace default via 10.0.2.1
		pkill -x nc 2>/dev/null; true`); err != nil {
		t.Fatalf("hosts: %v %s", err, out)
	}
	t.Cleanup(func() {
		// The listener loops by their PIDs, then their nc.
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "for f in /run/gc-listen-*.pid; do [ -f $f ] && kill $(cat $f); done; sleep 0.2; pkill -x nc; ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp").Run()
	})
	for _, h := range []string{"h1", "h2"} {
		for _, port := range []string{"5000", "5001"} {
			cmd := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", h, "sh", "-c",
				"echo $$ > /run/gc-listen-"+h+"-"+port+".pid; while :; do echo hi | nc -l -N -p "+port+" >/dev/null 2>&1; done")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("listener: %v %s", err, out)
			}
		}
	}
	ping = func(from, to string) bool {
		_, err := sh("ip netns exec " + from + " ping -c2 -W1 " + to)
		return err == nil
	}
	tcp = func(from, to, port string) bool {
		out, _ := sh("echo x | ip netns exec " + from + " nc -w2 -N " + to + " " + port)
		return strings.Contains(out, "hi")
	}

	if withRouteBack {
		if out, err := sh("ip -n h2 route replace default via 10.0.2.1"); err != nil {
			t.Fatalf("route: %v %s", err, out)
		}
	} else {
		_, _ = sh("ip -n h2 route del default")
	}
	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Disconnect)
	vpp, err = NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, vpp, ping, tcp
}

func TestLiveFirewall(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := func(open string) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{
			{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
			{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		}
		if open == "" {
			return c
		}
		c.Policy = &policy.Policy{SchemaVersion: 1,
			Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
			ServiceObjects: []policy.ServiceObject{{Name: "svc", Protocol: policy.ProtoTCP, Ports: open}},
			Rules: []policy.Rule{
				{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
				{ID: "2", Name: "publish", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"svc"}, Action: policy.ActionAllow},
			},
			Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
		return c
	}
	apply := func(c *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	type check struct {
		name string
		got  func() bool
		want bool
	}
	expect := func(stage string, cs []check) {
		t.Helper()
		for _, c := range cs {
			if got := c.got(); got != c.want {
				t.Errorf("%s: %s = %t, want %t", stage, c.name, got, c.want)
			}
		}
	}
	apply(&appconfig.Config{})
	apply(cfg(""))
	expect("no policy", []check{
		{"lan→wan ping", func() bool { return ping("h1", "10.0.2.2") }, true},
		{"wan→lan ping", func() bool { return ping("h2", "10.0.1.2") }, true},
	})
	apply(cfg("5000"))
	expect("policy, 5000 published", []check{
		{"lan→wan ping (replies via sessions)", func() bool { return ping("h1", "10.0.2.2") }, true},
		{"lan→wan tcp/5001", func() bool { return tcp("h1", "10.0.2.2", "5001") }, true},
		{"wan→lan ping", func() bool { return ping("h2", "10.0.1.2") }, false},
		{"wan→lan tcp/5000", func() bool { return tcp("h2", "10.0.1.2", "5000") }, true},
		{"wan→lan tcp/5001", func() bool { return tcp("h2", "10.0.1.2", "5001") }, false},
		{"lan→appliance ping", func() bool { return ping("h1", "10.0.1.1") }, true},
		{"wan→appliance ping", func() bool { return ping("h2", "10.0.2.1") }, true},
	})
	apply(cfg("5001")) // replaced in place
	expect("policy, 5001 published", []check{
		{"wan→lan tcp/5000", func() bool { return tcp("h2", "10.0.1.2", "5000") }, false},
		{"wan→lan tcp/5001", func() bool { return tcp("h2", "10.0.1.2", "5001") }, true},
		{"lan→wan tcp/5000", func() bool { return tcp("h1", "10.0.2.2", "5000") }, true},
	})
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	apply(cfg(""))
	expect("policy removed", []check{{"wan→lan ping", func() bool { return ping("h2", "10.0.1.2") }, true}})
	apply(&appconfig.Config{})
	if st, _ := vpp.Dump(ctx); len(st.ACLs)+len(st.Interfaces) != 0 {
		t.Fatalf("left behind: %d ACLs, %d interfaces", len(st.ACLs), len(st.Interfaces))
	}
}

// TestLiveNAT checks masquerade and port forwards with the zone firewall (ADR-0028). h2 has no
// route back to h1's subnet, so anything h2 answers must have been source-NATed.
func TestLiveNAT(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, false)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := func(withNAT bool, forwardTo uint16) *appconfig.Config {
		c := &appconfig.Config{}
		c.Network.Interfaces = []appconfig.Interface{
			{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
			{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
		}
		p := &policy.Policy{SchemaVersion: 1,
			Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
			AddressObjects: []policy.AddressObject{{Name: "wan-ip", Type: policy.AddressPrefix, Values: []string{"10.0.2.1/32"}}},
			ServiceObjects: []policy.ServiceObject{{Name: "app", Protocol: policy.ProtoTCP, Ports: "5000"},
				{Name: "pub-a", Protocol: policy.ProtoTCP, Ports: "8080"}, {Name: "pub-b", Protocol: policy.ProtoTCP, Ports: "8081"}},
			Rules: []policy.Rule{
				{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
				// Rules match the translated (internal) port (ADR-0028 §1): only 5000 is allowed in.
				{ID: "2", Name: "app in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"app"}, Action: policy.ActionAllow},
			},
			Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
		if withNAT {
			p.NATRules = []policy.NATRule{
				{ID: "n1", Name: "masq", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"},
					Translate: policy.NATTranslate{Interface: "eth2"}},
				{ID: "n2", Name: "fwd-a", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "wan-ip", Service: "pub-a"},
					Translate: policy.NATTranslate{Address: "10.0.1.2", Port: forwardTo}},
				{ID: "n3", Name: "fwd-b", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "wan-ip", Service: "pub-b"},
					Translate: policy.NATTranslate{Address: "10.0.1.2", Port: 5001}},
			}
		}
		c.Policy = p
		return c
	}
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
	apply(&appconfig.Config{})
	apply(cfg(false, 0))
	check("no NAT", "lan→wan tcp (no route back)", tcp("h1", "10.0.2.2", "5001"), false)

	apply(cfg(true, 5000))
	// Session timeouts (ADR-0065): the defaults reach nat44-ed.
	if out, err := exec.CommandContext(ctx, "docker", "exec", os.Getenv("GENCORE_VPP_CONTAINER"), "vppctl", "show", "nat", "timeouts").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "udp timeout: 120sec") || !strings.Contains(string(out), "tcp-established timeout: 7440sec") ||
		!strings.Contains(string(out), "tcp-transitory timeout: 240sec") || !strings.Contains(string(out), "icmp timeout: 60sec") {
		t.Errorf("nat timeouts: %v\n%s", err, out)
	}
	check("NAT", "lan→wan tcp masqueraded", tcp("h1", "10.0.2.2", "5001"), true)
	check("NAT", "lan→wan ping masqueraded", ping("h1", "10.0.2.2"), true)
	check("NAT", "wan:8080 → h1:5000 (policy allows 5000)", tcp("h2", "10.0.2.1", "8080"), true)
	check("NAT", "wan:8081 → h1:5001 (policy does not allow 5001)", tcp("h2", "10.0.2.1", "8081"), false)
	check("NAT", "wan → h1 private address", tcp("h2", "10.0.1.2", "5000"), false)

	// Live connection table (FW-05, ADR-0030 §2): the masqueraded connection is listed with its
	// translation, and closing it removes it.
	find := func() (NATSession, bool) {
		ss, err := vpp.NATSessions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			if s.Proto == 6 && s.Inside.Addr().String() == "10.0.1.2" && s.Remote.String() == "10.0.2.2:5001" && !s.Static {
				return s, true
			}
		}
		return NATSession{}, false
	}
	s, ok := find()
	if !ok || s.Outside.Addr().String() != "10.0.2.1" || s.Packets == 0 {
		t.Fatalf("masqueraded session not listed: %+v %t", s, ok)
	}
	if err := vpp.CloseNATSession(ctx, 6, s.Inside, s.Remote); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(); ok {
		t.Fatal("session still listed after close")
	}

	apply(cfg(true, 5001)) // fwd-a now targets a port the policy does not allow
	check("forward changed", "wan:8080 → h1:5001", tcp("h2", "10.0.2.1", "8080"), false)
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}

	apply(cfg(false, 0))
	check("NAT removed", "lan→wan tcp (no route back)", tcp("h1", "10.0.2.2", "5001"), false)
	apply(&appconfig.Config{})
	if st, _ := vpp.Dump(ctx); st.NAT.used() || len(st.ACLs)+len(st.Interfaces) != 0 {
		t.Fatalf("left behind: %+v", st.NAT)
	}
}
