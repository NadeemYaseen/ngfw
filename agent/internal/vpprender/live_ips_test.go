package vpprender

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveIPSInline checks inline steering through gsteer (ADR-0035) for IPv4 and IPv6
// (ADR-0098 §5) with real traffic between the tools/vpp-dev hosts. Suricata (af-packet,
// copy-mode ips) passes a packet by sending it back unchanged; here the kernel does that with a
// tc mirred redirect from the TAP gsteer sends on to the one it receives on, and a tc drop of
// one port stands for Suricata's drop verdict.
//   - Without the echo, Suricata is down and fail-closed drops inline traffic of both families.
//   - With it, connections of both families pass, and IPv6 originals are parked and released.
//   - A connection whose copies are dropped does not pass; the others do.
func TestLiveIPSInline(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if s, err := vpp.SteerStatus(ctx); err != nil || s == nil {
		t.Skipf("this VPP has no gsteer: %v", err)
	}
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	v6 := !strings.Contains(sh("vppctl -s /run/vpp/cli.sock show node gsteer-ip6-input"), "unknown")
	if v6 {
		if out := sh(`ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
			ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace default via 2001:db8:2::1; echo ok`); !strings.HasSuffix(out, "ok") {
			t.Fatalf("hosts: %s", out)
		}
		t.Cleanup(func() {
			_ = sh("ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h2 -6 addr flush dev veth-bp scope global")
		})
	} else {
		t.Log("this VPP's gsteer predates IPv6 steering (ADR-0098): IPv4 only")
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24", "2001:db8:2::1/64"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "prevent", Mode: "ips"}}
	cfg.Security.IPSFailClosed = true
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "prevent"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	echo := func(on bool) {
		_ = sh("ip netns exec dataplane tc qdisc del dev " + IPSTxHostIf + " clsact 2>/dev/null; true")
		if !on {
			return
		}
		if out := sh("ip -n dataplane link set " + IPSTxHostIf + " up; ip -n dataplane link set " + IPSRxHostIf + " up; " +
			"ip netns exec dataplane tc qdisc add dev " + IPSTxHostIf + " clsact && " +
			// Suricata's drop verdict for the connections to port 5013.
			"ip netns exec dataplane tc filter add dev " + IPSTxHostIf + " ingress prio 1 protocol ipv6 flower ip_proto tcp dst_port 5013 action drop && " +
			"ip netns exec dataplane tc filter add dev " + IPSTxHostIf + " ingress prio 2 protocol ip flower ip_proto tcp dst_port 5013 action drop && " +
			"ip netns exec dataplane tc filter add dev " + IPSTxHostIf + " ingress prio 3 matchall action mirred egress redirect dev " + IPSRxHostIf + " && echo ok"); !strings.HasSuffix(out, "ok") {
			t.Fatalf("echo: %s", out)
		}
	}
	t.Cleanup(func() {
		echo(false)
		_ = r.Apply(ctx, &appconfig.Config{}, nil)
	})
	status := func() *SteerStatus {
		s, err := vpp.SteerStatus(ctx)
		if err != nil || s == nil {
			t.Fatalf("steer status: %v", err)
		}
		return s
	}
	healthy := func(want bool) {
		for range 40 {
			if status().Healthy == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("healthy did not become %t: %+v", want, status())
	}
	// A connection h1 → h2 to a listener of its own (fam "4" or "6"; the liveHosts listeners
	// may bind IPv4 only, and have no port 5013).
	conn := func(fam, port string) bool {
		_ = sh("pkill -f 'nc -" + fam + " -l -N -p " + port + "'; true")
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c", "echo hi | nc -"+fam+" -l -N -p "+port).CombinedOutput(); err != nil {
			t.Fatalf("listener: %v %s", err, b)
		}
		time.Sleep(200 * time.Millisecond)
		dst := map[string]string{"4": "10.0.2.2", "6": "2001:db8:2::2"}[fam]
		return strings.Contains(sh("echo x | ip netns exec h1 nc -"+fam+" -w2 -N "+dst+" "+port), "hi")
	}
	tcp6 := func(port string) bool { return conn("6", port) }
	t.Cleanup(func() { _ = sh("pkill -f 'nc -[46] -l'; true") })
	if s := status(); !s.Transport || s.Interfaces["eth1"] == SteerOff || !s.FailClosed {
		t.Fatalf("steering not set up: %+v", s)
	}

	// Suricata down, fail-closed: nothing inline passes.
	echo(false)
	healthy(false)
	if tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("IPv4 passes while Suricata is down (fail-closed)")
	}
	if v6 && tcp6("5011") {
		t.Fatal("IPv6 passes while Suricata is down (fail-closed)")
	}

	// Suricata up: both families pass, held for and released by their echo.
	echo(true)
	healthy(true)
	if !tcp("h1", "10.0.2.2", "5001") {
		t.Fatalf("IPv4 does not pass with Suricata passing it: %+v", status().Counters)
	}
	if v6 {
		before := status().Counters
		if !tcp6("5011") {
			t.Fatalf("IPv6 does not pass with Suricata passing it: %+v", status().Counters)
		}
		after := status().Counters
		if after.Parked-before.Parked < 4 || after.Released-before.Released < 4 {
			t.Fatalf("IPv6 packets not held and released: before %+v after %+v", before, after)
		}
	}

	// Suricata's drop verdict for port 5013: that connection fails, others still pass.
	before := status().Counters
	if conn("4", "5013") {
		t.Fatal("an IPv4 connection Suricata drops passes")
	}
	if v6 && tcp6("5013") {
		t.Fatal("an IPv6 connection Suricata drops passes")
	}
	if after := status().Counters; after.Dropped == before.Dropped {
		t.Fatalf("no verdict drops counted: %+v", after)
	}
	if !tcp("h1", "10.0.2.2", "5001") || (v6 && !tcp6("5011")) {
		t.Fatal("other connections stopped after a drop verdict")
	}
	t.Log(sh("vppctl -s /run/vpp/cli.sock show gsteer | head -20"))
}

// TestLiveIPSMemifUpgrade: the memif pair an agent before ADR-0099 made (ids 0 and 1, gsteer
// sending on one and taking echoes on the other) is replaced by the one memif of ADR-0099.
func TestLiveIPSMemifUpgrade(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if s, err := vpp.SteerStatus(ctx); err != nil || s == nil {
		t.Skipf("this VPP has no gsteer: %v", err)
	}
	vppctl := func(cmd string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "vppctl", "-s", "/run/vpp/cli.sock", cmd).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if strings.Contains(vppctl("show node gsteer-ip6-input"), "unknown") {
		t.Skip("this VPP's gsteer predates the one-memif transport (ADR-0099)")
	}
	// The old layout, as the agent made it.
	for _, c := range []string{
		"create memif socket id 4092 filename " + GsteerSocket,
		"create interface memif id 0 socket-id 4092 master",
		"create interface memif id 1 socket-id 4092 master",
		"set interface tag memif4092/0 " + IPSTxTag,
		"set interface tag memif4092/1 " + IPSRxTag,
		"set interface state memif4092/0 up",
		"set interface state memif4092/1 up",
		"gsteer transport tx memif4092/0 rx memif4092/1",
	} {
		if out := vppctl(c); out != "" && !strings.HasPrefix(out, "memif4092/") {
			t.Fatalf("%s: %s", c, out)
		}
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }, IPSMemif: true})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "prevent", Mode: "ips"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "prevent"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	m := vppctl("show memif")
	if strings.Count(m, "interface memif") != 1 || !strings.Contains(m, "socket-id 4092 id 0") {
		t.Fatalf("not one memif:\n%s", m)
	}
	g := vppctl("show gsteer")
	if tr := regexp.MustCompile(`transport: tx (\S+) rx (\S+),`).FindStringSubmatch(g); tr == nil || tr[1] != tr[2] {
		t.Fatalf("gsteer does not send and receive on the one memif:\n%s", g)
	}
	if st, err := vpp.Dump(ctx); err != nil || !st.IPS.Enabled || !st.IPS.Memif {
		t.Fatalf("read back: enabled %t memif %t %v", st.IPS.Enabled, st.IPS.Memif, err)
	}
}
