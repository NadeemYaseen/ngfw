package vpprender

import (
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveAlertBlock checks alert-driven blocking in gdpi (IDS-12, ADR-0054) with real traffic
// between the tools/vpp-dev hosts: the IPS profile of a flow is the one of the rule it matched,
// gdpi_flow_block drops an established connection only when its profile is in the mask, and a
// blocked address drops new and existing flows until it is removed. No Suricata is needed: the
// agent's blocker calls the same messages for an alert.
func TestLiveAlertBlock(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	// CI runs live tests on a push with the latest plugin build, before the dataplane workflow has
	// built the plugin of this commit; it runs them again after that build.
	if _, err := vpp.AddrBlocks(ctx); isUnknownMsg(err) {
		t.Skip("this VPP's gdpi predates alert-driven blocking (ADR-0054)")
	}
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	// Profile 0 never blocks; profile 1 does. lan→wan traffic is in profile 1.
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{
		{Name: "watch", Mode: "ids"},
		{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 2, Address: "destination"}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "guard"},
			{ID: "2", Name: "wan in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Action: policy.ActionAllow, IPSProfile: "watch"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	profiles := map[uint8]bool{}
	for _, p := range st.IPSPolicy {
		for _, x := range p.Profiles {
			profiles[x] = true
		}
	}
	if !profiles[0] || !profiles[1] {
		t.Fatalf("profiles not read back: %+v", st.IPSPolicy)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}

	h1, h2 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	// A long-lived connection h1:sport → h2:5002 that sends a line every 200 ms. The source port
	// changes per run: gdpi keeps a blocked flow until it is idle.
	sport := uint16(40000 + rand.IntN(20000))
	ps := strconv.Itoa(int(sport))
	_ = sh("rm -f /tmp/ab.log")
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c", "nc -l -p 5002 > /tmp/ab.log").CombinedOutput(); err != nil {
		t.Fatalf("listener: %v %s", err, out)
	}
	time.Sleep(300 * time.Millisecond)
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h1", "sh", "-c",
		"while sleep 0.2; do echo x; done | nc -p "+ps+" 10.0.2.2 5002").CombinedOutput(); err != nil {
		t.Fatalf("sender: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "pkill -f 'nc -p "+ps+"'; pkill -f 'nc -l -p 5002'").Run()
	})
	lines := func() int { return strings.Count(sh("cat /tmp/ab.log 2>/dev/null"), "x") }
	growing := func() bool {
		a := lines()
		time.Sleep(time.Second)
		return lines() > a
	}
	// The sender and listener start asynchronously (docker exec -d): give them up to 5 s.
	started := false
	for range 5 {
		if started = growing(); started {
			break
		}
	}
	if !started {
		t.Fatal("the connection does not pass before blocking")
	}

	// A mask without the flow's profile does not block it; the reply says its profile.
	found, blocked, prof, err := vpp.FlowBlock(ctx, 6, h2, h1, 5002, sport, 1<<0)
	if err != nil || !found || blocked || prof != 1 {
		t.Fatalf("flow block, other profile: found %t blocked %t profile %d err %v", found, blocked, prof, err)
	}
	if !growing() {
		t.Fatal("the connection stopped though its profile was not in the mask")
	}
	// Its profile: blocked, from the direction the alert names (reply direction here).
	found, blocked, prof, err = vpp.FlowBlock(ctx, 6, h2, h1, 5002, sport, 1<<1)
	if err != nil || !found || !blocked || prof != 1 {
		t.Fatalf("flow block: found %t blocked %t profile %d err %v", found, blocked, prof, err)
	}
	time.Sleep(500 * time.Millisecond)
	if growing() {
		t.Fatal("the connection still passes after the flow block")
	}
	if found, _, _, _ := vpp.FlowBlock(ctx, 6, h1, h2, 1, 2, ^uint64(0)); found {
		t.Fatal("an unknown flow was found")
	}
	// Other connections are not affected.
	if !tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("a new connection is blocked by the flow block")
	}

	// Address block: new connections and pings to h2 fail; removal restores new flows.
	if err := vpp.AddrBlock(ctx, h2, true); err != nil {
		t.Fatal(err)
	}
	if as, err := vpp.AddrBlocks(ctx); err != nil || len(as) != 1 || as[0] != h2 {
		t.Fatalf("addr blocks = %v %v", as, err)
	}
	if tcp("h1", "10.0.2.2", "5001") || ping("h1", "10.0.2.2") {
		t.Fatal("traffic to a blocked address passes")
	}
	if !ping("h1", "10.0.1.1") {
		t.Fatal("unrelated traffic is blocked")
	}
	if !strings.Contains(sh("vppctl -s /run/vpp/cli.sock show gdpi"), "1 blocked addresses") {
		t.Fatalf("show gdpi: %s", sh("vppctl -s /run/vpp/cli.sock show gdpi"))
	}
	if err := vpp.AddrBlock(ctx, h2, false); err != nil {
		t.Fatal(err)
	}
	if !tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("a new connection is blocked after the address was removed")
	}
	// The ping flow the address block cut passes again; the connection the alert cut does not.
	if !ping("h1", "10.0.2.2") {
		t.Fatal("pings stay blocked after the address was removed")
	}
	if growing() {
		t.Fatal("the alert-blocked connection passes again after an address was removed")
	}
	own, err := vpp.OwnAddresses(ctx)
	if err != nil || !containsAddr(own, netip.MustParseAddr("10.0.1.1")) || !containsAddr(own, netip.MustParseAddr("10.0.2.1")) {
		t.Fatalf("own addresses = %v %v", own, err)
	}
	t.Log(sh("vppctl -s /run/vpp/cli.sock show gdpi | head -4"))
}

func containsAddr(as []netip.Addr, a netip.Addr) bool {
	for _, x := range as {
		if x == a {
			return true
		}
	}
	return false
}

// TestLiveAlertBlockIPv6 is TestLiveAlertBlock's flow and address blocks for IPv6 flows
// (ADR-0098): a long-lived connection h1 → h2 over IPv6 stops when its flow is blocked; an
// address block stops new IPv6 connections and pings to h2, is listed with an IPv4 block, and
// its removal lets them through again.
func TestLiveAlertBlockIPv6(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if _, err := vpp.AddrBlocks(ctx); isUnknownMsg(err) {
		t.Skip("this VPP's gdpi predates alert-driven blocking (ADR-0054)")
	}
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if out := sh(`ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace default via 2001:db8:2::1; echo ok`); !strings.HasSuffix(out, "ok") {
		t.Fatalf("hosts: %s", out)
	}
	t.Cleanup(func() {
		_ = sh("ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h2 -6 addr flush dev veth-bp scope global")
	})
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24", "2001:db8:2::1/64"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{
		{Name: "watch", Mode: "ids"},
		{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 2, Address: "destination"}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "guard"},
			{ID: "2", Name: "wan in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Action: policy.ActionAllow, IPSProfile: "watch"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	// IPv6 listeners of their own (the liveHosts ones may bind IPv4 only).
	tcp6 := func(port string) bool {
		_ = sh("pkill -f 'nc -6 -l -N -p " + port + "'; true")
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c", "echo hi | nc -6 -l -N -p "+port).CombinedOutput(); err != nil {
			t.Fatalf("listener: %v %s", err, b)
		}
		time.Sleep(200 * time.Millisecond)
		return strings.Contains(sh("echo x | ip netns exec h1 nc -6 -w2 -N 2001:db8:2::2 "+port), "hi")
	}
	if !tcp6("5011") || !ping("h1", "2001:db8:2::2") {
		t.Fatal("IPv6 does not pass before blocking")
	}

	h1, h2 := netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::2")
	sport := uint16(40000 + rand.IntN(20000))
	ps := strconv.Itoa(int(sport))
	_ = sh("rm -f /tmp/ab6.log")
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c", "nc -6 -l -p 5012 > /tmp/ab6.log").CombinedOutput(); err != nil {
		t.Fatalf("listener: %v %s", err, out)
	}
	time.Sleep(300 * time.Millisecond)
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h1", "sh", "-c",
		"while sleep 0.2; do echo x; done | nc -6 -p "+ps+" 2001:db8:2::2 5012").CombinedOutput(); err != nil {
		t.Fatalf("sender: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "pkill -f 'nc -6 -p "+ps+"'; pkill -f 'nc -6 -l'").Run()
	})
	lines := func() int { return strings.Count(sh("cat /tmp/ab6.log 2>/dev/null"), "x") }
	growing := func() bool {
		a := lines()
		time.Sleep(time.Second)
		return lines() > a
	}
	started := false
	for range 5 {
		if started = growing(); started {
			break
		}
	}
	if !started {
		t.Fatal("the IPv6 connection does not pass before blocking")
	}
	// Blocked from the reply direction, as an alert may name it; a mixed-family request is refused.
	if _, _, _, err := vpp.FlowBlock(ctx, 6, h2, netip.MustParseAddr("10.0.1.2"), 5012, sport, 1<<1); err == nil {
		t.Fatal("a flow block with an IPv6 and an IPv4 address accepted")
	}
	found, blocked, prof, err := vpp.FlowBlock(ctx, 6, h2, h1, 5012, sport, 1<<1)
	if err != nil || !found || !blocked || prof != 1 {
		t.Fatalf("flow block: found %t blocked %t profile %d err %v", found, blocked, prof, err)
	}
	time.Sleep(500 * time.Millisecond)
	if growing() {
		t.Fatal("the IPv6 connection still passes after the flow block")
	}
	if !tcp6("5011") {
		t.Fatal("a new IPv6 connection is blocked by the flow block")
	}

	// Address blocks of both families, listed together.
	v4 := netip.MustParseAddr("10.0.2.2")
	for _, a := range []netip.Addr{h2, v4} {
		if err := vpp.AddrBlock(ctx, a, true); err != nil {
			t.Fatal(err)
		}
	}
	if as, err := vpp.AddrBlocks(ctx); err != nil || len(as) != 2 || !containsAddr(as, h2) || !containsAddr(as, v4) {
		t.Fatalf("addr blocks = %v %v", as, err)
	}
	if !strings.Contains(sh("vppctl -s /run/vpp/cli.sock show gdpi"), "2 blocked addresses") {
		t.Fatalf("show gdpi: %s", sh("vppctl -s /run/vpp/cli.sock show gdpi"))
	}
	if tcp6("5011") || ping("h1", "2001:db8:2::2") {
		t.Fatal("IPv6 traffic to a blocked address passes")
	}
	if !ping("h1", "2001:db8:1::1") {
		t.Fatal("unrelated IPv6 traffic is blocked")
	}
	for _, a := range []netip.Addr{h2, v4} {
		if err := vpp.AddrBlock(ctx, a, false); err != nil {
			t.Fatal(err)
		}
	}
	if as, err := vpp.AddrBlocks(ctx); err != nil || len(as) != 0 {
		t.Fatalf("addr blocks after removal = %v %v", as, err)
	}
	if !tcp6("5011") || !tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("new connections are blocked after the addresses were removed")
	}
	if growing() {
		t.Fatal("the alert-blocked IPv6 connection passes again after an address was removed")
	}
}
