package vpprender

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/agent/internal/wanmon"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveWANPinning checks multi-WAN (ADR-0073) from configuration to packets on the dev VPP:
// a LAN (h1) and two Internet links (h2 behind eth2, h4 behind eth3), both answering as
// 198.51.100.1. The renderer programs the links' tables and routes, NAT by link and gdpi's
// pinning; the test plays the health monitor.
// A probe answer "ok from 100.64.N.1" proves the connection left by link N with link N's NAT
// address; a connection that leaves by one link with the other's address gets no answer.
func TestLiveWANPinning(t *testing.T) {
	ctx, vpp, probe, sh := liveWANHosts(t)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")

	// Each run uses its own block of 440 source ports, from a 240 s cycle (twice gdpi's idle
	// timeout): a run soon after another would find the previous run's pinned flows.
	base := 20000 + 440*int(time.Now().Unix()/10%24)
	port := func(p int) string { return fmt.Sprint(base + p) }

	// The links' health, as the monitor will report it (ADR-0073 §2).
	var healthy sync.Map
	healthy.Store("isp1", true)
	healthy.Store("isp2", true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil },
		WANHealth: func(link string) bool { up, _ := healthy.Load(link); return up == true }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.1.1/24"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.2.1/24"}}},
	}
	c.Network.MultiWAN.Links = []appconfig.WANLink{
		{Name: "isp1", Interface: "eth2", Gateway: "100.64.1.2", Weight: 3},
		{Name: "isp2", Interface: "eth3", Gateway: "100.64.2.2"},
	}
	udpFrom := func(name string, first int) policy.ServiceObject {
		return policy.ServiceObject{Name: name, Protocol: policy.ProtoUDP, SourcePorts: fmt.Sprintf("%d-%d", base+first, base+first+19)}
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2", "eth3"}}},
		AddressObjects: []policy.AddressObject{{Name: "link2-ip", Type: policy.AddressPrefix, Values: []string{"100.64.2.1/32"}}},
		ServiceObjects: []policy.ServiceObject{tcpSvc("fwd", "8080"), tcpSvc("pub", "5002"), udpFrom("by-isp2", 400), udpFrom("only-isp2", 420)},
		Rules: []policy.Rule{
			{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "pub", Name: "published", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Services: []string{"pub"}, Action: policy.ActionAllow},
		},
		NATRules: []policy.NATRule{
			{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"},
				Translate: policy.NATTranslate{Interface: "eth2"}},
			{ID: "fwd", Name: "8080 on link 2 to h1", Enabled: true, Type: policy.NATDest, Match: policy.NATMatch{FromZone: "wan", Dst: "link2-ip", Service: "fwd"},
				Translate: policy.NATTranslate{Address: "10.0.1.2", Port: 5002}},
		},
		// 5. Policy routes: source ports 400-419 go by link 2, else by link 1; 420-439 by
		// link 2 only.
		WANRules: []policy.WANRule{
			{ID: "r1", Name: "by isp2", Enabled: true, Services: []string{"by-isp2"}, Link: "isp2"},
			{ID: "r2", Name: "only isp2", Enabled: true, Services: []string{"only-isp2"}, Link: "isp2", Fallback: policy.WANFallbackNone},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	setLinks := func(up1, up2 bool) {
		t.Helper()
		healthy.Store("isp1", up1)
		healthy.Store("isp2", up2)
		if _, err := r.Resync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// What the renderer programmed: gdpi's links, by their tables.
	tables := wanTables(c.Network.MultiWAN.Links)
	gc := gdpi.NewServiceClient(vpp.conn)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if l := st.WAN.Links[tables["isp1"]]; l != (WANLink{Interface: "eth2", Weight: 3, Tier: 1, Up: true}) {
		t.Fatalf("isp1 in gdpi: %+v (%+v)", l, st.WAN)
	}
	if fmt.Sprint(sortedAddrs(st.NAT.Pool)) != "[100.64.1.1 100.64.2.1]" || len(st.NAT.IfAddrs) != 0 {
		t.Fatalf("masquerade by each link's address: pool %v if-addrs %v", st.NAT.Pool, st.NAT.IfAddrs)
	}

	// The first packets after setup wait for the gateways' ARP: retry before judging.
	got := ""
	for i := range 6 {
		if got = probe("h1", "udp", "198.51.100.1:6100", port(i), "500"); strings.HasPrefix(got, "ok from 100.64.") {
			break
		}
	}
	if !strings.HasPrefix(got, "ok from 100.64.") {
		_ = exec.Command("docker", "exec", ctr, "vppctl", "trace", "add", "af-packet-input", "8").Run()
		got = probe("h1", "udp", "198.51.100.1:6100", port(6), "500")
		tr, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "vppctl show trace | grep -vE 'l2-|^ *[0-9a-f]{4}:'; vppctl show gdpi wan; vppctl show ip fib 0.0.0.0/0; vppctl show nat44 addresses").CombinedOutput()
		t.Fatalf("first probe: %q\n%s", got, tr)
	}

	from := regexp.MustCompile(`^ok from (100\.64\.[12]\.1):\d+$`)
	// flows sends one UDP probe from each source port and returns the link of each answer
	// ("100.64.1.1", "100.64.2.1", or the failure).
	flows := func(first, n int) map[int]string {
		out := map[int]string{}
		for p := first; p < first+n; p++ {
			got := probe("h1", "udp", "198.51.100.1:6100", port(p), "300")
			if m := from.FindStringSubmatch(got); m != nil {
				out[p] = m[1]
			} else {
				out[p] = got
			}
		}
		return out
	}
	count := func(m map[int]string) (l1, l2, bad int) {
		for _, v := range m {
			switch v {
			case "100.64.1.1":
				l1++
			case "100.64.2.1":
				l2++
			default:
				bad++
			}
		}
		return
	}

	// 1. Weights 3:1, every connection with its link's address.
	a := flows(10, 200)
	l1, l2, bad := count(a)
	t.Logf("both links up: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	if bad > 0 || l1 < 125 || l1 > 175 {
		t.Errorf("weights 3:1 over 200 connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	// The same connections again: each keeps its link.
	for p, was := range flows(10, 40) {
		if a[p] != was {
			t.Errorf("port %d moved from %s to %s", p, a[p], was)
		}
	}

	// 2. Link 2 fails: its connections move to link 1 once the agent has removed their NAT
	// sessions; new connections all use link 1.
	setLinks(true, false)
	ss, err := vpp.NATSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.Outside.Addr() == netip.MustParseAddr("100.64.2.1") && !s.Static {
			// A session can expire between the dump and the close: gone is what is wanted.
			if err := vpp.CloseNATSession(ctx, s.Proto, s.Inside, s.Remote); err != nil && !strings.Contains(err.Error(), "No such entry") {
				t.Fatal(err)
			}
		}
	}
	during := flows(210, 60)
	if l1, l2, bad := count(during); l1 != 60 {
		t.Errorf("link 2 down, new connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	moved := flows(10, 200)
	if l1, l2, bad := count(moved); l1 != 200 {
		t.Errorf("link 2 down, existing connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}

	// 3. Link 2 recovers: nothing pinned moves (the connections opened during the outage stay
	// on link 1 with link 1's address); new connections use both links again.
	setLinks(true, true)
	if l1, l2, bad := count(flows(210, 60)); l1 != 60 {
		t.Errorf("after recovery, connections opened during the outage: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	if l1, l2, bad := count(flows(270, 100)); bad > 0 || l2 == 0 {
		t.Errorf("after recovery, new connections: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}

	// 4. A port forward on link 2, from a remote client: the replies leave by link 2 (h2 has no
	// route to the client, so a reply by link 1 is lost).
	sh(`ip -n h4 route replace 100.64.2.1/32 dev veth-cp src 203.0.113.9`)
	for i := range 12 {
		got := probe("h4", "tcp", "100.64.2.1:8080", "1500", port(370+i))
		if !strings.HasPrefix(got, "ok from 203.0.113.9:") {
			t.Errorf("port forward on link 2, connection %d: %q", i, got)
		}
	}

	// 5. Policy routes (configured above), read back from gdpi by table.
	setLinks(true, true)
	if got, err := gc.GdpiWanRouteGet(ctx, &gdpi.GdpiWanRouteGet{}); err != nil || got.NEntries != 2 ||
		!slices.Equal(got.Routes, []gdpi.GdpiWanRoute{{TableID: tables["isp2"]}, {TableID: tables["isp2"], NoFallback: true}}) {
		t.Errorf("route readback: %+v %v", got, err)
	}
	if l1, l2, bad := count(flows(400, 10)); l2 != 10 {
		t.Errorf("policy route to link 2: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	if l1, l2, bad := count(flows(420, 10)); l2 != 10 {
		t.Errorf("policy route to link 2 only: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	setLinks(true, false)
	if l1, l2, bad := count(flows(410, 10)); l1 != 10 {
		t.Errorf("policy route, link 2 down: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	if l1, l2, bad := count(flows(430, 10)); bad != 10 {
		t.Errorf("policy route without fallback, link 2 down: link 1 %d, link 2 %d, failed %d", l1, l2, bad)
	}
	out, _ := exec.Command("docker", "exec", ctr, "vppctl", "show", "gdpi", "wan").CombinedOutput()
	if m := regexp.MustCompile(`no fallback\) (\d+)`).FindSubmatch(out); m == nil || string(m[1]) == "0" {
		t.Errorf("no packet counted as dropped for a link that is down:\n%s", out)
	}
	t.Logf("%s", out)
}

// liveWANHosts prepares the two ISPs of the multi-WAN tests: h2 behind eth2 (gateway
// 100.64.1.2) and h4 behind eth3 (gateway 100.64.2.2).
func liveWANHosts(t *testing.T) (context.Context, *GoVPP, func(host string, args ...string) string, func(string)) {
	ctx, vpp, probe := conformanceHosts(t, false)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
	}
	// h2 and h4 are the two ISPs; both hold the "Internet server" 198.51.100.1. h4 also hosts
	// 203.0.113.9, a remote client of a port forward on link 2.
	sh(`ip -n h2 addr replace 100.64.1.2/24 dev veth-bp; ip -n h2 addr replace 198.51.100.1/32 dev lo
		ip -n h4 addr flush dev veth-cp; ip -n h4 addr replace 100.64.2.2/24 dev veth-cp
		ip -n h4 addr replace 198.51.100.1/32 dev lo; ip -n h4 addr replace 203.0.113.9/32 dev lo`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip -n h2 addr del 100.64.1.2/24 dev veth-bp; ip -n h2 addr del 198.51.100.1/32 dev lo
			ip -n h4 addr flush dev veth-cp; ip -n h4 addr flush dev lo; ip -n h4 addr add 127.0.0.1/8 dev lo`).Run()
	})
	// The UDP servers bind the Internet address: answering from the wildcard address would
	// leave from the ISP-side address, which matches no NAT session.
	for _, srv := range [][]string{{"h2", "udp-serve", "6100", "198.51.100.1"}, {"h4", "udp-serve", "6100", "198.51.100.1"}, {"h4", "tcp-serve", "5002"}} {
		args := append([]string{"exec", "-d", ctr, "ip", "netns", "exec", srv[0], "probe"}, srv[1:]...)
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("probe server: %v %s", err, out)
		}
	}

	return ctx, vpp, probe, sh
}

// TestLiveWANMonitor checks the links' health checks (ADR-0073 §2) end to end on the dev VPP:
// each link's kernel table and source rule in the data-plane namespace, ICMP probes through
// each link, a link going down when its ISP stops answering (its traffic moving to the other
// link) and coming back when it answers again.
func TestLiveWANMonitor(t *testing.T) {
	ctx, vpp, probe, sh := liveWANHosts(t)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	ns := liveNetns(t)
	var r *Renderer
	changes := make(chan wanmon.Status, 10)
	mon := wanmon.New(wanmon.Options{Poll: 100 * time.Millisecond,
		Links: func() []wanmon.Link {
			var out []wanmon.Link
			for _, w := range r.WANLinks() {
				out = append(out, wanmon.Link{Name: w.Name, Dev: w.Interface, Source: w.Source, Gateway: w.Gateway, Monitor: w.Monitor})
			}
			return out
		},
		Prober: func(l wanmon.Link) (wanmon.Prober, error) { return wanmon.NewICMPProber(ns, l) },
		OnChange: func(st wanmon.Status) {
			if _, err := r.Resync(context.Background()); err != nil {
				t.Errorf("resync after %s up=%t: %v", st.Name, st.Up, err)
			}
			changes <- st
		},
	})
	r = New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}, "eth3": {Host: "veth-c"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil },
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(ns, want, rules)
		},
		WANHealth: mon.Healthy})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.1.1/24"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.2.1/24"}}},
	}
	// Probe the "Internet" behind each ISP: fast rounds, so the test runs in seconds.
	m := appconfig.WANMonitor{Targets: []string{"198.51.100.1"}, IntervalMS: 100, DownAfter: 3, UpAfter: 5}
	c.Network.MultiWAN.Links = []appconfig.WANLink{
		{Name: "isp1", Interface: "eth2", Gateway: "100.64.1.2", Monitor: m},
		{Name: "isp2", Interface: "eth3", Gateway: "100.64.2.2", Monitor: m},
	}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2", "eth3"}}},
		Rules: []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		NATRules: []policy.NATRule{{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	mctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { mon.Run(mctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })

	// The kernel side: a table per link and a rule for its address.
	tables := wanTables(c.Network.MultiWAN.Links)
	out, _ := exec.Command("docker", "exec", ctr, "sh", "-c", fmt.Sprintf("ip -n dataplane rule; ip -n dataplane route show table %d; ip -n dataplane route show table %d", tables["isp1"], tables["isp2"])).CombinedOutput()
	for _, want := range []string{fmt.Sprintf("from 100.64.1.1 lookup %d", tables["isp1"]), fmt.Sprintf("from 100.64.2.1 lookup %d", tables["isp2"]),
		"default via 100.64.1.2 dev eth2", "default via 100.64.2.2 dev eth3"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("namespace lacks %q:\n%s", want, out)
		}
	}
	// Both links answer: probed, up, with a round trip.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := mon.Status()
		if len(st) == 2 && st[0].Probing && st[1].Probing && st[0].LatencyMS >= 0 && st[1].LatencyMS >= 0 && st[0].LossPercent == 0 && st[1].LossPercent == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("links not probed: %+v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
	select {
	case st := <-changes:
		t.Fatalf("a link changed while both answer: %+v", st)
	default:
	}

	wait := func(up bool) {
		t.Helper()
		select {
		case st := <-changes:
			if st.Name != "isp2" || st.Up != up {
				t.Fatalf("change %+v, want isp2 up=%t", st, up)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("isp2 did not go up=%t: %+v", up, mon.Status())
		}
	}
	gdpiUp := func() bool {
		cur, err := vpp.Dump(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return cur.WAN.Links[tables["isp2"]].Up
	}
	base := 20000 + 440*int(time.Now().Unix()/10%24)
	links := func(first int) map[string]int {
		n := map[string]int{}
		for p := first; p < first+20; p++ {
			got := probe("h1", "udp", "198.51.100.1:6100", fmt.Sprint(base+p), "300")
			if m := regexp.MustCompile(`^ok from (100\.64\.[12]\.1):\d+$`).FindStringSubmatch(got); m != nil {
				got = m[1]
			}
			n[got]++
		}
		return n
	}

	// ISP 2 loses the Internet: the link goes down and new connections all use link 1.
	sh(`ip -n h4 addr del 198.51.100.1/32 dev lo`)
	wait(false)
	if gdpiUp() {
		t.Fatal("isp2 still up in gdpi after it went down")
	}
	if n := links(0); n["100.64.1.1"] != 20 {
		t.Errorf("isp2 down: answers %v, want all by link 1", n)
	}
	// ISP 2 recovers: up after 5 good rounds, and new connections use it again.
	sh(`ip -n h4 addr replace 198.51.100.1/32 dev lo`)
	wait(true)
	if !gdpiUp() {
		t.Fatal("isp2 not up in gdpi after it recovered")
	}
	if n := links(100); n["100.64.2.1"] == 0 {
		t.Errorf("isp2 recovered: answers %v, want some by link 2", n)
	}
	t.Logf("%+v", mon.Status())
}
