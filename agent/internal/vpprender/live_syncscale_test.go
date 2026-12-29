package vpprender

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveSessionSyncScale measures what the HA session sync costs the data plane at scale
// (AGT-11, ADR-0180): importing connections and NAT sessions, as the standby does, and
// exporting them, as the active node does. Exported connections must be judged, so they are
// real UDP flows from h1 to h2, masqueraded. Opt-in (GENCORE_LIVE_SCALE=1): it fills a good
// part of the dev VPP's session table (2^18). GENCORE_LIVE_SCALE_FLOWS and _IMPORT set the
// counts. The 60 s timeouts end the sessions a minute later.
func TestLiveSessionSyncScale(t *testing.T) {
	if os.Getenv("GENCORE_LIVE_SCALE") == "" {
		t.Skip("GENCORE_LIVE_SCALE not set")
	}
	flows, _ := strconv.Atoi(cmp.Or(os.Getenv("GENCORE_LIVE_SCALE_FLOWS"), "60000"))
	n, _ := strconv.Atoi(cmp.Or(os.Getenv("GENCORE_LIVE_SCALE_IMPORT"), "100000"))
	ctx, vpp, probe := conformanceHosts(t, true)
	_, natErr := vpp.NATSyncSessions(ctx)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	p := &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		NATRules: []policy.NATRule{{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny, SessionTimeouts: &policy.SessionTimeouts{TCPEstablished: 60, UDP: 60}}}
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
	per := func(d time.Duration, k int) float64 { return float64(d.Nanoseconds()) / 1000 / float64(max(k, 1)) }

	// The standby's side: connections, then NAT sessions.
	in := make([]GfwV2Import, n)
	for i := range in {
		in[i] = GfwV2Import{Zone: lan, Proto: protoTCP, Src: netip.AddrFrom4([4]byte{10, 0, 1, byte(2 + i%200)}),
			Dst: netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 250)}), SrcPort: uint16(1024 + i/200), DstPort: 443}
	}
	start := time.Now()
	imported, refreshed, refused, err := vpp.GfwV2Import(ctx, in)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("connection import: %d imported, %d refreshed, %d refused in %s (%.2f µs each)", imported, refreshed, refused, took.Round(time.Millisecond), per(took, n))
	if imported+refreshed < n*9/10 {
		t.Fatalf("only %d of %d imported", imported+refreshed, n)
	}
	if natErr == nil {
		nat := make([]NATSyncSession, n)
		for i := range nat {
			nat[i] = NATSyncSession{Proto: protoTCP, Established: true,
				Inside:  netip.AddrPortFrom(in[i].Src, in[i].SrcPort),
				Outside: netip.AddrPortFrom(netip.MustParseAddr("10.0.2.1"), uint16(1024+i%60000)),
				// The remote port tells apart sessions that share an outside port.
				Remote: netip.AddrPortFrom(in[i].Dst, in[i].DstPort+uint16(i/60000))}
		}
		start = time.Now()
		imported, refreshed, refused, err = vpp.NATSyncImport(ctx, nat)
		took = time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("NAT import: %d imported, %d refreshed, %d refused in %s (%.2f µs each)", imported, refreshed, refused, took.Round(time.Millisecond), per(took, n))
	} else {
		t.Logf("NAT sessions not measured: %v", natErr)
	}

	// The active node's side: judged connections from real flows, from four of h1's addresses.
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", `set -e
		for a in 3 4 5; do ip -n h1 addr replace 10.0.1.$a/24 dev veth-ap; done
		ip netns exec h1 sysctl -qw net.ipv4.ip_local_port_range="1024 65000"
		# VPP drops replies to an address it has not resolved yet: resolve them first.
		for a in 3 4 5; do ip netns exec h1 ping -c2 -i0.3 -W1 -I 10.0.1.$a 10.0.2.2 >/dev/null || true; done`).CombinedOutput(); err != nil {
		t.Fatalf("h1 addresses: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "for a in 3 4 5; do ip -n h1 addr del 10.0.1.$a/24 dev veth-ap; done; true").Run()
	})
	start = time.Now()
	out := probe("h1", "udp-flows", "10.0.2.2:6000", strconv.Itoa(flows), "10.0.1.2,10.0.1.3,10.0.1.4,10.0.1.5")
	t.Logf("traffic: %s in %s", out, time.Since(start).Round(time.Millisecond))
	var answered int
	if _, err := fmt.Sscanf(out, "ok %d of", &answered); err != nil {
		t.Fatalf("traffic: %s", out)
	}
	for range 3 {
		start = time.Now()
		ss, err := vpp.GfwV2Sessions(ctx, 1<<22)
		took = time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("connection export: %d in %s (%.2f µs each)", len(ss), took.Round(time.Millisecond), per(took, len(ss)))
		if len(ss) < answered {
			t.Errorf("%d connections exported, %d flows answered", len(ss), answered)
		}
	}
	// A step's query for new connections: the data plane scans the table, sends only those
	// judged since (ADR-0180).
	for range 3 {
		start = time.Now()
		fresh, next, err := vpp.GfwV2SessionPage(ctx, 0, 1000, time.Now().Add(-time.Second))
		took = time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("new connections query: %d (next %d) in %s", len(fresh), next, took.Round(time.Microsecond))
	}
	if natErr == nil {
		for range 3 {
			start = time.Now()
			ns, err := vpp.NATSyncSessions(ctx)
			took = time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("NAT export: %d in %s (%.2f µs each)", len(ns), took.Round(time.Millisecond), per(took, len(ns)))
		}
		// With paging (VPP patch 0021): a step's query for new NAT sessions, and a page of 1000.
		for range 3 {
			start = time.Now()
			fresh, _, err := vpp.NATSyncPage(ctx, 0, 1000, time.Now().Add(-time.Second))
			took = time.Since(start)
			if err == ErrNoNATPaging {
				t.Log("NAT paging not measured: no VPP patch 0021")
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			start = time.Now()
			page, next, err := vpp.NATSyncPage(ctx, 0, 1000, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("new NAT sessions query: %d in %s; a page: %d (next %#x) in %s", len(fresh), took.Round(time.Microsecond),
				len(page), next, time.Since(start).Round(time.Microsecond))
		}
	}
}
