package vpprender

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/agent/internal/vppmetrics"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveGfwV2 checks gfw v2 in shadow mode (FW-08, ADR-0130) with real traffic between the
// tools/vpp-dev hosts: stage 1 keeps enforcing (the packets resume the feature arc after gfw),
// gfw judges each connection once by its zone pair, and records the connections it would
// deny with the matching rule or the zone default. The configuration reads back, re-applies
// to no change, and goes away with engine v1.
func TestLiveGfwV2(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, true)
	if s, err := vpp.GfwV2Stats(ctx); err != nil || !s.Available {
		t.Skip("this VPP's gfw has no v2 (ADR-0130)")
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2Shadow
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{{Name: "p5000", Protocol: policy.ProtoTCP, Ports: "5000"},
			{Name: "p5001", Protocol: policy.ProtoTCP, Ports: "5001"}},
		Rules: []policy.Rule{
			{ID: "r-deny", Name: "no 5001", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"p5001"}, Action: policy.ActionDeny},
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	st, err := vpp.Dump(ctx)
	if err != nil || st.GfwV2.Mode != GfwV2Shadow || len(st.GfwV2.Zones) != 2 || len(st.GfwV2.Pairs) != 4 {
		t.Fatalf("gfw v2 not read back: %v %v", st.GfwV2, err)
	}
	before, _ := vpp.GfwV2Stats(ctx)
	// The denied ring outlives a test, and the ACL indexes of an earlier test's denials may now
	// be other ACLs': judge only this test's.
	start := time.Now()

	// Stage 1 enforces as before.
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable: gfw-continue did not resume the arc")
	}
	if tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("denied port reachable")
	}
	if ping("h2", "10.0.1.2") {
		t.Fatal("wan → lan ping passes the default deny")
	}
	if !ping("h1", "10.0.1.1") {
		t.Fatal("ping to the appliance from its zone fails")
	}

	after, _ := vpp.GfwV2Stats(ctx)
	if after.AllowRule <= before.AllowRule || after.DenyRule <= before.DenyRule || after.DenyDefault <= before.DenyDefault {
		t.Fatalf("verdicts not counted: before %+v after %+v", before, after)
	}
	if after.ToSelf <= before.ToSelf {
		t.Fatalf("connection to the appliance not seen: %+v", after)
	}
	// The Prometheus exporter reads the same counters (TEL-01).
	exp := `
# HELP gencore_gfw_v2_mode 1 for the engine's current mode.
# TYPE gencore_gfw_v2_mode gauge
gencore_gfw_v2_mode{mode="enforce"} 0
gencore_gfw_v2_mode{mode="off"} 0
gencore_gfw_v2_mode{mode="shadow"} 1
`
	col := vppmetrics.NewGfwCollector(vpp.GfwCounters)
	if err := testutil.CollectAndCompare(col, strings.NewReader(exp), "gencore_gfw_v2_mode"); err != nil {
		t.Errorf("exporter: %v", err)
	}
	if n := testutil.CollectAndCount(col, "gencore_gfw_v2_verdicts_total"); n != 7 {
		t.Errorf("exporter: %d verdict series, want 7", n)
	}
	denied, err := vpp.GfwV2Denied(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h1, h2 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	var byRule, byDefault bool
	for _, d := range denied {
		if d.At.Before(start) {
			continue
		}
		switch {
		case d.Src == h1 && d.Dst == h2 && d.Proto == 6 && d.DstPort == 5001:
			if !d.ByRule || r.DeniedRule(d.ACLIndex, d.Entry, vpp.ACLIndex) != "r-deny" {
				t.Fatalf("5001 denied by %+v (rule %q)", d, r.DeniedRule(d.ACLIndex, d.Entry, vpp.ACLIndex))
			}
			byRule = true
		case d.Src == h2 && d.Dst == h1 && d.Proto == 1:
			if d.ByRule || d.SrcZone != 1 || d.DstZone != 0 {
				t.Fatalf("wan → lan ping denied by %+v", d)
			}
			byDefault = true
		}
	}
	if !byRule || !byDefault {
		t.Fatalf("denied list (rule %t, default %t): %+v", byRule, byDefault, denied)
	}

	// The live sessions: the allowed connection with its rule, named by the applied policy.
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}
	sessions, err := vpp.GfwV2Sessions(ctx, 10000)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range sessions {
		if x.Src == h1 && x.Dst == h2 && x.Proto == 6 && x.DstPort == 5000 && x.Verdict == 1 {
			src, dst, origin, name := r.GfwV2Verdict(x.SrcZone, x.DstZone, x.ACLIndex, x.Entry, vpp.ACLIndex)
			if src != "lan" || dst != "wan" || origin != "r-out" || name != "lan out" {
				t.Fatalf("session %+v named %s>%s %s %q", x, src, dst, origin, name)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("allowed connection not among %d sessions: %+v", len(sessions), sessions)
	}
	if _, _, origin, _ := r.GfwV2Verdict(1, 0, ^uint32(0), 0, vpp.ACLIndex); origin != OriginDefault {
		t.Fatalf("zone default named %q", origin)
	}

	// Engine v1: gfw v2 goes, stage 1 stays.
	cfg.Security.FirewallEngine = ""
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, _ = vpp.Dump(ctx)
	if st.GfwV2.Mode != GfwV2Off || len(st.GfwV2.Zones) != 0 || len(st.GfwV2.Pairs) != 0 {
		t.Fatalf("gfw v2 left: %v", st.GfwV2)
	}
	if !tcp("h1", "10.0.2.2", "5000") || tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("stage 1 changed with gfw v2 gone")
	}
}
