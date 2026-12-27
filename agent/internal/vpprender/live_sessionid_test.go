package vpprender

import (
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

// TestLiveSessionIDs checks that gdpi keys a flow gfw v2 judged by the firewall's SFDP session
// id (FW-08), so flow records, the session table and captures share one key; without gfw v2,
// gdpi's own ids are odd and never equal an SFDP id (always even).
func TestLiveSessionIDs(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	if s, err := vpp.GfwV2Stats(ctx); err != nil || !s.Available {
		t.Skip("this VPP's gfw has no v2 (ADR-0130)")
	}
	if st, err := vpp.Dump(ctx); err != nil || st.NoDPI || st.NoCapture {
		t.Skip("this VPP's gdpi cannot look flows up (ADR-0060)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2Shadow
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	h1, h2 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2")
	// Source ports new to both flow tables on every run.
	port := 20000 + int(time.Now().Unix()%20000)*2
	probe := func(sport int) uint64 {
		t.Helper()
		_ = sh("for i in 1 2 3; do echo id-$i | ip netns exec h1 nc -u -w0 -p " + strconv.Itoa(sport) + " 10.0.2.2 5300; done")
		var session uint64
		for range 20 {
			found, _, _, s, err := vpp.CaptureFlow(ctx, 17, h1, h2, uint16(sport), 5300)
			if err != nil {
				t.Fatal(err)
			}
			if found {
				session = s
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if session == 0 {
			t.Fatalf("gdpi does not track the flow from port %d", sport)
		}
		return session
	}

	gdpiID := probe(port)
	sessions, err := vpp.GfwV2Sessions(ctx, 10000)
	if err != nil {
		t.Fatal(err)
	}
	var fwID uint64
	for _, x := range sessions {
		if x.Src == h1 && x.Dst == h2 && x.Proto == 17 && x.SrcPort == uint16(port) && x.DstPort == 5300 {
			fwID = x.SessionID
		}
	}
	if fwID == 0 {
		t.Fatalf("gfw v2 has no session for the flow among %d", len(sessions))
	}
	if gdpiID != fwID || fwID%2 != 0 {
		t.Fatalf("gdpi keys the flow by %#x, gfw v2's session is %#x", gdpiID, fwID)
	}
	if out := sh("vppctl -s /run/vpp/cli.sock show gdpi"); !strings.Contains(out, "keyed by the firewall's session") || strings.Contains(out, "not loaded") {
		t.Errorf("show gdpi: %s", out)
	}

	// Engine v1: no SFDP session, gdpi's own (odd) id.
	cfg.Security.FirewallEngine = ""
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if own := probe(port + 1); own%2 != 1 {
		t.Fatalf("gdpi's own id %#x is even", own)
	}
}
