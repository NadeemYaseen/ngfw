package vpprender

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestZoneProtection: an Internet zone with anti-spoofing, bogon and private-source filtering
// (FW-06, ADR-0041).
func TestZoneProtection(t *testing.T) {
	cfg := fwConfig()
	for i, z := range cfg.Policy.Zones {
		if z.Name == "wan" {
			cfg.Policy.Zones[i].Protection = &policy.ZoneProtection{AntiSpoofing: "strict", BlockBogons: true, BlockPrivate: true}
		}
	}
	st, probs := Compile(cfg, fwPorts)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if st.URPF["eth2"] != "strict" || st.URPF["eth1"] != "" {
		t.Fatalf("urpf = %v", st.URPF)
	}
	in, origins := st.ACLs[inTag("eth2")], st.ACLOrigins[inTag("eth2")]
	// The bogon and private sources come first, sibling prefixes merged (FW-02).
	n := 0
	for n < len(origins) && origins[n] == OriginProtection {
		n++
	}
	if max := len(bogonSources) + len(privateSources); n == 0 || n > max || slices.Contains(origins[n:], OriginProtection) {
		t.Fatalf("eth2 input ACL does not start with the protection entries (%d, at most %d): %v", n, max, origins)
	}
	for _, e := range in[:n] {
		if e.Action != ACLDeny {
			t.Fatalf("protection entry %+v is not a deny", e)
		}
	}
	// LAN interfaces are untouched.
	if st.ACLOrigins[inTag("eth1")][0] == OriginProtection {
		t.Fatal("protection on the LAN")
	}

	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	cur, _ := fake.Dump(context.Background())
	if cur.URPF["eth2"] != "strict" {
		t.Fatalf("applied urpf = %v", cur.URPF)
	}
	// A spoofed private source on the WAN matches the protection, not a rule.
	if got := r.MatchRule("eth2", "", 6, netip.MustParseAddr("10.0.1.5"), netip.MustParseAddr("10.20.0.10"), 1234, 443); got != "" {
		t.Fatalf("spoofed source attributed to rule %q", got)
	}
	// Turning protection off removes uRPF and the filter.
	cfg = fwConfig()
	if err := r.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	plain, _ := Compile(cfg, fwPorts)
	if cur, _ = fake.Dump(context.Background()); len(cur.URPF) != 0 || !slices.Equal(cur.ACLs[inTag("eth2")], plain.ACLs[inTag("eth2")]) {
		t.Fatalf("after removal: urpf %v, eth2 ACL %d entries (want %d)", cur.URPF, len(cur.ACLs[inTag("eth2")]), len(plain.ACLs[inTag("eth2")]))
	}
}

func TestZoneProtectionSkipsDHCP(t *testing.T) {
	cfg := fwConfig()
	cfg.Network.Interfaces[1].Addresses = nil
	cfg.Network.Interfaces[1].DHCPClient = true
	cfg.Network.StaticRoutes = nil
	for i, z := range cfg.Policy.Zones {
		if z.Name == "wan" {
			cfg.Policy.Zones[i].Protection = &policy.ZoneProtection{AntiSpoofing: "strict"}
		}
	}
	st, probs := Compile(cfg, fwPorts)
	if st.URPF["eth2"] != "" || !strings.Contains(probs.Error(), "DHCP") {
		t.Fatalf("urpf %v problems %v", st.URPF, probs)
	}
}

// TestControlPlanePolicing: on by default at 10000 pps, configurable, and off when disabled.
func TestControlPlanePolicing(t *testing.T) {
	cfg := fwConfig()
	if st, _ := Compile(cfg, fwPorts); st.CoPP != appconfig.DefaultControlPlanePPS {
		t.Fatalf("default copp = %d", st.CoPP)
	}
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	cfg.Security.ControlPlane.RatePPS = 2500
	if err := r.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	if cur, _ := fake.Dump(context.Background()); cur.CoPP != 2500 {
		t.Fatalf("applied copp = %d", cur.CoPP)
	}
	cfg.Security.ControlPlane.Disabled = true
	if err := r.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	if cur, _ := fake.Dump(context.Background()); cur.CoPP != 0 {
		t.Fatalf("disabled copp = %d", cur.CoPP)
	}
}
