package vpprender

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func ipsecSecrets(ref string) (string, error) {
	if ref == "secret://branch-psk" {
		return "a-long-pre-shared-key-1234", nil
	}
	return "", errors.New("no such secret")
}

// ipsecConfig is fwConfig with a route-based site-to-site tunnel to a branch behind 198.51.100.7.
func ipsecConfig() *appconfig.Config {
	cfg := natConfig()
	cfg.VPN.IPsec = []appconfig.IPsecConnection{{Name: "branch", RemoteAddr: "198.51.100.7", PSK: "secret://branch-psk",
		LocalTS: []string{"10.0.1.0/24"}, RemoteTS: []string{"192.168.60.0/24"}, Interface: "ipsec0"}}
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "vpn", Interfaces: []string{"ipsec0"}})
	return cfg
}

func TestProposals(t *testing.T) {
	ike, err := parseIKEProposal("aes256gcm16-prfsha384-modp3072")
	if err != nil || ike != (IKETransforms{Encr: 20, KeyBits: 256, PRF: 6, DH: 15}) {
		t.Fatalf("ike = %+v, %v", ike, err)
	}
	ike, err = parseIKEProposal("aes128-sha256-modp2048,aes256-sha1-modp1024")
	if err != nil || ike != (IKETransforms{Encr: 12, KeyBits: 128, Integ: 12, PRF: 5, DH: 14}) {
		t.Fatalf("ike cbc = %+v, %v", ike, err)
	}
	for _, bad := range []string{"aes256gcm16-prfsha384-ecp384", "aes256gcm16-prfsha384", "aes256-modp2048", "aes256gcm16-sha256-ecp256", "3des-sha1-modp1024"} {
		if _, err := parseIKEProposal(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	esp, err := parseESPProposal("aes256gcm16")
	if err != nil || esp != (ESPTransforms{Encr: 20, KeyBits: 256}) {
		t.Fatalf("esp = %+v, %v", esp, err)
	}
	if _, err := parseESPProposal("aes256gcm16-ecp384"); err == nil || !strings.Contains(err.Error(), "PFS") {
		t.Fatalf("PFS accepted: %v", err)
	}
}

func TestIKEIdentities(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	for in, want := range map[string]IKEID{
		"":                 {ikeIDIPv4, string(a.AsSlice())},
		"vpn.example.com":  {ikeIDFQDN, "vpn.example.com"},
		"@vpn.example.com": {ikeIDFQDN, "vpn.example.com"},
		"fw@example.com":   {ikeIDEmail, "fw@example.com"},
	} {
		if got := parseIKEID(in, a); got != want {
			t.Errorf("%q = %+v, want %+v", in, got, want)
		}
	}
	first, last := prefixRange(netip.MustParsePrefix("192.168.60.0/24"))
	if first.String() != "192.168.60.0" || last.String() != "192.168.60.255" {
		t.Fatalf("range %s-%s", first, last)
	}
}

func TestIPsecTunnel(t *testing.T) {
	cfg := ipsecConfig()
	st, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	p := st.IKE["branch"]
	src := netip.MustParseAddr("192.0.2.1") // the default route's interface
	if p.Local != src || p.Remote.String() != "198.51.100.7" || p.Interface != "ipsec0" || !strings.HasPrefix(p.Name, "gc-branch-") ||
		p.IKE.DH != 15 || p.ESP.Encr != 20 || p.LocalTS.String() != "10.0.1.0/24" {
		t.Fatalf("profile = %+v", p)
	}
	if conn, ok := ikeConnOf(p.Name); !ok || conn != "branch" {
		t.Fatalf("ikeConnOf(%s) = %s %v", p.Name, conn, ok)
	}
	tun := st.Interfaces["ipsec0"]
	if tun.Kind != KindIPsec || tun.TunSrc != src || tun.TunDst != p.Remote || tun.InACL == "" {
		t.Fatalf("tunnel = %+v", tun)
	}
	if _, ok := st.Routes[RouteKey{Prefix: netip.MustParsePrefix("192.168.60.0/24"), Interface: "ipsec0"}]; !ok {
		t.Fatal("no route to the remote network")
	}
	for _, port := range []string{"500", "4500"} {
		if m := st.NAT.Statics[TagPrefix+"nat:id:ike:192.0.2.1:"+port]; !m.Identity {
			t.Fatalf("no identity mapping for UDP %s: %v", port, st.NAT.Statics)
		}
	}

	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Secret: ipsecSecrets, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("resync: %v %v", ops, err)
	}
	if cur, _ := fake.Dump(ctx); cur.Interfaces["ipsec0"].MSS != defaultIPsecMTU-40 {
		t.Fatalf("ipsec0 MSS clamp = %d", cur.Interfaces["ipsec0"].MSS)
	}
	if cur, _ := fake.Dump(ctx); cur.Interfaces["ipsec0"].Unnumbered != "eth2" {
		t.Fatalf("ipsec0 unnumbered from %q, want eth2", cur.Interfaces["ipsec0"].Unnumbered)
	}
	// A peer that went down is initiated again, without touching the profile.
	fake.Mutate(func(s *State) {
		q := s.IKE["branch"]
		q.Up = false
		s.IKE["branch"] = q
	})
	ops, err := r.Resync(ctx)
	if err != nil || len(ops) != 1 || ops[0].Kind != OpInitiateIKE {
		t.Fatalf("re-initiation: %v %v", ops, err)
	}
	// IKEv2 takes the tunnel down when its SA goes: the agent must not bring it back up (it would
	// send plain IP-in-IP).
	fake.Mutate(func(s *State) {
		t := s.Interfaces["ipsec0"]
		t.Up = false
		s.Interfaces["ipsec0"] = t
	})
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("tunnel down by IKE: %v %v", ops, err)
	}
	// A changed key replaces the profile (its name carries the fingerprint).
	cfg.VPN.IPsec[0].ESPProposal = "aes128gcm16"
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	cur, _ := fake.Dump(ctx)
	if cur.IKE["branch"].Name == p.Name {
		t.Fatal("profile not replaced after a change")
	}
	// Removing the connection removes the profile before the tunnel.
	cfg.VPN.IPsec = nil
	cfg.Policy.Zones = cfg.Policy.Zones[:len(cfg.Policy.Zones)-1]
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if cur, _ = fake.Dump(ctx); len(cur.IKE) != 0 || cur.Interfaces["ipsec0"].Name != "" {
		t.Fatalf("after removal: %+v", cur.IKE)
	}
}

func TestIPsecProblems(t *testing.T) {
	for name, mutate := range map[string]func(c *appconfig.IPsecConnection){
		"policy-based":  func(c *appconfig.IPsecConnection) { c.Interface = "" },
		"host name":     func(c *appconfig.IPsecConnection) { c.RemoteAddr = "branch.example.com" },
		"no psk":        func(c *appconfig.IPsecConnection) { c.PSK = "" },
		"PFS":           func(c *appconfig.IPsecConnection) { c.ESPProposal = "aes256gcm16-ecp384" },
		"two selectors": func(c *appconfig.IPsecConnection) { c.RemoteTS = append(c.RemoteTS, "192.168.70.0/24") },
	} {
		cfg := ipsecConfig()
		mutate(&cfg.VPN.IPsec[0])
		if _, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets); !probs.HasErrors() {
			t.Errorf("%s: accepted", name)
		}
	}
}
