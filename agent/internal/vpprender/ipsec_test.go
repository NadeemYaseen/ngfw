package vpprender

import (
	"context"
	"errors"
	"net/netip"
	"slices"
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
	for _, ok := range []struct {
		s   string
		esp bool
	}{
		{"aes256gcm16-prfsha384-modp3072", false},
		{"aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048", false},
		{"chacha20poly1305-prfsha256-curve25519", false},
		{"aes256gcm16", true},
		{"aes256gcm16-ecp384", true}, // PFS
		{"aes256-sha256-modp2048-esn,aes128-sha1", true},
	} {
		if err := checkProposals(ok.s, ok.esp); err != nil {
			t.Errorf("%q: %v", ok.s, err)
		}
	}
	for _, bad := range []struct {
		s   string
		esp bool
	}{
		{"aes256gcm16-prfsha384", false},         // no DH group
		{"aes256-modp2048", false},               // no integrity
		{"aes256gcm16-sha256-modp2048", false},   // AEAD with integrity
		{"aes256-sha256-modp1024", false},        // weak group
		{"3des-sha1", true},                      // not carried by VPP
		{"aes256gcm16-sha256", true},             // AEAD with integrity
		{"aes256gcm16,,aes128gcm16", true},       // empty proposal
		{"aes256gcm16-prfsha384-modp3072", true}, // PRF in ESP
	} {
		if err := checkProposals(bad.s, bad.esp); err == nil {
			t.Errorf("%q accepted", bad.s)
		}
	}
	if conn, ok := ikeConnOf("gc-branch-office-1a2b3c4d"); !ok || conn != "branch-office" {
		t.Fatalf("ikeConnOf = %s %v", conn, ok)
	}
}

func TestIPsecTunnel(t *testing.T) {
	cfg := ipsecConfig()
	st, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if len(st.IPsec.Conns) != 1 {
		t.Fatalf("plan = %+v", st.IPsec)
	}
	c := st.IPsec.Conns[0]
	src := netip.MustParseAddr("192.0.2.1") // the default route's interface
	if c.Local != src || c.Remote != "198.51.100.7" || c.Interface != "ipsec0" || string(c.PSK) != "a-long-pre-shared-key-1234" ||
		c.IKEProposal != defaultIKEProposal || c.ESPProposal != defaultESPProposal || c.LocalTS[0].String() != "10.0.1.0/24" {
		t.Fatalf("connection = %+v", c)
	}
	tun := st.Interfaces["ipsec0"]
	if tun.Kind != KindIPsec || tun.P2MP || tun.Unnumbered != "eth2" || tun.InACL == "" {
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
	// A VPP IKEv2 profile and an ipip tunnel left by an agent before ADR-0077.
	fake.Mutate(func(s *State) {
		s.IKE["branch"] = IKEProfile{Conn: "branch", Name: "gc-branch-0011aabb"}
		s.Interfaces["ipsec0"] = Interface{Name: "ipsec0", Kind: KindIPIP, TunSrc: src, TunDst: netip.MustParseAddr("198.51.100.7")}
	})
	r := New(Options{Ports: fwPorts, Secret: ipsecSecrets, Dataplane: func() (Dataplane, error) { return fake, nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	cur, _ := fake.Dump(ctx)
	if len(cur.IKE) != 0 || cur.Interfaces["ipsec0"].Kind != KindIPsec {
		t.Fatalf("legacy objects not replaced: %+v %+v", cur.IKE, cur.Interfaces["ipsec0"])
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("resync: %v %v", ops, err)
	}
	if cur.Interfaces["ipsec0"].MSS != defaultIPsecMTU-40 || cur.Interfaces["ipsec0"].Unnumbered != "eth2" {
		t.Fatalf("ipsec0 = %+v", cur.Interfaces["ipsec0"])
	}
	// The SA copier sets the tunnel up and down: the renderer leaves its admin state alone.
	for _, up := range []bool{true, false} {
		fake.Mutate(func(s *State) {
			t := s.Interfaces["ipsec0"]
			t.Up = up
			s.Interfaces["ipsec0"] = t
		})
		if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
			t.Fatalf("tunnel up=%v by the copier: %v %v", up, ops, err)
		}
	}
	if got := r.IPsec(); len(got.Conns) != 1 || got.Conns[0].Name != "branch" {
		t.Fatalf("Renderer.IPsec = %+v", got)
	}
	// Removing the connection removes the tunnel.
	cfg.VPN.IPsec = nil
	cfg.Policy.Zones = cfg.Policy.Zones[:len(cfg.Policy.Zones)-1]
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if cur, _ = fake.Dump(ctx); cur.Interfaces["ipsec0"].Name != "" || len(r.IPsec().Conns) != 0 {
		t.Fatalf("after removal: %+v", cur.Interfaces["ipsec0"])
	}
}

func TestRemoteAccess(t *testing.T) {
	cfg := ipsecConfig()
	cfg.VPN.IPsecRemoteAccess = &appconfig.IPsecRemoteAccess{Interface: "ipsec9", ServerName: "vpn.example.com", Pool: "10.97.0.0/24",
		DNS: []string{"10.0.1.1"}, Users: []appconfig.VPNUser{{Name: "alice", Password: "secret://branch-psk"}, {Name: "bob", Password: "secret://nope", Disabled: true}}}
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "remote", Interfaces: []string{"ipsec9"}})
	st, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	ra := st.IPsec.RemoteAccess
	if ra == nil || ra.Interface != "ipsec9" || ra.Local.String() != "192.0.2.1" || ra.Pool.String() != "10.97.0.0/24" ||
		len(ra.DNS) != 1 || len(ra.Users) != 1 || ra.Users[0].Name != "alice" || ra.IKEProposal != defaultRAIKEProposal {
		t.Fatalf("remote access = %+v", ra)
	}
	if i := st.Interfaces["ipsec9"]; i.Kind != KindIPsec || !i.P2MP || !i.Up || i.InACL == "" {
		t.Fatalf("ipsec9 = %+v", i)
	}
	// The pool is in the zone's address set (the clients' routes are the copier's).
	pool := netip.MustParsePrefix("10.97.0.0/24")
	if !slices.ContainsFunc(st.ACLs[inTag("ipsec9")], func(r ACLRule) bool { return r.Src == pool || r.Dst == pool }) {
		t.Fatalf("the pool is not in the remote zone's set: %v", st.ACLs[inTag("ipsec9")])
	}
	if srcs := st.IPsec.Sources(); len(srcs) != 1 {
		t.Fatalf("sources = %v", srcs)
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
	// The remote-access interface is the renderer's to keep up.
	fake.Mutate(func(s *State) {
		t := s.Interfaces["ipsec9"]
		t.Up = false
		s.Interfaces["ipsec9"] = t
	})
	if ops, _ := r.Resync(ctx); len(ops) != 1 {
		t.Fatalf("p2mp interface down: %v", ops)
	}
}

func TestIPsecProblems(t *testing.T) {
	for name, mutate := range map[string]func(c *appconfig.IPsecConnection){
		"policy-based":    func(c *appconfig.IPsecConnection) { c.Interface = "" },
		"no psk":          func(c *appconfig.IPsecConnection) { c.PSK = "" },
		"short psk":       func(c *appconfig.IPsecConnection) { c.PSK = "short" },
		"weak group":      func(c *appconfig.IPsecConnection) { c.IKEProposal = "aes256-sha256-modp1024" },
		"any without id":  func(c *appconfig.IPsecConnection) { c.RemoteAddr = "%any" },
		"bad selector":    func(c *appconfig.IPsecConnection) { c.RemoteTS = []string{"192.168.70.0"} },
		"bad identity":    func(c *appconfig.IPsecConnection) { c.RemoteID = "a\"b" },
		"family mismatch": func(c *appconfig.IPsecConnection) { c.RemoteAddr = "2001:db8::1" },
		"unsupported esp": func(c *appconfig.IPsecConnection) { c.ESPProposal = "3des-md5" },
	} {
		cfg := ipsecConfig()
		mutate(&cfg.VPN.IPsec[0])
		if _, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets); !probs.HasErrors() {
			t.Errorf("%s: accepted", name)
		}
	}
	// Now supported: host names, PFS, several selectors.
	for name, mutate := range map[string]func(c *appconfig.IPsecConnection){
		"host name":     func(c *appconfig.IPsecConnection) { c.RemoteAddr = "branch.example.com" },
		"PFS":           func(c *appconfig.IPsecConnection) { c.ESPProposal = "aes256gcm16-ecp384" },
		"two selectors": func(c *appconfig.IPsecConnection) { c.RemoteTS = append(c.RemoteTS, "192.168.70.0/24") },
		"any with id":   func(c *appconfig.IPsecConnection) { c.RemoteAddr, c.RemoteID = "%any", "branch.example.com" },
	} {
		cfg := ipsecConfig()
		mutate(&cfg.VPN.IPsec[0])
		if _, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets); probs.HasErrors() {
			t.Errorf("%s: %v", name, probs)
		}
	}
}

// Directory users of the admitted groups join the remote-access users (ADR-0091); disabled,
// expired, pppoe-only and unadmitted ones do not; a missing password is a warning.
func TestRemoteAccessDirectoryUsers(t *testing.T) {
	cfg := ipsecConfig()
	cfg.Identity = &appconfig.Identity{
		Groups: []appconfig.NetworkGroup{{Name: "staff"}, {Name: "guests"}},
		Users: []appconfig.NetworkUser{
			{Name: "alice", Password: "secret://branch-psk", Groups: []string{"staff"}},
			{Name: "bob", Password: "secret://branch-psk", Groups: []string{"staff"}, Disabled: true},
			{Name: "carol", Password: "secret://branch-psk", Groups: []string{"staff"}, Expires: "2020-01-01T00:00:00Z"},
			{Name: "dave", Password: "secret://branch-psk", Groups: []string{"staff"}, Services: []string{appconfig.ServicePPPoE}},
			{Name: "erin", Password: "secret://branch-psk", Groups: []string{"guests"}},
			{Name: "frank", Password: "secret://unset", Groups: []string{"staff"}},
		},
	}
	cfg.VPN.IPsecRemoteAccess = &appconfig.IPsecRemoteAccess{Interface: "ipsec9", ServerName: "vpn.example.com", Pool: "10.97.0.0/24",
		DirectoryGroups: []string{"staff"}}
	cfg.Policy.Zones = append(cfg.Policy.Zones, policy.Zone{Name: "remote", Interfaces: []string{"ipsec9"}})
	st, probs := CompileWithSecrets(cfg, fwPorts, ipsecSecrets)
	if probs.HasErrors() || !hasCode(probs, "vpn.ra_directory_password") {
		t.Fatal(probs)
	}
	ra := st.IPsec.RemoteAccess
	if ra == nil || len(ra.Users) != 1 || ra.Users[0].Name != "alice" || string(ra.Users[0].Password) != "a-long-pre-shared-key-1234" {
		t.Fatalf("remote access users = %+v", ra)
	}
}
