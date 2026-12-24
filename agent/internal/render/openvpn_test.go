package render

import (
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func ovpnConfig() *appconfig.Config {
	c := &appconfig.Config{}
	c.VPN.OpenVPN = &appconfig.OpenVPNServer{Interface: "ovpn0", ServerName: "vpn.example.com", Pool: "10.8.0.0/24",
		DNS: []string{"10.0.1.1"}, Networks: []string{"10.0.1.0/24"}, DirectoryGroups: []string{"*"}}
	return c
}

func TestOpenVPNEngine(t *testing.T) {
	cfg := ovpnConfig()
	e := OpenVPN{Keys: func(*appconfig.OpenVPNServer) (*OpenVPNKeys, error) {
		return &OpenVPNKeys{CA: "ca", Cert: "crt", Key: "key", TLSCrypt: "tc"}, nil
	}}
	out, err := e.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || len(out.Files) != 5 {
		t.Fatalf("output %+v", out)
	}
	for _, f := range out.Files {
		if strings.HasSuffix(f.Path, ".key") && f.Mode != 0o600 {
			t.Errorf("%s mode %o", f.Path, f.Mode)
		}
	}
	conf := string(out.Files[0].Content)
	for _, want := range []string{
		"dev ovpn0\n", "ifconfig-noexec\n", "ifconfig 10.8.0.1 255.255.255.0\n", "ifconfig-pool 10.8.0.2 10.8.0.254 255.255.255.0\n",
		"tls-crypt /etc/gencore/openvpn/tls-crypt.key\n", "verify-client-cert none\n", "management-client-auth\n",
		"push \"route 10.0.1.0 255.255.255.0\"\n", "push \"dhcp-option DNS 10.0.1.1\"\n", "user nobody\n", "proto udp6\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(conf, "redirect-gateway") {
		t.Error("split tunnel pushes redirect-gateway")
	}
	// TCP, a full tunnel, and a /29.
	cfg.VPN.OpenVPN.Protocol, cfg.VPN.OpenVPN.Networks, cfg.VPN.OpenVPN.Pool = "tcp", nil, "10.8.0.8/29"
	b, err := OpenVPNServerConfig(cfg.VPN.OpenVPN)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"proto tcp6-server\n", "push \"redirect-gateway def1 ipv6\"\n", "ifconfig-pool 10.8.0.10 10.8.0.14 255.255.255.248\n"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %q in\n%s", want, b)
		}
	}
	if strings.Contains(string(b), "explicit-exit-notify") {
		t.Error("explicit-exit-notify with TCP")
	}
	if ex := e.Exposures(&Context{Config: cfg}); len(ex) != 1 || ex[0].Proto != ProtoTCP || ex[0].Ports[0] != 1194 {
		t.Fatalf("exposures %+v", ex)
	}
	// Values that are not what they claim never reach the file.
	for _, bad := range []func(o *appconfig.OpenVPNServer){
		func(o *appconfig.OpenVPNServer) { o.Interface = "ovpn0\nscript-security 3" },
		func(o *appconfig.OpenVPNServer) { o.DNS = []string{"1.1.1.1\"\npush \"x"} },
		func(o *appconfig.OpenVPNServer) { o.Networks = []string{"x"} },
		func(o *appconfig.OpenVPNServer) { o.Pool = "10.8.0.0/30" },
		func(o *appconfig.OpenVPNServer) { o.Protocol = "sctp" },
	} {
		c := ovpnConfig()
		bad(c.VPN.OpenVPN)
		if _, err := OpenVPNServerConfig(c.VPN.OpenVPN); err == nil {
			t.Errorf("accepted %+v", c.VPN.OpenVPN)
		}
	}
	// Disabled: stopped.
	cfg.VPN.OpenVPN.Disabled = true
	if out, _ := e.Render(&Context{Config: cfg}); out.Enabled || e.Exposures(&Context{Config: cfg}) != nil {
		t.Fatal("a disabled server runs")
	}
}

// The namespace forwards between OpenVPN's tun and its tap only (ADR-0113 §3).
func TestDPFilterOpenVPN(t *testing.T) {
	cfg := ovpnConfig()
	f := DPFilter{Services: []Exposer{OpenVPN{}}}
	out, err := f.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out.Files[0].Content)
	fwd := s[strings.Index(s, "chain forward"):]
	for _, want := range []string{
		`iifname "ovpn0" oifname "gc-ovpn0" accept`, `iifname "gc-ovpn0" oifname "ovpn0" accept`,
		`udp dport { 1194 } accept comment "openvpn"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Count(fwd, "accept") != 2 {
		t.Fatalf("forward chain:\n%s", fwd)
	}
	// The resolver can listen on the server address.
	if a := NewNetInfo(cfg).Addresses("ovpn0"); len(a) != 1 || a[0].String() != "10.8.0.1/24" {
		t.Fatalf("netinfo %v", a)
	}
}
