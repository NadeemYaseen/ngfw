package appconfig

import (
	"strings"
	"testing"
)

func TestOpenVPNValidation(t *testing.T) {
	base := func() *Config {
		c := &Config{}
		c.Network.Interfaces = []Interface{{Name: "eth1", IPConfig: IPConfig{Addresses: []string{"10.0.1.1/24"}}}}
		c.Identity = &Identity{Groups: []NetworkGroup{{Name: "staff"}}}
		c.VPN.OpenVPN = &OpenVPNServer{Interface: "ovpn0", ServerName: "vpn.example.com", Pool: "10.8.0.0/24", DirectoryGroups: []string{"staff"}}
		return c
	}
	codes := func(c *Config) string {
		var out []string
		for _, p := range Validate(c) {
			if strings.HasPrefix(p.Path, "/vpn/openvpn") {
				out = append(out, p.Code)
			}
		}
		return strings.Join(out, ",")
	}
	if got := codes(base()); got != "" {
		t.Fatalf("valid: %s", got)
	}
	if a, ok := base().VPN.OpenVPN.ServerAddress(); !ok || a.String() != "10.8.0.1/24" {
		t.Fatalf("server address %v", a)
	}
	for _, tc := range []struct {
		name string
		mod  func(*OpenVPNServer)
		want string
	}{
		{"interface name", func(o *OpenVPNServer) { o.Interface = "tun0" }, "vpn.if_name"},
		{"server name", func(o *OpenVPNServer) { o.ServerName = "bad name" }, "vpn.ovpn_server_name"},
		{"protocol", func(o *OpenVPNServer) { o.Protocol = "sctp" }, "vpn.ovpn_protocol"},
		{"pool not IPv4", func(o *OpenVPNServer) { o.Pool = "fd00::/64" }, "vpn.ovpn_pool"},
		{"pool too small", func(o *OpenVPNServer) { o.Pool = "10.8.0.0/30" }, "vpn.ovpn_pool"},
		{"pool overlaps a LAN", func(o *OpenVPNServer) { o.Pool = "10.0.0.0/16" }, "vpn.ovpn_pool_overlap"},
		{"dns", func(o *OpenVPNServer) { o.DNS = []string{"x"} }, "vpn.ovpn_dns"},
		{"nobody", func(o *OpenVPNServer) { o.DirectoryGroups = nil }, "vpn.ovpn_no_users"},
		{"unknown group", func(o *OpenVPNServer) { o.DirectoryGroups = []string{"guests"} }, "identity.consumer_group"},
		{"plain radius secret", func(o *OpenVPNServer) { o.RADIUS = []RADIUSServer{{Address: "10.0.0.5", Secret: "x"}} }, "sys.secret_ref"},
		{"max clients", func(o *OpenVPNServer) { o.MaxClients = 5000 }, "vpn.ovpn_max_clients"},
	} {
		c := base()
		tc.mod(c.VPN.OpenVPN)
		if got := codes(c); !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %s", tc.name, got, tc.want)
		}
	}
	// The interface collides with another of the same name.
	c := base()
	c.Network.Interfaces = append(c.Network.Interfaces, Interface{Name: "ovpn0"})
	found := false
	for _, p := range Validate(c) {
		found = found || p.Code == "net.if_duplicate"
	}
	if !found {
		t.Fatal("a duplicate interface name passed")
	}
}
