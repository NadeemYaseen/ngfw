package render

import (
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestStrongSwanRunsWithIPsec(t *testing.T) {
	for _, tc := range []struct {
		name string
		vpn  appconfig.VPN
		want bool
	}{
		{"none", appconfig.VPN{}, false},
		{"disabled connection", appconfig.VPN{IPsec: []appconfig.IPsecConnection{{Name: "a", Disabled: true}}}, false},
		{"connection", appconfig.VPN{IPsec: []appconfig.IPsecConnection{{Name: "a", Disabled: true}, {Name: "b"}}}, true},
		{"disabled remote access", appconfig.VPN{IPsecRemoteAccess: &appconfig.IPsecRemoteAccess{Disabled: true}}, false},
		{"remote access", appconfig.VPN{IPsecRemoteAccess: &appconfig.IPsecRemoteAccess{}}, true},
	} {
		c := &appconfig.Config{VPN: tc.vpn}
		out, err := StrongSwan{}.Render(&Context{Config: c})
		if err != nil || out.Enabled != tc.want || len(out.Files) != 0 {
			t.Errorf("%s: enabled %v files %d err %v; want enabled %v", tc.name, out.Enabled, len(out.Files), err, tc.want)
		}
	}
}

func TestStrongSwanExposure(t *testing.T) {
	c := &appconfig.Config{}
	if e := (StrongSwan{}).Exposures(&Context{Config: c}); e != nil {
		t.Fatalf("no IPsec: %v", e)
	}
	c.VPN.IPsec = []appconfig.IPsecConnection{{Name: "a", RemoteAddr: "198.51.100.7"}, {Name: "b", RemoteAddr: "203.0.113.9"}, {Name: "c", RemoteAddr: "192.0.2.1", Disabled: true}}
	e := StrongSwan{}.Exposures(&Context{Config: c})
	if len(e) != 1 || e[0].Proto != ProtoUDP || !slices.Equal(e[0].Ports, []uint16{500, 4500}) ||
		len(e[0].Sources) != 2 || e[0].Sources[0].String() != "198.51.100.7/32" {
		t.Fatalf("peers only: %+v", e)
	}
	c.VPN.IPsec = append(c.VPN.IPsec, appconfig.IPsecConnection{Name: "d", RemoteAddr: "branch.example.com"})
	if e := (StrongSwan{}).Exposures(&Context{Config: c}); len(e[0].Sources) != 0 {
		t.Fatalf("a peer by name: any source: %+v", e)
	}
	c.VPN.IPsec = nil
	c.VPN.IPsecRemoteAccess = &appconfig.IPsecRemoteAccess{}
	if e := (StrongSwan{}).Exposures(&Context{Config: c}); len(e) != 1 || len(e[0].Sources) != 0 {
		t.Fatalf("remote access: any source: %+v", e)
	}
}
