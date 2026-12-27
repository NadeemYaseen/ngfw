package render

import "testing"

func TestOwnedCovers(t *testing.T) {
	file := Owned{Path: "/etc/kea/kea-dhcp4.conf", Group: "_kea"}
	dir := Owned{Path: "/etc/gencore/openvpn/"}
	for _, tc := range []struct {
		o     Owned
		p, g  string
		cover bool
	}{
		{file, "/etc/kea/kea-dhcp4.conf", "_kea", true},
		{file, "/etc/kea/kea-dhcp4.conf", "", true},
		{file, "/etc/kea/kea-dhcp4.conf", "root", false},
		{file, "/etc/kea/kea-dhcp6.conf", "", false},
		{dir, "/etc/gencore/openvpn/server.conf", "", true},
		{dir, "/etc/gencore/openvpn/sub/x", "", false},
		{dir, "/etc/gencore/openvpn/../../shadow", "", false},
		{dir, "/etc/gencore/openvpn", "", false},
		{dir, "etc/gencore/openvpn/x", "", false},
		{dir, "/etc/gencore/openvpn/x", "_kea", false},
	} {
		if got := tc.o.Covers(tc.p, tc.g); got != tc.cover {
			t.Errorf("%+v covers %q %q = %v", tc.o, tc.p, tc.g, got)
		}
	}
}

// Every engine's rendered files are within its declaration (ADR-0158): privd allows exactly
// these paths, so an undeclared one would fail on the appliance.
func TestEnginesDeclareTheirFiles(t *testing.T) {
	cfg := example(t)
	c := &Context{Config: cfg, Secret: secret, Net: NewNetInfo(cfg)}
	enabled := 0
	for _, e := range []Engine{DPFilter{}, MgmtFilter{}, FRR{}, Kea{}, Kea6{}, Unbound{}, Timesyncd{}, Portal{}, SNMPD{},
		PPPoE{}, PPPoEServer{}, StrongSwan{}, OpenVPN{}, Suricata{}, Zeek{}} {
		for _, o := range e.Owns() {
			if o.Path == "" || o.Path[0] != '/' {
				t.Errorf("%s declares %q: not absolute", e.Name(), o.Path)
			}
		}
		out, err := e.Render(c)
		if err != nil || !out.Enabled {
			continue
		}
		enabled++
		if err := checkOwned(e, out.Files); err != nil {
			t.Error(err)
		}
	}
	if enabled < 6 {
		t.Fatalf("only %d engines rendered from the example configuration", enabled)
	}
}
