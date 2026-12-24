package render

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// haExample is the example as the secondary of a pair: bond0.10 carries virtual addresses
// 10.20.10.1 and 2001:db8:10::1 (the node has .2 and ::2), the sync link is bond0.20.
func haExample(t *testing.T) *appconfig.Config {
	cfg := example(t)
	for i := range cfg.Network.VLANs {
		if cfg.Network.VLANs[i].Name == "bond0.10" {
			cfg.Network.VLANs[i].Addresses = []string{"10.20.10.2/24", "2001:db8:10::2/64"}
		}
	}
	cfg.Network.DHCP.Server.Subnets[0].Gateway = ""
	cfg.Network.DHCP.Server6 = &appconfig.DHCPServer6{Subnets: []appconfig.DHCPSubnet6{{Interface: "bond0.10", Subnet: "2001:db8:10::/64", Pools: []string{"2001:db8:10::1000-2001:db8:10::1fff"}}}}
	cfg.HA = appconfig.HA{Mode: "active-passive", Role: appconfig.HASecondary, PeerAddr: "10.20.20.2", PairKey: "secret://ha-pair",
		VRRP: []appconfig.VRRPGroup{
			{Interface: "bond0.10", VRID: 10, VIPs: []string{"10.20.10.1/24"}},
			{Interface: "bond0.10", VRID: 11, VIPs: []string{"2001:db8:10::1/64"}},
		}}
	return cfg
}

func TestKeaHA(t *testing.T) {
	cfg := haExample(t)
	secret := func(ref string) (string, error) {
		if ref == "secret://ha-pair" {
			return "k3y", nil
		}
		return "", errors.New("unknown")
	}
	c := &Context{Config: cfg, Net: NewNetInfo(cfg), Secret: secret}
	out, err := Kea{}.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Dhcp4 struct {
			Subnet4 []struct {
				OptionData []keaOption `json:"option-data"`
			} `json:"subnet4"`
			Hooks []struct {
				Library    string `json:"library"`
				Parameters struct {
					HA []struct {
						This  string           `json:"this-server-name"`
						Mode  string           `json:"mode"`
						Peers []map[string]any `json:"peers"`
					} `json:"high-availability"`
				} `json:"parameters"`
			} `json:"hooks-libraries"`
		}
	}
	if err := json.Unmarshal(out.Files[0].Content, &doc); err != nil {
		t.Fatal(err)
	}
	// Clients get the virtual address as gateway and resolver.
	opts := doc.Dhcp4.Subnet4[0].OptionData
	if !slices.Contains(opts, keaOption{Name: "routers", Data: "10.20.10.1"}) || !slices.Contains(opts, keaOption{Name: "domain-name-servers", Data: "10.20.10.1"}) {
		t.Fatalf("options %+v", opts)
	}
	hooks := doc.Dhcp4.Hooks
	if len(hooks) != 2 || !strings.HasSuffix(hooks[1].Library, "libdhcp_ha.so") {
		t.Fatalf("hooks %+v", hooks)
	}
	ha := hooks[1].Parameters.HA[0]
	if ha.This != "secondary" || ha.Mode != "hot-standby" || len(ha.Peers) != 2 {
		t.Fatalf("ha %+v", ha)
	}
	me, peer := ha.Peers[0], ha.Peers[1]
	if me["name"] != "secondary" || me["role"] != "standby" || me["url"] != "http://10.20.20.1:8005/" ||
		peer["name"] != "primary" || peer["role"] != "primary" || peer["url"] != "http://10.20.20.2:8005/" || peer["basic-auth-password"] != "k3y" {
		t.Fatalf("peers %+v", ha.Peers)
	}
	if out.Files[0].Mode != 0o640 {
		t.Fatal("the pair key is in a world-readable file")
	}
	// The peer, and only the peer, reaches the HA listeners, on the sync link.
	want := Exposure{Service: "dhcp-ha", Proto: ProtoTCP, Ports: []uint16{KeaHAPort4}, Interfaces: []string{"bond0.20"}, Sources: []netip.Prefix{netip.MustParsePrefix("10.20.20.2/32")}}
	ex := Kea{}.Exposures(c)
	if len(ex) != 2 || ex[1].Service != want.Service || ex[1].Ports[0] != want.Ports[0] || ex[1].Interfaces[0] != "bond0.20" || ex[1].Sources[0] != want.Sources[0] {
		t.Fatalf("exposures %+v", ex)
	}

	// DHCPv6: the resolver on the virtual address, its own HA listener.
	out6, err := Kea6{}.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	s6 := string(out6.Files[0].Content)
	if !strings.Contains(s6, `"data": "2001:db8:10::1"`) || !strings.Contains(s6, "http://10.20.20.2:8006/") {
		t.Fatalf("kea6 %s", s6)
	}
	if ex := (Kea6{}).Exposures(c); len(ex) != 2 || ex[1].Ports[0] != KeaHAPort6 {
		t.Fatalf("kea6 exposures %+v", ex)
	}

	// Unbound also answers on the virtual addresses, which the standby binds freely.
	ub, err := Unbound{}.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	u := string(ub.Files[0].Content)
	for _, l := range []string{"interface: 10.20.10.1\n", "interface: 2001:db8:10::1\n", "ip-freebind: yes\n"} {
		if !strings.Contains(u, l) {
			t.Fatalf("unbound lacks %q", l)
		}
	}

	// Without the key, no configuration (rather than an unauthenticated listener).
	c.Secret = func(string) (string, error) { return "", errors.New("missing") }
	if _, err := (Kea{}).Render(c); err == nil {
		t.Fatal("rendered without the pair key")
	}
	// Standalone: as before.
	cfg.HA = appconfig.HA{}
	out, _ = Kea{}.Render(c)
	if strings.Contains(string(out.Files[0].Content), "libdhcp_ha") {
		t.Fatal("HA hook standalone")
	}
}

// TestHASyncExposure: the configuration sync listener admits the peer only, on the sync link.
func TestHASyncExposure(t *testing.T) {
	cfg := haExample(t)
	ex := HASync{}.Exposures(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if len(ex) != 1 || ex[0].Proto != ProtoTCP || ex[0].Ports[0] != appconfig.HASyncPort || ex[0].Interfaces[0] != "bond0.20" || ex[0].Sources[0].String() != "10.20.20.2/32" {
		t.Fatalf("exposures %+v", ex)
	}
	cfg.HA = appconfig.HA{}
	if ex := (HASync{}).Exposures(&Context{Config: cfg, Net: NewNetInfo(cfg)}); len(ex) != 0 {
		t.Fatalf("standalone %+v", ex)
	}
}
