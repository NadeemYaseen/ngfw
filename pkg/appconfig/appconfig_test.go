package appconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/policy"
)

func load(t *testing.T) *Config {
	t.Helper()
	b, err := os.ReadFile("testdata/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("decode example: %v", err)
	}
	return &c
}

func mustHave(t *testing.T, ps Problems, code, pathPrefix string) {
	t.Helper()
	for _, p := range ps {
		if p.Code == code && strings.HasPrefix(p.Path, pathPrefix) {
			return
		}
	}
	t.Fatalf("expected problem %s at %s; got:\n%s", code, pathPrefix, ps.Error())
}

func TestExampleIsValid(t *testing.T) {
	c := load(t)
	ps := Validate(c)
	if ps.HasErrors() {
		t.Fatalf("example has errors:\n%s", ps.Errors().Error())
	}
	// Only the expected warning (wg0 is not an interface; bond members etc. are fine).
	for _, p := range ps {
		t.Logf("warning: %s", p)
	}
}

func TestFactoryIsValid(t *testing.T) {
	if ps := Validate(Factory()); ps.HasErrors() {
		t.Fatalf("factory config invalid:\n%s", ps.Error())
	}
	b, err := json.Marshal(Factory())
	if err != nil {
		t.Fatal(err)
	}
	var round Config
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatal(err)
	}
	if round.System.Hostname != "gencore" || round.Policy != nil {
		t.Fatalf("round trip lost data: %+v", round)
	}
}

func TestRoundTripPreservesDocument(t *testing.T) {
	c := load(t)
	b1, _ := json.Marshal(c)
	var c2 Config
	if err := json.Unmarshal(b1, &c2); err != nil {
		t.Fatal(err)
	}
	b2, _ := json.Marshal(&c2)
	if !bytes.Equal(b1, b2) {
		t.Fatal("marshal/unmarshal is not stable")
	}
}

func TestDurationJSON(t *testing.T) {
	var s struct {
		D Duration `json:"d"`
	}
	if err := json.Unmarshal([]byte(`{"d":"90m"}`), &s); err != nil || s.D.Std().Minutes() != 90 {
		t.Fatalf("parse: %v %v", err, s.D)
	}
	out, _ := json.Marshal(s)
	if string(out) != `{"d":"1h30m0s"}` {
		t.Fatalf("marshal = %s", out)
	}
	if err := json.Unmarshal([]byte(`{"d":"soon"}`), &s); err == nil {
		t.Fatal("expected error for bad duration")
	}
}

func TestSystemChecks(t *testing.T) {
	c := load(t)
	c.System.Hostname = "-bad"
	c.System.Timezone = "Mars/Olympus"
	c.System.AdminUsers = []AdminUser{{Name: "ops", Role: RoleOperator, PasswordHash: "plain"}}
	c.System.API.AllowedCIDRs = []string{"10.0.0.0"}
	c.System.Logging.Remote = []SyslogTarget{{Address: "nohost", Protocol: "sctp"}}
	c.System.API.HostServices = []HostService{{Name: "bad name", Protocol: "icmp", Ports: []int{0}, Sources: []string{"x"}}, {Name: "ok", Protocol: "tcp"}}
	ps := Validate(c)
	mustHave(t, ps, "sys.host_service_name", "/system/api/host_services/0/name")
	mustHave(t, ps, "sys.host_service_proto", "/system/api/host_services/0/protocol")
	mustHave(t, ps, "sys.host_service_port", "/system/api/host_services/0/ports")
	mustHave(t, ps, "sys.host_service_source", "/system/api/host_services/0/sources/0")
	mustHave(t, ps, "sys.host_service_port", "/system/api/host_services/1/ports")
	mustHave(t, ps, "sys.hostname", "/system/hostname")
	mustHave(t, ps, "sys.timezone", "/system/timezone")
	mustHave(t, ps, "sys.no_admin", "/system/admin_users")
	mustHave(t, ps, "sys.user_hash", "/system/admin_users/0/password_hash")
	mustHave(t, ps, "sys.api_cidr", "/system/api/allowed_cidrs/0")
	mustHave(t, ps, "sys.syslog_addr", "/system/logging/remote/0/address")
	mustHave(t, ps, "sys.syslog_proto", "/system/logging/remote/0/protocol")
}

func TestInterfaceTopology(t *testing.T) {
	c := load(t)
	n := &c.Network
	// duplicate name across kinds, bond member with an address, vlan on a member, bad parent
	n.Bridges = append(n.Bridges, Bridge{Name: "wan0", Members: []string{"eth1"}})
	n.Interfaces[2].Addresses = []string{"10.0.0.1/24"} // eth1 is a bond member
	n.VLANs = append(n.VLANs, VLAN{Name: "eth2.5", Parent: "eth2", ID: 5}, VLAN{Name: "x", Parent: "nope", ID: 7}, VLAN{Name: "dup", Parent: "bond0", ID: 10})
	n.VLANs[0].MTU = 9500
	ps := Validate(c)
	mustHave(t, ps, "net.if_duplicate", "/network/bridges/0/name")
	mustHave(t, ps, "net.member_has_address", "/network/interfaces/2/addresses")
	mustHave(t, ps, "net.member_exclusive", "/network/bridges/0/members/0")
	mustHave(t, ps, "net.vlan_parent_member", "/network/vlans/2/parent")
	mustHave(t, ps, "net.vlan_parent", "/network/vlans/3/parent")
	mustHave(t, ps, "net.vlan_duplicate", "/network/vlans/4/id")
	mustHave(t, ps, "net.vlan_mtu", "/network/vlans/0/mtu")

	// A parent without an MTU has 1500: a jumbo VLAN on it is refused too (the kernel holds a
	// VLAN to its parent's MTU).
	c = load(t)
	c.Network.VLANs = append(c.Network.VLANs, VLAN{Name: "dmz0.7", Parent: "dmz0", ID: 7, IPConfig: IPConfig{MTU: 9000}})
	mustHave(t, Validate(c), "net.vlan_mtu", "/network/vlans/2/mtu")
}

// pppoeConfig is the example with its WAN dialled over PPPoE (ADR-0051).
func pppoeConfig(t *testing.T) *Config {
	c := load(t)
	c.Network.Interfaces[1].Addresses = nil // wan0 carries the session
	c.Network.PPPoE = []PPPoE{{Name: "pppoe0", Source: "wan0", Username: "customer@isp", Password: "secret://pppoe-wan"}}
	c.Policy.Zones[0].Interfaces = []string{"pppoe0"}
	// The default route comes from the session; a route out of it needs no next hop.
	c.Network.StaticRoutes = []StaticRoute{{Prefix: "192.0.2.0/24", Interface: "pppoe0"}}
	return c
}

func TestPPPoE(t *testing.T) {
	if ps := Validate(pppoeConfig(t)); ps.HasErrors() {
		t.Fatalf("valid PPPoE configuration refused:\n%s", ps.Error())
	}
	if pppoeConfig(t).Network.PPPoE[0].SessionMTU() != 1492 {
		t.Fatal("default session MTU is not 1492")
	}

	c := pppoeConfig(t)
	pp := &c.Network.PPPoE[0]
	pp.Password = "plain"
	pp.MTU = 1500
	pp.Username = `a"b`
	pp.ACName = "bras\\1"
	c.Network.Interfaces[1].Addresses = []string{"203.0.113.2/30"}
	c.Network.PPPoE = append(c.Network.PPPoE, PPPoE{Name: "pppoe-with-a-long-name", Source: "mgmt0", Username: "u", Password: "secret://x"})
	c.Policy.Zones[0].Interfaces = []string{"wan0"}
	ps := Validate(c)
	mustHave(t, ps, "net.pppoe_password", "/network/pppoe/0/password")
	mustHave(t, ps, "net.pppoe_mtu", "/network/pppoe/0/mtu")
	mustHave(t, ps, "net.pppoe_text", "/network/pppoe/0/username")
	mustHave(t, ps, "net.pppoe_text", "/network/pppoe/0/ac_name")
	mustHave(t, ps, "net.member_has_address", "/network/interfaces/1/addresses")
	mustHave(t, ps, "net.pppoe_count", "/network/pppoe/1")
	mustHave(t, ps, "net.pppoe_name", "/network/pppoe/1/name")
	mustHave(t, ps, "net.member_mgmt", "/network/interfaces/0/management")
	// The source is the session's carrier: zones name the PPPoE interface instead.
	mustHave(t, ps, "pol.zone_interface_member", "/policy/zones/0/interfaces/0")
	for _, p := range ps {
		if p.Code == "pol.zone_interface_member" && !strings.Contains(p.Message, "reference pppoe0 instead") {
			t.Fatalf("member message should name the PPPoE interface: %s", p.Message)
		}
	}

	// The source must leave room for the PPPoE and PPP headers.
	c = pppoeConfig(t)
	c.Network.Interfaces[1].MTU = 1496
	mustHave(t, Validate(c), "net.pppoe_mtu", "/network/pppoe/0/mtu")

	// An unzoned PPPoE interface is reported like any other WAN.
	c = pppoeConfig(t)
	c.Policy.Zones[0].Interfaces = nil
	mustHave(t, Validate(c), "pol.unzoned_interface", "/network/pppoe/0")
}

func TestMultiWAN(t *testing.T) {
	c := load(t)
	c.Network.StaticRoutes = c.Network.StaticRoutes[1:] // the links route the Internet
	c.Network.Interfaces = append(c.Network.Interfaces, Interface{Name: "wan1", IPConfig: IPConfig{DHCPClient: true}})
	c.Policy.Zones[0].Interfaces = append(c.Policy.Zones[0].Interfaces, "wan1")
	c.Network.MultiWAN.Links = []WANLink{
		{Name: "fiber", Interface: "wan0", Gateway: "203.0.113.1", Weight: 3},
		{Name: "cable", Interface: "wan1"}, // the DHCP lease's router
	}
	if ps := Validate(c); ps.HasErrors() {
		t.Fatalf("valid multi-WAN refused:\n%s", ps.Error())
	}

	c.Network.MultiWAN.Links = append(c.Network.MultiWAN.Links,
		WANLink{Name: "fiber", Interface: "wan0", Gateway: "192.0.2.1", Weight: 101, Tier: 5,
			Monitor: WANMonitor{Targets: []string{"224.0.0.1"}, IntervalMS: 50}},
		WANLink{Name: "9lte", Interface: "bond0.20"},
		WANLink{Name: "dmz", Interface: "dmz0", Gateway: "198.51.100.254"},
		WANLink{Name: "mgmt", Interface: "mgmt0", Gateway: "10.10.0.2"},
	)
	c.Network.StaticRoutes = append(c.Network.StaticRoutes, StaticRoute{Prefix: "0.0.0.0/0", NextHop: "203.0.113.1"})
	ps := Validate(c)
	mustHave(t, ps, "net.wan_duplicate", "/network/multi_wan/links/2/name")
	mustHave(t, ps, "net.wan_interface_duplicate", "/network/multi_wan/links/2/interface")
	mustHave(t, ps, "net.wan_gateway", "/network/multi_wan/links/2/gateway") // outside wan0's prefix
	mustHave(t, ps, "net.wan_weight", "/network/multi_wan/links/2/weight")
	mustHave(t, ps, "net.wan_tier", "/network/multi_wan/links/2/tier")
	mustHave(t, ps, "net.wan_targets", "/network/multi_wan/links/2/monitor/targets/0")
	mustHave(t, ps, "net.wan_monitor", "/network/multi_wan/links/2/monitor/interval_ms")
	mustHave(t, ps, "net.wan_name", "/network/multi_wan/links/3/name")
	mustHave(t, ps, "net.wan_gateway", "/network/multi_wan/links/3/gateway") // static, no gateway
	mustHave(t, ps, "net.wan_interface_vrf", "/network/multi_wan/links/4/interface")
	mustHave(t, ps, "net.wan_interface_mgmt", "/network/multi_wan/links/5/interface")
	mustHave(t, ps, "net.wan_default_route", "/network/static_routes/2/prefix")

	c = load(t)
	c.Network.VRFs[0].TableID = WANTableBase + 7
	mustHave(t, Validate(c), "net.vrf_table_reserved", "/network/vrfs/0/table_id")

	c = load(t)
	c.Policy.WANRules = []policy.WANRule{{ID: "6f1c9a3e-2b4d-4c8e-9f0a-1b2c3d4e5f60", Name: "voip", Link: "fiber", Enabled: true}}
	mustHave(t, Validate(c), "pol.wan_rule_link", "/policy/wan_rules/0/link")
	for _, p := range ps {
		if p.Code == "net.wan_default_route" && p.Path == "/network/static_routes/1/prefix" {
			t.Fatal("a VRF's default route is not the Internet of the links")
		}
	}
}

// TestMultiWANIPv6 checks IPv6 multi-WAN's prefixes and gateways (ADR-0171).
func TestMultiWANIPv6(t *testing.T) {
	base := func() *Config {
		c := load(t)
		c.Network.StaticRoutes = c.Network.StaticRoutes[1:]
		c.Network.Interfaces = append(c.Network.Interfaces, Interface{Name: "wan1", IPConfig: IPConfig{DHCPClient: true}})
		c.Policy.Zones[0].Interfaces = append(c.Policy.Zones[0].Interfaces, "wan1")
		c.Network.MultiWAN.IPv6Prefix = "2001:db8:a::/48"
		c.Network.MultiWAN.Links = []WANLink{
			{Name: "fiber", Interface: "wan0", Gateway: "203.0.113.1", IPv6Prefix: "2001:db8:a::/48", IPv6Gateway: "fe80::1"},
			{Name: "cable", Interface: "wan1", IPv6Prefix: "2001:db8:b::/48"}, // the advertised router
		}
		return c
	}
	if ps := Validate(base()); ps.HasErrors() {
		t.Fatalf("valid IPv6 multi-WAN refused:\n%s", ps.Error())
	}
	c := base()
	c.Network.MultiWAN.Links[0].IPv6Gateway = "192.0.2.1"
	c.Network.MultiWAN.Links[1].IPv6Prefix = "2001:db8:b::/56"
	ps := Validate(c)
	mustHave(t, ps, "net.wan_gateway6", "/network/multi_wan/links/0/ipv6_gateway")
	mustHave(t, ps, "net.wan_prefix6_length", "/network/multi_wan/links/1/ipv6_prefix")

	c = base()
	c.Network.MultiWAN.Links[1].IPv6Prefix = "2001:db8:a::/48"
	mustHave(t, Validate(c), "net.wan_prefix6_duplicate", "/network/multi_wan/links/1/ipv6_prefix")

	c = base()
	c.Network.MultiWAN.Links[1].IPv6Prefix = "2001:db8::/32"
	ps = Validate(c)
	mustHave(t, ps, "net.wan_prefix6_length", "/network/multi_wan/links/1/ipv6_prefix")
	mustHave(t, ps, "net.wan_prefix6_overlap", "/network/multi_wan/links/1/ipv6_prefix")

	for _, bad := range []string{"2001:db8:a::/72", "2001:db8:a::1/48", "10.0.0.0/8", "fe80::/10%eth0"} {
		c = base()
		c.Network.MultiWAN.IPv6Prefix = bad
		mustHave(t, Validate(c), "net.wan_prefix6", "/network/multi_wan/ipv6_prefix")
	}

	c = base()
	c.Network.StaticRoutes = append(c.Network.StaticRoutes, StaticRoute{Prefix: "::/0", NextHop: "fe80::1", Interface: "wan0"})
	mustHave(t, Validate(c), "net.wan_default_route", fmt.Sprintf("/network/static_routes/%d/prefix", len(c.Network.StaticRoutes)-1))

	c = base()
	c.Network.MultiWAN.Links = nil
	mustHave(t, Validate(c), "net.wan_prefix6_links", "/network/multi_wan/ipv6_prefix")
}

func TestAddressOverlapAndMTU(t *testing.T) {
	c := load(t)
	c.Network.VLANs[1].Addresses = []string{"10.20.10.129/25"}    // overlaps bond0.10 in default VRF
	c.Network.Interfaces[4].Addresses = []string{"10.20.10.5/24"} // dmz0 is in VRF dmz: no overlap
	c.Network.VLANs[0].MTU = 1200                                 // carries IPv6
	ps := Validate(c)
	mustHave(t, ps, "net.address_overlap", "/network/vlans/1/addresses/0")
	mustHave(t, ps, "net.mtu_ipv6", "/network/vlans/0/mtu")
	for _, p := range ps {
		if p.Code == "net.address_overlap" && strings.HasPrefix(p.Path, "/network/interfaces/4") {
			t.Fatal("VRF-separated prefixes must not be reported as overlapping")
		}
	}
}

func TestStaticRoutes(t *testing.T) {
	c := load(t)
	c.Network.StaticRoutes = []StaticRoute{
		{Prefix: "10.1.0.0/16", NextHop: "192.0.2.1"},                           // unreachable
		{Prefix: "10.2.0.0/16", NextHop: "203.0.113.1", Blackhole: true},        // two targets
		{Prefix: "10.3.0.0/16", NextHop: "2001:db8::1"},                         // family mismatch
		{Prefix: "10.4.0.0/16", Interface: "mgmt0"},                             // mgmt egress
		{Prefix: "10.5.0.0/16", NextHop: "198.51.100.254"},                      // next hop is in VRF dmz, route in default
		{Prefix: "10.6.0.0/16", NextHop: "198.51.100.254", VRF: "dmz"},          // ok
		{Prefix: "2001:db8:99::/48", NextHop: "fe80::1", Interface: "bond0.10"}, // ok link-local
		{Prefix: "2001:db8:98::/48", NextHop: "fe80::1"},                        // link-local needs interface
	}
	ps := Validate(c)
	mustHave(t, ps, "net.route_nexthop_unreachable", "/network/static_routes/0/next_hop")
	mustHave(t, ps, "net.route_target", "/network/static_routes/1")
	mustHave(t, ps, "net.route_family", "/network/static_routes/2/next_hop")
	mustHave(t, ps, "net.route_if_mgmt", "/network/static_routes/3/interface")
	mustHave(t, ps, "net.route_nexthop_unreachable", "/network/static_routes/4/next_hop")
	mustHave(t, ps, "net.route_ll_interface", "/network/static_routes/7/interface")
	for _, p := range ps {
		if strings.HasPrefix(p.Path, "/network/static_routes/5") || strings.HasPrefix(p.Path, "/network/static_routes/6") {
			t.Fatalf("unexpected problem on valid route: %s", p)
		}
	}
}

func TestDHCPAndDNS(t *testing.T) {
	c := load(t)
	s := c.Network.DHCP.Server
	s.Subnets[0].Pools = []string{"10.20.11.1-10.20.11.9", "10.20.10.9-10.20.10.1"}
	s.Subnets[0].Gateway = "10.20.20.1"
	s.Subnets = append(s.Subnets, DHCPSubnet{Interface: "wan0", Subnet: "10.20.30.0/24", Pools: []string{"10.20.30.10-10.20.30.20"}})
	c.Network.DHCP.Relay.Interfaces = []string{"bond0.10"}     // also served
	c.Network.DNS.Resolver.Upstreams = []string{"dns.google"}  // hostname without DoT
	c.Network.DNS.Resolver.ListenInterfaces = []string{"eth1"} // bond member
	c.Network.DNS.Resolver.DNS64 = true                        // no NAT64 rule
	c.Network.DNS.Resolver.ISPDNS = true                       // ignored beside upstreams
	ps := Validate(c)
	mustHave(t, ps, "dhcp.pool_outside", "/network/dhcp/server/subnets/0/pools/0")
	mustHave(t, ps, "dhcp.pool", "/network/dhcp/server/subnets/0/pools/1")
	mustHave(t, ps, "dhcp.gateway", "/network/dhcp/server/subnets/0/gateway")
	mustHave(t, ps, "dhcp.interface_subnet", "/network/dhcp/server/subnets/1/interface")
	mustHave(t, ps, "dhcp.relay_and_server", "/network/dhcp/relay/interfaces/0")
	mustHave(t, ps, "dns.upstream_ip", "/network/dns/resolver/upstreams/0")
	mustHave(t, ps, "dns.listen_interface_member", "/network/dns/resolver/listen_interfaces/0")
	mustHave(t, ps, "dns.dns64_without_nat64", "/network/dns/resolver/dns64")
	mustHave(t, ps, "dns.isp_dns_ignored", "/network/dns/resolver/isp_dns")
	c = load(t)
	c.Network.DHCP.Server6 = nil
	c.Network.DHCP.Relay.Servers = append(c.Network.DHCP.Relay.Servers, "2001:db8::53")
	mustHave(t, Validate(c), "dhcp.relay6_without_managed_ra", "/network/dhcp/relay/interfaces/0")
	c = load(t)
	c.Network.DNS.Resolver.RPZ[0].Zones = []string{"nowhere", "wan"}
	ps = Validate(c)
	mustHave(t, ps, "dns.rpz_zone", "/network/dns/resolver/rpz/0/zones/0")
	mustHave(t, ps, "dns.rpz_zone_not_served", "/network/dns/resolver/rpz/0/zones/1")
}

func TestPolicyCrossReferences(t *testing.T) {
	c := load(t)
	c.Policy.Zones[0].Interfaces = append(c.Policy.Zones[0].Interfaces, "bond0.10", "ghost0", "eth1")
	c.Policy.Rules[0].IPSProfile = "nope"
	c.Policy.Rules[1].CaptureProfile = "nope"
	c.Network.Interfaces = append(c.Network.Interfaces, Interface{Name: "spare0", IPConfig: IPConfig{Addresses: []string{"172.16.0.1/24"}}})
	ps := Validate(c)
	mustHave(t, ps, "pol.zone_interface_twice", "/policy/zones/1/interfaces/0")
	mustHave(t, ps, "pol.zone_interface", "/policy/zones/0/interfaces/2")
	mustHave(t, ps, "pol.zone_interface_member", "/policy/zones/0/interfaces/3")
	mustHave(t, ps, "pol.ips_profile_missing", "/policy/rules/0/ips_profile")
	mustHave(t, ps, "pol.capture_profile_missing", "/policy/rules/1/capture_profile")
	mustHave(t, ps, "pol.unzoned_interface", "/network/interfaces/5")
	if !ps.HasErrors() {
		t.Fatal("expected errors")
	}
	// An invalid embedded policy surfaces as pol.invalid.
	c = load(t)
	c.Policy.Rules[0].From = []string{"nozone"}
	mustHave(t, Validate(c), "pol.invalid", "/policy")
	// No policy at all is a warning only.
	c = load(t)
	c.Policy = nil
	ps = Validate(c)
	if ps.HasErrors() {
		t.Fatalf("missing policy must not be an error:\n%s", ps.Error())
	}
	mustHave(t, ps, "pol.missing", "/policy")
}

func TestVPNSecurityHA(t *testing.T) {
	c := load(t)
	c.VPN.IPsec = []IPsecConnection{{Name: "site-b", RemoteAddr: "not a host", PSK: "plaintext", LocalAddr: "192.0.2.9", Interface: "wan0"}}
	c.VPN.WireGuard[0].Peers = append(c.VPN.WireGuard[0].Peers, WireGuardPeer{PublicKey: "short", AllowedIPs: nil})
	c.Security.IPSProfiles = append(c.Security.IPSProfiles, IPSProfile{Name: "balanced", Mode: "idps"})
	c.Security.Feeds[0].URL = "http://insecure"
	c.HA = HA{Mode: "active-passive", PeerAddr: "bad", VRRP: []VRRPGroup{{Interface: "bond0.10", VRID: 1, VIPs: []string{"10.99.0.1/24"}}}}
	ps := Validate(c)
	mustHave(t, ps, "vpn.remote", "/vpn/ipsec/0/remote_addr")
	mustHave(t, ps, "sys.secret_ref", "/vpn/ipsec/0/psk")
	mustHave(t, ps, "vpn.local_not_configured", "/vpn/ipsec/0/local_addr")
	mustHave(t, ps, "vpn.if_collision", "/vpn/ipsec/0/interface")
	mustHave(t, ps, "vpn.wg_key", "/vpn/wireguard/0/peers/1/public_key")
	mustHave(t, ps, "vpn.wg_allowed", "/vpn/wireguard/0/peers/1/allowed_ips")
	mustHave(t, ps, "sec.duplicate", "/security/ips_profiles/2/name")
	mustHave(t, ps, "sec.ips_mode", "/security/ips_profiles/2/mode")
	mustHave(t, ps, "sec.feed_url", "/security/feeds/0/url")
	mustHave(t, ps, "ha.peer", "/ha/peer_addr")
	mustHave(t, ps, "ha.vip_subnet", "/ha/vrrp/0/vips/0")
}

// TestHAValidation covers the VRRP rules of ADR-0122.
func TestHAValidation(t *testing.T) {
	c := load(t)
	f := false
	lan := c.Network.Interfaces[1].Name
	c.Network.Interfaces[1].Addresses = []string{"10.50.0.2/24"}
	c.HA = HA{Mode: "active-passive", PeerAddr: "10.50.0.3", VRRP: []VRRPGroup{
		{Interface: lan, VRID: 1, Priority: 1, AdvertisementMS: 55, VIPs: []string{"10.50.0.2/24", "2001:db8::1/64"}},
		{Interface: lan, VRID: 2, VIPs: []string{"10.50.0.1/24"}, Preempt: &f, Track: []VRRPTrack{{Interface: lan, Decrement: 50}, {Interface: lan}}, Peers: []string{"2001:db8::3"}},
	}}
	ps := Validate(c)
	mustHave(t, ps, "ha.role", "/ha/role")
	mustHave(t, ps, "ha.priority", "/ha/vrrp/0/priority")
	mustHave(t, ps, "ha.advert", "/ha/vrrp/0/advertisement_ms")
	mustHave(t, ps, "ha.vip_own", "/ha/vrrp/0/vips/0")
	mustHave(t, ps, "ha.vip_family", "/ha/vrrp/0/vips/1")
	mustHave(t, ps, "ha.track_duplicate", "/ha/vrrp/1/track/1/interface")
	mustHave(t, ps, "ha.track_no_preempt", "/ha/vrrp/1/preempt")
	mustHave(t, ps, "ha.peer_addr", "/ha/vrrp/1/peers/0")
	mustHave(t, ps, "ha.pair_key", "/ha/pair_key")
	c.HA.PeerAddr = "10.99.0.3"
	mustHave(t, Validate(c), "ha.peer_subnet", "/ha/peer_addr")
	// A clean group passes.
	c.HA = HA{Mode: "active-passive", Role: HASecondary, PeerAddr: "10.50.0.3", PairKey: "secret://ha-pair", VRRP: []VRRPGroup{{Interface: lan, VRID: 1, VIPs: []string{"10.50.0.1/24"}}}}
	c.VPN.WireGuard = []WireGuardInterface{{Name: "wg0", ListenPort: 51820, PrivateKey: "secret://wg", Source: "10.50.0.2"}}
	mustHave(t, Validate(c), "ha.vpn_endpoint", "/vpn/wireguard/0/source")
	c.VPN.WireGuard[0].Source = "10.50.0.1"
	for _, p := range Validate(c) {
		if p.Code == "ha.vpn_endpoint" {
			t.Errorf("VPN on the virtual address: %s", p.Message)
		}
	}
	c.VPN.WireGuard = nil
	if a, n, ok := c.SyncAddr(); !ok || a.String() != "10.50.0.2" || n != lan {
		t.Errorf("SyncAddr %v %s %v", a, n, ok)
	}
	if a, ok := c.HAVirtualAddr(lan, netip.MustParsePrefix("10.50.0.0/24")); !ok || a.String() != "10.50.0.1" {
		t.Errorf("HAVirtualAddr %v %v", a, ok)
	}
	for _, p := range Validate(c).Errors() {
		if strings.HasPrefix(p.Path, "/ha") {
			t.Errorf("clean group: %s %s", p.Code, p.Message)
		}
	}
}

func TestAlertBlock(t *testing.T) {
	c := load(t)
	c.Security.IPSProfiles[0].Block = AlertBlock{OnSeverity: 5, Address: "everyone", AddressMinutes: 20000}
	c.Security.IPSProfiles[1].Block = AlertBlock{Address: "source"}
	c.Security.BlockExceptions = []string{"10.0.0.0/8", "192.0.2.1", "not-a-net"}
	ps := Validate(c)
	mustHave(t, ps, "sec.block_severity", "/security/ips_profiles/0/block/on_severity")
	mustHave(t, ps, "sec.block_address", "/security/ips_profiles/0/block/address")
	mustHave(t, ps, "sec.block_minutes", "/security/ips_profiles/0/block/address_minutes")
	mustHave(t, ps, "sec.block_off", "/security/ips_profiles/1/block")
	mustHave(t, ps, "sec.block_exception", "/security/block_exceptions/2")
	for _, p := range ps {
		if p.Code == "sec.block_exception" && p.Path != "/security/block_exceptions/2" {
			t.Errorf("valid exception refused: %+v", p)
		}
	}
	c = load(t)
	for i := range MaxIPSProfiles + 1 {
		c.Security.IPSProfiles = append(c.Security.IPSProfiles, IPSProfile{Name: fmt.Sprintf("p%d", i), Mode: "ids"})
	}
	mustHave(t, Validate(c), "sec.ips_profiles_max", "/security/ips_profiles")
}

func TestSchemaUpToDateAndValidatesExample(t *testing.T) {
	gen, err := json.MarshalIndent(GenerateSchema(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(gen, '\n'), Schema()) {
		t.Fatal("schema/config.schema.json is stale; run: go run ./pkg/appconfig/cmd/appconfig-schema > pkg/appconfig/schema/config.schema.json")
	}
	var s map[string]any
	if err := json.Unmarshal(Schema(), &s); err != nil {
		t.Fatal(err)
	}
	defs := s["$defs"].(map[string]any)
	for _, want := range []string{"Policy", "Interface", "StaticRoute", "Duration"} {
		if _, ok := defs[want]; !ok {
			t.Fatalf("schema lacks $defs.%s", want)
		}
	}
	iface := defs["Interface"].(map[string]any)["properties"].(map[string]any)
	if _, ok := iface["addresses"]; !ok {
		t.Fatal("embedded IPConfig fields must be flattened into Interface")
	}
}

func TestProblemsHelpers(t *testing.T) {
	ps := Problems{{Path: "/a", Code: "x", Severity: SeverityWarning}}
	if ps.HasErrors() || ps.AsError() != nil {
		t.Fatal("warnings only must not be an error")
	}
	ps = append(ps, Problem{Path: "/b~1c", Code: "y", Severity: SeverityError, Message: "boom"})
	if !ps.HasErrors() || ps.AsError() == nil || len(ps.Errors()) != 1 {
		t.Fatal("error accounting wrong")
	}
	if got := ptr("a/b", "c~d", 3); got != "/a~1b/c~0d/3" {
		t.Fatalf("ptr escaping = %q", got)
	}
	_ = policy.SchemaVersion
}

func TestContentHashIgnoresMetadata(t *testing.T) {
	a := Factory()
	b := Factory()
	b.Metadata = Metadata{Author: "someone", Source: "central", Message: "x"}
	ha, _ := ContentHash(a)
	hb, _ := ContentHash(b)
	if ha != hb || len(ha) != 64 {
		t.Fatalf("hashes differ: %s %s", ha, hb)
	}
	b.System.Hostname = "other"
	if hc, _ := ContentHash(b); hc == ha {
		t.Fatal("content change not reflected")
	}
}

func TestRouterAdverts(t *testing.T) {
	bad := func(ra RouterAdvert, code, path string) {
		t.Helper()
		c := load(t)
		c.Network.RouterAdverts = []RouterAdvert{ra}
		mustHave(t, Validate(c), code, "/network/router_advertisements/0"+path)
	}
	bad(RouterAdvert{Interface: "nope"}, "ra.interface", "/interface")
	bad(RouterAdvert{Interface: "dmz0"}, "ra.no_ipv6", "/interface")
	bad(RouterAdvert{Interface: "bond0.10", Prefixes: []string{"2001:db8:99::/64"}}, "ra.prefix_outside", "/prefixes/0")
	bad(RouterAdvert{Interface: "bond0.10", Prefixes: []string{"10.0.0.0/8"}}, "ra.prefix", "/prefixes/0")
	bad(RouterAdvert{Interface: "bond0.10", Prefixes: []string{"2001:db8:10::/56"}}, "ra.prefix_outside", "/prefixes/0")
	bad(RouterAdvert{Interface: "bond0.10", Prefixes: []string{"2001:db8:10::/80"}}, "ra.slaac_64", "/mode")
	bad(RouterAdvert{Interface: "bond0.10", DNS: []string{"10.0.0.1"}}, "ra.dns", "/dns/0")
	bad(RouterAdvert{Interface: "bond0.10", SearchDomains: []string{"bad domain"}}, "ra.domain", "/search_domains/0")
	bad(RouterAdvert{Interface: "bond0.10", Interval: Duration(1e9)}, "ra.interval", "/interval")

	c := load(t)
	c.Network.RouterAdverts = append(c.Network.RouterAdverts, RouterAdvert{Interface: "bond0.10"})
	mustHave(t, Validate(c), "ra.duplicate", "/network/router_advertisements/1/interface")

	// router-only may advertise a longer on-link prefix.
	c = load(t)
	c.Network.RouterAdverts = []RouterAdvert{{Interface: "bond0.10", Mode: RARouterOnly, Prefixes: []string{"2001:db8:10::/80"}, DNS: []string{"2001:db8:10::53"}}}
	if ps := Validate(c); ps.HasErrors() {
		t.Fatal(ps.Errors())
	}
}

func TestDHCP6(t *testing.T) {
	good := DHCPSubnet6{Interface: "bond0.10", Subnet: "2001:db8:10::/64", Pools: []string{"2001:db8:10::100-2001:db8:10::1ff"},
		DNS: []string{"2001:db8:10::53"}, SearchDomains: []string{"lan.example"},
		Reservations: []DHCP6Reservation{{DUID: "00:01:00:01:2C:5A:3B:11:52:54:00:12:34:56", Address: "2001:db8:10::10"}}}
	c := load(t)
	c.Network.DHCP.Server6 = &DHCPServer6{Subnets: []DHCPSubnet6{good}}
	c.Network.RouterAdverts = []RouterAdvert{{Interface: "bond0.10", Mode: RADHCPv6}}
	if ps := Validate(c); ps.HasErrors() {
		t.Fatal(ps.Errors())
	}
	bad := func(edit func(*DHCPSubnet6), code, path string) {
		t.Helper()
		c := load(t)
		sn := good
		sn.Reservations = slices.Clone(good.Reservations)
		edit(&sn)
		c.Network.DHCP.Server6 = &DHCPServer6{Subnets: []DHCPSubnet6{sn}}
		mustHave(t, Validate(c), code, "/network/dhcp/server6/subnets/0"+path)
	}
	bad(func(s *DHCPSubnet6) { s.Subnet = "10.0.0.0/24" }, "dhcp6.subnet", "/subnet")
	bad(func(s *DHCPSubnet6) { s.Subnet = "2001:db8:99::/64" }, "dhcp6.interface_subnet", "/interface")
	bad(func(s *DHCPSubnet6) { s.Pools = []string{"2001:db8:10::1ff-2001:db8:10::100"} }, "dhcp6.pool", "/pools/0")
	bad(func(s *DHCPSubnet6) { s.Pools = []string{"2001:db8:11::1-2001:db8:11::2"} }, "dhcp6.pool_outside", "/pools/0")
	bad(func(s *DHCPSubnet6) { s.DNS = []string{"10.0.0.1"} }, "dhcp6.dns", "/dns/0")
	bad(func(s *DHCPSubnet6) { s.Reservations[0].DUID = "zz" }, "dhcp6.reservation_duid", "/reservations/0/duid")
	bad(func(s *DHCPSubnet6) { s.Reservations[0].Address = "2001:db8:11::1" }, "dhcp6.reservation_addr", "/reservations/0/address")
	bad(func(s *DHCPSubnet6) { s.LeaseTime = Duration(time.Minute) }, "dhcp6.lease_time", "/lease_time")

	// Managed modes need a DHCPv6 subnet on the interface.
	c = load(t)
	c.Network.DHCP.Server6 = nil
	c.Network.RouterAdverts = []RouterAdvert{{Interface: "bond0.10", Mode: RAAssisted}}
	mustHave(t, Validate(c), "ra.no_dhcp6", "/network/router_advertisements/0/mode")
	c.Network.RouterAdverts[0].Mode = "managed"
	mustHave(t, Validate(c), "ra.mode", "/network/router_advertisements/0/mode")

	if d, ok := NormDUID("00-01-00-01-AB"); !ok || d != "00:01:00:01:ab" {
		t.Fatalf("NormDUID = %q %v", d, ok)
	}
}

func TestIPv6Client(t *testing.T) {
	wan := func(c *Config) *Interface {
		return &c.Network.Interfaces[slices.IndexFunc(c.Network.Interfaces, func(i Interface) bool { return i.Name == "wan0" })]
	}
	vlan := func(c *Config, name string) *VLAN {
		return &c.Network.VLANs[slices.IndexFunc(c.Network.VLANs, func(v VLAN) bool { return v.Name == name })]
	}
	vlanPath := func(name string) string {
		c := load(t)
		return ptr("network", "vlans", slices.IndexFunc(c.Network.VLANs, func(v VLAN) bool { return v.Name == name }))
	}
	setup := func(c *Config) {
		wan(c).IPv6Client = &IPv6Client{DHCPv6Address: true, PrefixDelegation: true}
		vlan(c, "bond0.20").IPv6Delegated = &IPv6Delegated{From: "wan0", SubnetID: 1}
	}
	c := load(t)
	setup(c)
	// An advertisement on a delegated interface needs no static IPv6 address.
	c.Network.RouterAdverts = append(c.Network.RouterAdverts, RouterAdvert{Interface: "bond0.20"})
	if ps := Validate(c); ps.HasErrors() {
		t.Fatal(ps.Errors())
	}
	bad := func(edit func(c *Config), code, path string) {
		t.Helper()
		c := load(t)
		setup(c)
		edit(c)
		mustHave(t, Validate(c), code, path)
	}
	d := vlanPath("bond0.20") + "/ipv6_delegated"
	bad(func(c *Config) { wan(c).IPv6Client.PrefixDelegation = false }, "net.ipv6_delegated_from", d+"/from")
	bad(func(c *Config) { vlan(c, "bond0.20").IPv6Delegated.SubnetID = 70000 }, "net.ipv6_subnet_id", d+"/subnet_id")
	bad(func(c *Config) { vlan(c, "bond0.10").IPv6Delegated = &IPv6Delegated{From: "wan0", SubnetID: 1} },
		"net.ipv6_subnet_duplicate", vlanPath("bond0.20")+"/ipv6_delegated/subnet_id")
	bad(func(c *Config) { wan(c).IPv6Delegated = &IPv6Delegated{From: "wan0", SubnetID: 2} },
		"net.ipv6_client_delegated", ptr("network", "interfaces", 1)+"/ipv6_client")
	bad(func(c *Config) { vlan(c, "bond0.20").IPv6Client = &IPv6Client{} }, "net.ipv6_client_delegated", vlanPath("bond0.20")+"/ipv6_client")
	bad(func(c *Config) {
		for i := range c.Network.Interfaces {
			if c.Network.Interfaces[i].Name == "dmz0" {
				c.Network.Interfaces[i].IPv6Client = &IPv6Client{}
			}
		}
	}, "net.ipv6_client_vrf", ptr("network", "interfaces", 4)+"/ipv6_client")
}

func TestLLDP(t *testing.T) {
	for _, c := range []struct{ name, code string }{
		{"nope", "lldp.interface"}, {"bond0.10", "lldp.interface_kind"}, {"bond0", "lldp.interface_kind"},
		{"mgmt0", "lldp.interface_mgmt"}, {"eth1", "lldp.duplicate"},
	} {
		cfg := load(t)
		cfg.Network.LLDP = &LLDP{Interfaces: []string{"eth1", c.name}}
		mustHave(t, Validate(cfg), c.code, "/network/lldp/interfaces/1")
	}
	cfg := load(t)
	cfg.Network.LLDP = &LLDP{}
	mustHave(t, Validate(cfg), "lldp.no_interfaces", "/network/lldp/interfaces")
}

func TestSNMP(t *testing.T) {
	good := func() *SNMP {
		return &SNMP{Enabled: true, Location: "Rack 4, Karachi DC", Contact: "noc@example.com",
			Communities: []SNMPCommunity{{Community: "secret://snmp-ro", Sources: []string{"10.10.0.0/24", "2001:db8::5"}}},
			Users:       []SNMPUser{{Name: "librenms", Auth: "sha256", AuthPassword: "secret://snmp-auth", PrivacyPassword: "secret://snmp-priv"}}}
	}
	c := load(t)
	c.System.SNMP = good()
	c.System.API.AllowedCIDRs = []string{"10.10.0.0/24"}
	for _, p := range Validate(c) {
		if strings.HasPrefix(p.Path, "/system/snmp") || p.Severity == SeverityError {
			t.Fatal(p)
		}
	}
	bad := func(edit func(*SNMP), code, path string) {
		t.Helper()
		c := load(t)
		s := good()
		edit(s)
		c.System.SNMP = s
		mustHave(t, Validate(c), code, "/system/snmp"+path)
	}
	bad(func(s *SNMP) { s.Location = `Rack "4"` }, "snmp.text", "/location")
	bad(func(s *SNMP) { s.Contact = "a\nb" }, "snmp.text", "/contact")
	bad(func(s *SNMP) { s.Communities[0].Community = "public" }, "sys.secret_ref", "/communities/0/community")
	bad(func(s *SNMP) { s.Communities[0].Sources = nil }, "snmp.sources", "/communities/0/sources")
	bad(func(s *SNMP) { s.Communities[0].Sources = []string{"everyone"} }, "snmp.source", "/communities/0/sources/0")
	bad(func(s *SNMP) { s.Users[0].Name = "has space" }, "snmp.user", "/users/0/name")
	bad(func(s *SNMP) { s.Users = append(s.Users, s.Users[0]) }, "snmp.user_duplicate", "/users/1/name")
	bad(func(s *SNMP) { s.Users[0].Auth = "md5" }, "snmp.auth", "/users/0/auth")
	bad(func(s *SNMP) { s.Users[0].PrivacyPassword = "plaintext" }, "sys.secret_ref", "/users/0/privacy_password")
	bad(func(s *SNMP) { s.Communities, s.Users = nil, nil }, "snmp.no_access", "")
	c = load(t)
	c.System.SNMP = good()
	c.System.API.AllowedCIDRs = nil
	mustHave(t, Validate(c), "snmp.v3_open", "/system/snmp/users")
}

func TestBGPNeighborPolicy(t *testing.T) {
	c := load(t)
	base := c.Network.Routing.BGP.Neighbors[0]
	n := func(f func(*BGPNeighbor)) BGPNeighbor {
		x := base
		x.Address = fmt.Sprintf("203.0.113.%d", 10+len(c.Network.Routing.BGP.Neighbors))
		f(&x)
		c.Network.Routing.BGP.Neighbors = append(c.Network.Routing.BGP.Neighbors, x)
		return x
	}
	n(func(x *BGPNeighbor) { // 1: ok
		x.Accept = "prefixes"
		x.AcceptPrefixes = []BGPPrefixMatch{{Prefix: "10.0.0.0/8", MaxLength: 24}, {Prefix: "2001:db8::/32", MaxLength: 48}}
		x.LocalPreference, x.Prepend, x.MED = 200, 2, 10
	})
	n(func(x *BGPNeighbor) { x.Accept = "prefixes" })                                                         // 2: no prefixes
	n(func(x *BGPNeighbor) { x.Accept = "all"; x.AcceptPrefixes = []BGPPrefixMatch{{Prefix: "10.0.0.0/8"}} }) // 3: list without mode
	n(func(x *BGPNeighbor) {                                                                                  // 4: bad prefix, bad length
		x.Accept = "prefixes"
		x.AcceptPrefixes = []BGPPrefixMatch{{Prefix: "10.0.0.0"}, {Prefix: "10.0.0.0/16", MaxLength: 8}, {Prefix: "10.0.0.0/16", MaxLength: 33}}
	})
	n(func(x *BGPNeighbor) { x.Prepend = 11 })    // 5
	n(func(x *BGPNeighbor) { x.Accept = "some" }) // 6
	ps := Validate(c)
	mustHave(t, ps, "rt.bgp_accept", "/network/routing/bgp/neighbors/2/accept_prefixes")
	mustHave(t, ps, "rt.bgp_accept", "/network/routing/bgp/neighbors/3/accept_prefixes")
	mustHave(t, ps, "rt.bgp_prefix", "/network/routing/bgp/neighbors/4/accept_prefixes/0/prefix")
	mustHave(t, ps, "rt.bgp_prefix_len", "/network/routing/bgp/neighbors/4/accept_prefixes/1/max_length")
	mustHave(t, ps, "rt.bgp_prefix_len", "/network/routing/bgp/neighbors/4/accept_prefixes/2/max_length")
	mustHave(t, ps, "rt.bgp_prepend", "/network/routing/bgp/neighbors/5/prepend")
	mustHave(t, ps, "rt.bgp_accept", "/network/routing/bgp/neighbors/6/accept")
	for _, p := range ps {
		if strings.HasPrefix(p.Path, "/network/routing/bgp/neighbors/1/") || strings.HasPrefix(p.Path, "/network/routing/bgp/neighbors/0/") {
			t.Errorf("unexpected problem on a valid neighbor: %s", p)
		}
	}
}

// ADR-0085: the update server is HTTPS, or HTTP to a private address.
func TestUpdateServer(t *testing.T) {
	for _, ok := range []string{"https://updates.example.com/gencore", "http://10.0.0.5/mirror", "http://[fd00::5]/"} {
		c := load(t)
		c.System.Updates = &UpdateServer{Server: ok, Channel: "beta"}
		for _, p := range Validate(c) {
			if strings.HasPrefix(p.Path, "/system/updates") {
				t.Fatalf("%s: %v", ok, p)
			}
		}
	}
	for _, bad := range []string{"http://updates.example.com/", "ftp://10.0.0.5/", "https://user:pw@example.com/", "https://example.com/?x=1", "updates.example.com"} {
		c := load(t)
		c.System.Updates = &UpdateServer{Server: bad}
		mustHave(t, Validate(c), "sys.update_server", "/system/updates/server")
	}
	c := load(t)
	c.System.Updates = &UpdateServer{Channel: "nightly"}
	mustHave(t, Validate(c), "sys.update_channel", "/system/updates/channel")
}

func TestFeedObjectsValidate(t *testing.T) {
	c := load(t)
	if c.Policy == nil {
		t.Skip("example has no policy")
	}
	c.Security.Feeds = append(c.Security.Feeds,
		Feed{Name: "feodo", Type: "ip", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
		Feed{Name: "bad name", Type: "ip", URL: "https://example.com/x"},
		Feed{Name: "sites", Type: "domain", URL: "https://example.com/d"},
		Feed{Name: "urls", Type: "url", URL: "https://example.com/u"},
		Feed{Name: "Bad.Domain", Type: "domain"})
	c.Policy.AddressObjects = append(c.Policy.AddressObjects,
		policy.AddressObject{Name: "c2", Type: policy.AddressFeed, Values: []string{"feodo"}},
		policy.AddressObject{Name: "missing", Type: policy.AddressFeed, Values: []string{"nope"}},
		policy.AddressObject{Name: "wrongtype", Type: policy.AddressFeed, Values: []string{"sites"}})
	probs := Validate(c)
	n := len(c.Security.Feeds)
	mustHave(t, probs, "sec.feed_name", fmt.Sprintf("/security/feeds/%d/name", n-4))
	mustHave(t, probs, "sec.feed_unused", fmt.Sprintf("/security/feeds/%d/type", n-2))
	mustHave(t, probs, "sec.feed_name", fmt.Sprintf("/security/feeds/%d/name", n-1))
	m := len(c.Policy.AddressObjects)
	mustHave(t, probs, "sec.feed_unknown", fmt.Sprintf("/policy/address_objects/%d/values/0", m-2))
	mustHave(t, probs, "sec.feed_not_ip", fmt.Sprintf("/policy/address_objects/%d/values/0", m-1))
	for _, p := range probs {
		if p.Path == fmt.Sprintf("/policy/address_objects/%d/values/0", m-3) || p.Path == fmt.Sprintf("/security/feeds/%d/type", n-3) {
			t.Fatalf("valid feed or feed object reported: %v", p)
		}
	}
}

// TestDomainFeedCategories (ADR-0148): an app object's feed-<name> category needs an enabled
// domain feed of that name.
func TestDomainFeedCategories(t *testing.T) {
	c := load(t)
	if c.Policy == nil {
		t.Skip("example has no policy")
	}
	c.Security.Feeds = append(c.Security.Feeds,
		Feed{Name: "malware", Type: "domain", URL: "https://example.com/d"},
		Feed{Name: "off", Type: "domain", URL: "https://example.com/o", Disabled: true},
		Feed{Name: "addrs", Type: "ip", URL: "https://example.com/i"})
	c.Policy.AppObjects = append(c.Policy.AppObjects,
		policy.AppObject{Name: "threats", WebCategories: []string{"feed-malware", "feed-off", "feed-addrs", "feed-nope", "gambling"}})
	probs := Validate(c)
	k := len(c.Policy.AppObjects) - 1
	for j, bad := range []bool{false, true, true, true, false} {
		path := fmt.Sprintf("/policy/app_objects/%d/web_categories/%d", k, j)
		found := false
		for _, p := range probs {
			found = found || (p.Code == "sec.feed_unknown" && p.Path == path)
		}
		if found != bad {
			t.Errorf("%s: reported %v, want %v", path, found, bad)
		}
	}
}

func TestIPSBypassValidation(t *testing.T) {
	c := load(t)
	c.Security.IPSProfiles[0].BypassAfterMB = MaxBypassMB + 1
	c.Security.IPSProfiles[1].BypassApps = []string{"YouTube", "TLS.Netflix", "cat:Streaming", "web:gambling", "a,b"}
	ps := Validate(c)
	mustHave(t, ps, "sec.bypass_mb", "/security/ips_profiles/0/bypass_after_mb")
	mustHave(t, ps, "sec.bypass_app", "/security/ips_profiles/1/bypass_apps/3")
	mustHave(t, ps, "sec.bypass_app", "/security/ips_profiles/1/bypass_apps/4")
	for _, p := range ps {
		if p.Code == "sec.bypass_app" && (p.Path == "/security/ips_profiles/1/bypass_apps/0" || p.Path == "/security/ips_profiles/1/bypass_apps/1" ||
			p.Path == "/security/ips_profiles/1/bypass_apps/2") {
			t.Errorf("valid name refused: %+v", p)
		}
	}
}

func TestCustomRulesValidate(t *testing.T) {
	c := load(t)
	c.Security.CustomRules = "# local rules\n" +
		`alert tcp any any -> any 4444 (msg:"ok"; sid:1000001; rev:1;)` + "\n" +
		`alert tcp any any -> any 4445 (msg:"dup"; sid:1000001; rev:1;)` + "\n" +
		`log tcp any any -> any any (msg:"no action"; sid:1000003;)` + "\n" +
		`alert tcp any any -> any any (msg:"no sid";)` + "\n" +
		`alert tcp any any -> any any (msg:"split";` + "\n" +
		`alert tcp any any -> any any (msg:"feed range"; sid:2000001;)` + "\n"
	ps := Validate(c)
	var errs, warns []string
	for _, p := range ps {
		if p.Path != "/security/custom_rules" {
			continue
		}
		if p.Severity == SeverityError {
			errs = append(errs, p.Message)
		} else {
			warns = append(warns, p.Message)
		}
	}
	want := []string{"line 3: sid 1000001 is already used on line 2", "line 4: a rule starts with", "line 5: a rule needs sid", "line 6: a rule ends with"}
	if len(errs) != len(want) {
		t.Fatalf("errors %q", errs)
	}
	for i, w := range want {
		if !strings.Contains(errs[i], w) {
			t.Fatalf("error %d %q, want %q", i, errs[i], w)
		}
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "line 7: sid 2000001 is outside") {
		t.Fatalf("warnings %q", warns)
	}
	c.Security.CustomRules = strings.Repeat("#", MaxCustomRulesBytes+1)
	mustHave(t, Validate(c), "sec.custom_rules_size", "/security/custom_rules")
	// A rule feed from the update repository names a target.
	c.Security.CustomRules = ""
	c.Security.Feeds = append(c.Security.Feeds, Feed{Name: "et open", Type: "suricata-rules"})
	mustHave(t, Validate(c), "sec.feed_name", fmt.Sprintf("/security/feeds/%d/name", len(c.Security.Feeds)-1))
}

func TestL2GuardValidation(t *testing.T) {
	c := load(t)
	c.Security.L2Guard = L2Guard{StormPPS: 50, Protected: []string{"192.168.1.10", "2001:db8::1", "10.0.0.0/8"}}
	ps := Validate(c)
	mustHave(t, ps, "sec.l2_storm", "/security/l2_guard/storm_pps")
	mustHave(t, ps, "sec.l2_protected", "/security/l2_guard/protected/2")
	for _, p := range ps {
		if p.Code == "sec.l2_protected" && p.Path != "/security/l2_guard/protected/2" {
			t.Errorf("valid address refused: %+v", p)
		}
	}
	c.Security.L2Guard = L2Guard{StormPPS: 2000, MACMoves: 20, Protected: []string{"192.168.1.10"}}
	for _, p := range Validate(c) {
		if strings.HasPrefix(p.Code, "sec.l2") {
			t.Errorf("valid settings refused: %+v", p)
		}
	}
}

func TestSuppressionValidation(t *testing.T) {
	c := load(t)
	c.Security.Suppressions = []Suppression{
		{SID: 2013028, Track: "by_src", IPs: []string{"10.0.0.5", "10.1.0.0/16"}, Note: "scanner"},
		{SID: 0},
		{SID: 1, Track: "by_src"},
		{SID: 2, IPs: []string{"10.0.0.1"}},
		{SID: 3, Track: "by_host", IPs: []string{"10.0.0.1"}},
		{SID: 4, Track: "by_dst", IPs: []string{"nope"}},
		{SID: 5, Note: "two\nlines"},
	}
	ps := Validate(c)
	mustHave(t, ps, "sec.suppress_sid", "/security/suppressions/1/sid")
	mustHave(t, ps, "sec.suppress_ips", "/security/suppressions/2/ips")
	mustHave(t, ps, "sec.suppress_ips", "/security/suppressions/3/ips")
	mustHave(t, ps, "sec.suppress_track", "/security/suppressions/4/track")
	mustHave(t, ps, "sec.suppress_ip", "/security/suppressions/5/ips/0")
	mustHave(t, ps, "sec.suppress_note", "/security/suppressions/6/note")
	for _, p := range ps {
		if strings.HasPrefix(p.Path, "/security/suppressions/0") {
			t.Errorf("valid suppression refused: %+v", p)
		}
	}
}

func TestZeekValidation(t *testing.T) {
	c := load(t)
	c.Security.Zeek = Zeek{Enabled: true}
	if ps := Validate(c); ps.HasErrors() {
		t.Fatalf("zeek with every zone refused: %v", ps)
	}
	zone := c.Policy.Zones[0].Name
	c.Security.Zeek.Zones = []string{zone, "nowhere", zone}
	ps := Validate(c)
	mustHave(t, ps, "sec.zeek_zone", "/security/zeek/zones/1")
	mustHave(t, ps, "sec.zeek_zone_duplicate", "/security/zeek/zones/2")
	for _, p := range ps {
		if strings.HasPrefix(p.Path, "/security/zeek/zones/0") {
			t.Errorf("defined zone refused: %+v", p)
		}
	}
}

// identity.ldap (ADR-0152): TLS only, a secret bind password, DNs and filters checked; with it
// a consumer may name groups that are not in identity.groups (LDAP groups).
func TestLDAP(t *testing.T) {
	c := load(t)
	c.Identity = &Identity{Groups: []NetworkGroup{{Name: "staff"}}, AccessControl: &AccessControl{Zones: []string{c.Policy.Zones[0].Name}, Mode: "portal",
		Portal: &CaptivePortal{DirectoryGroups: []string{"staff"}}}}
	c.Identity.LDAP = &LDAP{Servers: []string{"ldaps://dc1.corp.example", "ldap://dc2.corp.example:389"}, StartTLS: false,
		CA: "not pem", BindDN: "svc-fw", BindPassword: "hunter2", BaseDN: "DC=corp,DC=example",
		UserAttribute: "bad attr", UserFilter: "objectClass=user", Refresh: Duration(10 * time.Second)}
	ps := Validate(c)
	mustHave(t, ps, "identity.ldap_plain", "/identity/ldap/servers/1")
	mustHave(t, ps, "identity.ldap_ca", "/identity/ldap/ca")
	mustHave(t, ps, "identity.ldap_dn", "/identity/ldap/bind_dn")
	mustHave(t, ps, "sys.secret_ref", "/identity/ldap/bind_password")
	mustHave(t, ps, "identity.ldap_attribute", "/identity/ldap/user_attribute")
	mustHave(t, ps, "identity.ldap_filter", "/identity/ldap/user_filter")
	mustHave(t, ps, "identity.ldap_refresh", "/identity/ldap/refresh")
	c.Identity.LDAP = &LDAP{Servers: []string{"ldap://dc2.corp.example"}, StartTLS: true, BindDN: "CN=svc-fw,DC=corp,DC=example",
		BindPassword: "secret://ldap-bind", BaseDN: "DC=corp,DC=example"}
	c.Identity.AccessControl.Portal.DirectoryGroups = []string{"Finance"}
	for _, p := range Validate(c) {
		if strings.HasPrefix(p.Path, "/identity") && p.Severity == SeverityError {
			t.Errorf("valid LDAP refused: %+v", p)
		}
	}
	c.Identity.LDAP = nil
	mustHave(t, Validate(c), "access.group", "/identity/access_control/portal/directory_groups/0")
}

func TestReportCategories(t *testing.T) {
	c := load(t)
	c.Security.URLCategories.Report = []string{"social_networks", "Bad Name", "social_networks", "feed-nope"}
	ps := Validate(c)
	mustHave(t, ps, "sec.urlcat_report", "/security/url_categories/report/1")
	mustHave(t, ps, "sec.duplicate", "/security/url_categories/report/2")
	mustHave(t, ps, "sec.feed_unknown", "/security/url_categories/report/3")
	var many []string
	for i := range 65 {
		many = append(many, fmt.Sprintf("cat%d", i))
	}
	c.Security.URLCategories.Report = many
	mustHave(t, Validate(c), "sec.urlcat_report_max", "/security/url_categories/report")
	c.Security.URLCategories.Report = []string{"social_networks", "games"}
	for _, p := range Validate(c) {
		if strings.HasPrefix(p.Path, "/security/url_categories") {
			t.Errorf("valid report categories refused: %+v", p)
		}
	}
}

func TestTLSInspectionValidation(t *testing.T) {
	c := load(t)
	c.Security.TLSInspection = TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24", "10.0.2.7"},
		ExcludeClients: []string{"10.0.1.9"}, BypassDomains: []string{"nhs.uk", "Gov.UK."}, BypassCategories: []string{"bank", "financial"}}
	for _, p := range Validate(c) {
		if strings.HasPrefix(p.Code, "sec.tls_") {
			t.Fatalf("valid settings refused: %+v", p)
		}
	}
	c.Security.TLSInspection = TLSInspection{Enabled: true, Sources: []string{"nope"}, BypassDomains: []string{"not a domain"}, BypassCategories: []string{"a,b"}}
	ps := Validate(c)
	mustHave(t, ps, "sec.tls_notice", "/security/tls_inspection/notice_accepted")
	mustHave(t, ps, "sec.tls_address", "/security/tls_inspection/sources/0")
	mustHave(t, ps, "sec.tls_domain", "/security/tls_inspection/bypass_domains/0")
	mustHave(t, ps, "sec.tls_category", "/security/tls_inspection/bypass_categories/0")
	// IPv6 sources are inspected (ADR-0181 addendum 2026-12-31); IPv4-mapped ones are refused.
	c.Security.TLSInspection = TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24", "2001:db8:1::/64"},
		ExcludeClients: []string{"2001:db8:1::9"}}
	for _, p := range Validate(c) {
		if strings.HasPrefix(p.Code, "sec.tls_") {
			t.Fatalf("IPv6 source refused: %+v", p)
		}
	}
	c.Security.TLSInspection.Sources = []string{"::ffff:10.0.1.0/120"}
	mustHave(t, Validate(c), "sec.tls_address", "/security/tls_inspection/sources/0")
	c.Security.TLSInspection = TLSInspection{Enabled: true, NoticeAccepted: true}
	c.Security.DPI.Disabled = true
	ps = Validate(c)
	mustHave(t, ps, "sec.tls_sources", "/security/tls_inspection/sources")
	mustHave(t, ps, "sec.tls_no_dpi", "/security/tls_inspection")
}
