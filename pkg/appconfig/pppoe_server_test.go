package appconfig

import (
	"net/netip"
	"strings"
	"testing"
)

func pppoeServerConfig(t *testing.T) *Config {
	t.Helper()
	c := load(t)
	c.Identity = &Identity{
		Groups: []NetworkGroup{{Name: "subscribers"}},
		Users: []NetworkUser{
			{Name: "alice", Password: "secret://nu-alice", Groups: []string{"subscribers"}},
			{Name: "bob", Password: "secret://nu-bob", Groups: []string{"subscribers"}, PPPoEProfile: "business", PPPoEAddress: "100.65.0.10"},
		},
	}
	c.Network.PPPoEServer = &PPPoEServer{Name: "subs", Interfaces: []string{"bond0.10", "bond0.20"}, Address: "100.64.255.1",
		DirectoryGroups: []string{"subscribers"}, DefaultProfile: "home",
		Profiles: []PPPoEProfile{
			{Name: "home", Pool: "100.64.0.0/20", DownloadKbps: 20000, UploadKbps: 5000},
			{Name: "business", Pool: "100.65.0.0/24", DNS: []string{"9.9.9.9"}},
		}}
	return c
}

func TestPPPoEServerValid(t *testing.T) {
	c := pppoeServerConfig(t)
	for _, p := range Validate(c) {
		if p.Severity == SeverityError && (strings.HasPrefix(p.Path, "/network/pppoe_server") || strings.Contains(p.Code, "pppoe")) {
			t.Errorf("valid server refused: %+v", p)
		}
	}
	s := c.Network.PPPoEServer
	if got := s.AuthMethods(); len(got) != 2 || got[0] != PPPoEAuthCHAP {
		t.Errorf("default auth %v", got)
	}
	if p, _ := s.Profile(c.Identity.Users[0]); p.Name != "home" {
		t.Errorf("alice's profile %s", p.Name)
	}
	if p, _ := s.Profile(c.Identity.Users[1]); p.Name != "business" {
		t.Errorf("bob's profile %s", p.Name)
	}
}

func TestPPPoEServerValidation(t *testing.T) {
	c := pppoeServerConfig(t)
	s := c.Network.PPPoEServer
	s.Name = "1bad"
	s.Address = "100.64.0.1" // inside the home pool
	s.Interfaces = []string{"bond0.10", "eth1", "mgmt0", "nope", "bond0.10"}
	s.Auth = []string{"chap", "eap"}
	s.DirectoryGroups = []string{"nobody"}
	s.Profiles = append(s.Profiles, PPPoEProfile{Name: "home", Pool: "100.64.8.0/24"}, PPPoEProfile{Name: "wide", Pool: "10.0.0.0/8"},
		PPPoEProfile{Name: "lan", Pool: "10.20.10.0/24"})
	s.DefaultProfile = "none"
	c.Identity.Users[0].PPPoEProfile = "gold"
	c.Identity.Users[1].PPPoEAddress = "100.65.0.255" // broadcast of the business pool
	c.Identity.Users = append(c.Identity.Users, NetworkUser{Name: "carol", Password: "secret://nu-carol", PPPoEProfile: "business", PPPoEAddress: "100.65.0.255"})
	ps := Validate(c)
	mustHave(t, ps, "net.pppoe_name", "/network/pppoe_server/name")
	mustHave(t, ps, "net.pppoe_pool", "/network/pppoe_server/profiles/0/pool")
	mustHave(t, ps, "net.pppoe_server_if", "/network/pppoe_server/interfaces/1") // a bond member
	mustHave(t, ps, "net.pppoe_server_if", "/network/pppoe_server/interfaces/2") // management
	mustHave(t, ps, "net.pppoe_server_if", "/network/pppoe_server/interfaces/3")
	mustHave(t, ps, "net.pppoe_server_if", "/network/pppoe_server/interfaces/4")
	mustHave(t, ps, "net.pppoe_auth", "/network/pppoe_server/auth/1")
	mustHave(t, ps, "identity.consumer_group", "/network/pppoe_server/directory_groups/0")
	mustHave(t, ps, "net.pppoe_profile_duplicate", "/network/pppoe_server/profiles/2/name")
	mustHave(t, ps, "net.pppoe_pool", "/network/pppoe_server/profiles/3/pool") // a /8
	mustHave(t, ps, "net.pppoe_pool_overlap", "/network/pppoe_server/profiles/4/pool")
	mustHave(t, ps, "net.pppoe_default_profile", "/network/pppoe_server/default_profile")
	mustHave(t, ps, "identity.user_pppoe_profile", "/identity/users/0/pppoe_profile")
	mustHave(t, ps, "identity.user_pppoe_address", "/identity/users/1/pppoe_address")
	mustHave(t, ps, "identity.user_pppoe_address", "/identity/users/2/pppoe_address")

	c = pppoeServerConfig(t)
	c.Network.PPPoEServer = nil
	mustHave(t, Validate(c), "identity.user_no_pppoe_server", "/identity/users/1/pppoe_profile")
}

func TestPoolUsable(t *testing.T) {
	pool := netip.MustParsePrefix("100.64.0.0/22")
	for a, want := range map[string]bool{"100.64.0.0": false, "100.64.0.1": true, "100.64.3.254": true, "100.64.3.255": false, "100.64.4.0": false} {
		if got := PoolUsable(pool, netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
}

func TestPPPoEServerQuotaAndNotice(t *testing.T) {
	c := pppoeServerConfig(t)
	s := c.Network.PPPoEServer
	s.NoticeAddress = "100.64.255.2"
	s.NoticeMessage = "Call 555-0100 to renew.\nThank you."
	s.AccountingServers = []AccountingServer{{Address: "192.0.2.10", Secret: "secret://acct"}}
	s.Profiles[0].Quota = &PPPoEQuota{MonthlyMB: 50000, DailyMinutes: 600}
	s.Profiles[0].OverQuotaProfile = s.Profiles[1].Name
	if ps := Validate(c); ps.HasErrors() {
		t.Fatal(ps)
	}

	s.NoticeAddress = s.Address
	s.NoticeMessage = "bad\x01"
	s.InterimMinutes = 90
	s.AccountingServers = append(s.AccountingServers, AccountingServer{Address: "nope", Port: 70000, Secret: "plain"}, AccountingServer{Address: "192.0.2.11", Secret: "secret://b"})
	s.Profiles[1].OverQuotaProfile = s.Profiles[1].Name
	s.Profiles[0].OverQuotaProfile = "gold"
	ps := Validate(c)
	mustHave(t, ps, "net.pppoe_notice", "/network/pppoe_server/notice_address")
	mustHave(t, ps, "net.pppoe_notice", "/network/pppoe_server/notice_message")
	mustHave(t, ps, "net.pppoe_interim", "/network/pppoe_server/interim_minutes")
	mustHave(t, ps, "net.pppoe_acct_server", "/network/pppoe_server/accounting_servers/1/address")
	mustHave(t, ps, "net.pppoe_acct_server", "/network/pppoe_server/accounting_servers/1/port")
	mustHave(t, ps, "net.pppoe_acct_server", "/network/pppoe_server/accounting_servers/1/secret")
	mustHave(t, ps, "net.pppoe_acct_server", "/network/pppoe_server/accounting_servers")
	mustHave(t, ps, "net.pppoe_over_quota", "/network/pppoe_server/profiles/0/over_quota_profile")
	mustHave(t, ps, "net.pppoe_over_quota", "/network/pppoe_server/profiles/1/over_quota_profile")

	c = pppoeServerConfig(t)
	c.Network.PPPoEServer.NoticeAddress = "100.64.0.9" // inside the home pool
	mustHave(t, Validate(c), "net.pppoe_pool", "/network/pppoe_server/profiles/0/pool")
}

func TestPPPoEServerDNSUnserved(t *testing.T) {
	c := pppoeServerConfig(t)
	warned := func() []string {
		var out []string
		for _, p := range Validate(c) {
			if p.Code == "net.pppoe_dns_unserved" {
				out = append(out, p.Path)
			}
		}
		return out
	}
	// home has no DNS of its own: its users ask the server address. business names 9.9.9.9.
	if w := warned(); len(w) != 1 || w[0] != "/network/pppoe_server/profiles/0/dns" {
		t.Fatalf("warnings %v", w)
	}
	if c.Network.DNS.Resolver == nil {
		c.Network.DNS.Resolver = &Resolver{}
	}
	c.Network.DNS.Resolver.ListenInterfaces = append(c.Network.DNS.Resolver.ListenInterfaces, "subs")
	if w := warned(); len(w) != 0 {
		t.Fatalf("resolver on subs, still warned %v", w)
	}
}
