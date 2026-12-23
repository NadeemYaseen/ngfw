package appconfig

import (
	"testing"
	"time"
)

func TestDirectoryAdmission(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	c := &Config{Identity: &Identity{
		Groups: []NetworkGroup{{Name: "staff"}, {Name: "guests"}},
		Users: []NetworkUser{
			{Name: "alice", Password: "secret://netuser-alice", Groups: []string{"Staff"}},
			{Name: "bob", Password: "secret://netuser-bob", Groups: []string{"staff"}, Services: []string{ServicePPPoE}},
			{Name: "carol", Password: "secret://netuser-carol", Groups: []string{"guests"}, Expires: "2026-12-23T11:59:59Z"},
			{Name: "dave", Password: "secret://netuser-dave", Groups: []string{"staff"}, Disabled: true},
			{Name: "erin", Password: "secret://netuser-erin", Groups: []string{"guests"}, Expires: "2026-12-24T00:00:00Z"},
		},
	}}
	names := func(us []NetworkUser) (out []string) {
		for _, u := range us {
			out = append(out, u.Name)
		}
		return out
	}
	if got := names(c.DirectoryUsers(ServiceVPN, []string{"staff"}, now)); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("vpn staff = %v (bob is pppoe only, dave disabled)", got)
	}
	if got := names(c.DirectoryUsers(ServiceVPN, []string{"*"}, now)); len(got) != 2 || got[1] != "erin" {
		t.Fatalf("vpn * = %v (carol expired)", got)
	}
	if got := c.DirectoryUsers(ServiceVPN, nil, now); got != nil {
		t.Fatalf("no groups admits %v", got)
	}
}

func TestDirectoryValidation(t *testing.T) {
	c := load(t)
	c.Identity = &Identity{
		Groups: []NetworkGroup{{Name: "staff"}, {Name: "STAFF"}, {Name: "bad name"}},
		Users: []NetworkUser{
			{Name: "alice", Password: "secret://netuser-alice", Groups: []string{"staff"}},
			{Name: "Alice", Password: "plain", Groups: []string{"nobody"}, Services: []string{"ftp"}, Expires: "tomorrow"},
		},
	}
	ps := Validate(c)
	mustHave(t, ps, "identity.group_duplicate", "/identity/groups/1/name")
	mustHave(t, ps, "identity.group_name", "/identity/groups/2/name")
	mustHave(t, ps, "identity.user_duplicate", "/identity/users/1/name")
	mustHave(t, ps, "sys.secret_ref", "/identity/users/1/password")
	mustHave(t, ps, "identity.user_group", "/identity/users/1/groups/0")
	mustHave(t, ps, "identity.user_service", "/identity/users/1/services/0")
	mustHave(t, ps, "identity.user_expires", "/identity/users/1/expires")
	for _, p := range ps {
		if len(p.Path) >= 17 && p.Path[:17] == "/identity/users/0" {
			t.Errorf("valid user refused: %+v", p)
		}
	}
}

func TestRemoteAccessDirectoryGroups(t *testing.T) {
	c := load(t)
	c.Identity = &Identity{Groups: []NetworkGroup{{Name: "staff"}},
		Users: []NetworkUser{{Name: "alice", Password: "secret://netuser-alice", Groups: []string{"staff"}}}}
	c.VPN.IPsecRemoteAccess = &IPsecRemoteAccess{Interface: "ipsec9", ServerName: "vpn.example.com", Pool: "10.97.0.0/24",
		DirectoryGroups: []string{"staff", "*", "ghosts"},
		Users:           []VPNUser{{Name: "ALICE", Password: "secret://ra-alice"}}}
	ps := Validate(c)
	mustHave(t, ps, "identity.consumer_group", "/vpn/ipsec_remote_access/directory_groups/2")
	mustHave(t, ps, "vpn.ra_user_directory", "/vpn/ipsec_remote_access/users/0/name")
	for _, p := range ps {
		if p.Code == "vpn.ra_no_users" || p.Path == "/vpn/ipsec_remote_access/directory_groups/0" || p.Path == "/vpn/ipsec_remote_access/directory_groups/1" {
			t.Errorf("unexpected: %+v", p)
		}
	}
	// Directory groups alone are enough.
	c.VPN.IPsecRemoteAccess.Users = nil
	for _, p := range Validate(c) {
		if p.Code == "vpn.ra_no_users" {
			t.Errorf("refused without own users: %+v", p)
		}
	}
}
