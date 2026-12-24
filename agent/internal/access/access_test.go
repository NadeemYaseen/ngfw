package access

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

var (
	laptop = "02:00:00:00:00:01"
	phone  = "02:00:00:00:00:02"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access", "state.json")
	clk := &clock{time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	s, err := Open(path, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	changes := 0
	s.OnChange(func() { changes++ })
	at := map[string][]netip.Addr{laptop: {netip.MustParseAddr("10.0.2.50")}, phone: {netip.MustParseAddr("10.0.2.60")}}
	lookup := func(m string) []netip.Addr { return at[m] }
	if _, err := s.Approve("02-00-00-00-00-01", "Ali's laptop", "admin", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve("ff:ff:ff:ff:ff:ff", "", "admin", time.Time{}); err != ErrBadMAC {
		t.Fatalf("broadcast MAC: %v", err)
	}
	if _, err := s.Login(phone, netip.MustParseAddr("10.0.2.60"), "sara", MethodDirectory, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(s.Authorized(lookup)); got != "[10.0.2.50 10.0.2.60]" || changes != 2 {
		t.Fatalf("authorized %s, changes %d", got, changes)
	}
	// The phone moves to a new lease: its session follows, the old address is not kept.
	at[phone] = []netip.Addr{netip.MustParseAddr("10.0.2.61")}
	if got := fmt.Sprint(s.Authorized(lookup)); got != "[10.0.2.50 10.0.2.61]" {
		t.Fatalf("after the move: %s", got)
	}
	if got := s.Logins(lookup); got[netip.MustParseAddr("10.0.2.61")] != "sara" || len(got) != 1 {
		t.Fatalf("logins %v", got)
	}
	// Reopened from the file: the same state.
	s2, err := Open(path, clk.now)
	if err != nil || len(s2.Approvals()) != 1 || len(s2.Sessions()) != 1 || s2.Approvals()[0].Name != "Ali's laptop" {
		t.Fatalf("reopened: %+v %+v %v", s2.Approvals(), s2.Sessions(), err)
	}
	if !slices.Equal(s2.MACs(), []string{laptop, phone}) {
		t.Fatalf("MACs %v", s2.MACs())
	}
	// A session expires after its length.
	clk.t = clk.t.Add(time.Hour)
	if !s.Expire() || len(s.Sessions()) != 0 || fmt.Sprint(s.Authorized(lookup)) != "[10.0.2.50]" {
		t.Fatalf("expiry: %v %v", s.Sessions(), s.Authorized(lookup))
	}
	if err := s.Revoke(laptop); err != nil || len(s.Authorized(lookup)) != 0 {
		t.Fatalf("revoke: %v %v", err, s.Authorized(lookup))
	}
	if err := s.Revoke(laptop); err != ErrNotFound {
		t.Fatalf("second revoke: %v", err)
	}
	// A client behind a router (no MAC): the session holds its address only.
	x, _ := s.Login("", netip.MustParseAddr("10.9.0.5"), "omar", MethodRADIUS, time.Hour)
	if got := fmt.Sprint(s.Authorized(lookup)); got != "[10.9.0.5]" || s.Lookup("", netip.MustParseAddr("10.9.0.5")).Session == nil {
		t.Fatalf("no MAC: %s", got)
	}
	if err := s.Logout(x.ID); err != nil || len(s.Authorized(lookup)) != 0 {
		t.Fatalf("logout: %v", err)
	}
}

func portalConfig() *appconfig.Config {
	cfg := &appconfig.Config{}
	cfg.Policy = &policy.Policy{AddressObjects: []policy.AddressObject{{Name: "printer", Type: policy.AddressMAC, Values: []string{"02:00:00:00:00:09"}}}}
	cfg.Identity = &appconfig.Identity{
		Users: []appconfig.NetworkUser{
			{Name: "Sara", Password: "secret://user/sara", Groups: []string{"staff"}, Services: []string{appconfig.ServicePortal}},
			{Name: "vpnonly", Password: "secret://user/vpn", Groups: []string{"staff"}, Services: []string{appconfig.ServiceVPN}},
		},
		Groups: []appconfig.NetworkGroup{{Name: "staff"}},
		AccessControl: &appconfig.AccessControl{Zones: []string{"guest"}, Exempt: []string{"printer"},
			Portal: &appconfig.CaptivePortal{Title: "Guest Wi-Fi", Terms: "Be nice.", DirectoryGroups: []string{"staff"}, SessionMinutes: 60}},
	}
	return cfg
}

func TestServiceLogin(t *testing.T) {
	clk := &clock{time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	st, _ := Open(filepath.Join(t.TempDir(), "state.json"), clk.now)
	cfg := portalConfig()
	var audits []string
	svc := NewService(Options{Store: st, Now: clk.now,
		Config: func() *appconfig.Config { return cfg },
		MACOf: func(a netip.Addr) string {
			if a == netip.MustParseAddr("10.0.2.50") {
				return laptop
			}
			return ""
		},
		Secret: func(ref string) (string, error) {
			return map[string]string{"secret://user/sara": "pw-sara", "secret://user/vpn": "pw-vpn"}[ref], nil
		},
		Audit: func(action, user, client string, ok bool, detail string) {
			audits = append(audits, fmt.Sprintf("%s %s %s %v", action, user, client, ok))
		},
	})
	ctx := context.Background()
	r := svc.Handle(ctx, Request{Op: "status", Client: "10.0.2.50"})
	if r.State != StateRestricted || r.MAC != laptop || !r.Login || r.Title != "Guest Wi-Fi" || r.Terms != "Be nice." {
		t.Fatalf("status: %+v", r)
	}
	if r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.50", User: "sara", Password: "pw-sara"}); r.Error != "terms" {
		t.Fatalf("terms not accepted: %+v", r)
	}
	if r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.50", User: "vpnonly", Password: "pw-vpn", Accept: true}); r.Error != "credentials" {
		t.Fatalf("a user without the portal service: %+v", r)
	}
	r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.50", User: "sara", Password: "pw-sara", Accept: true})
	if r.Error != "" || r.State != StateAuthorized || r.User != "Sara" || !r.Expires.Equal(clk.t.Add(time.Hour)) {
		t.Fatalf("login: %+v", r)
	}
	if s := st.Sessions(); len(s) != 1 || s[0].MAC != laptop || s[0].Method != MethodDirectory {
		t.Fatalf("session: %+v", s)
	}
	// The user is disabled: the session ends at the next maintenance pass.
	cfg.Identity.Users[0].Disabled = true
	svc.Maintain()
	if len(st.Sessions()) != 0 {
		t.Fatal("a disabled user's session survived")
	}
	if r = svc.Handle(ctx, Request{Op: "logout", Client: "10.0.2.50"}); r.State != StateRestricted {
		t.Fatalf("after: %+v", r)
	}
	// Five wrong passwords from an address: the sixth try is refused without a check.
	cfg.Identity.Users[0].Disabled = false
	for i := 0; i < FailuresPerAddress; i++ {
		if r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.70", User: "sara", Password: "guess", Accept: true}); r.Error != "credentials" {
			t.Fatalf("try %d: %+v", i, r)
		}
	}
	if r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.70", User: "sara", Password: "pw-sara", Accept: true}); r.Error != "rate_limited" {
		t.Fatalf("rate limit: %+v", r)
	}
	clk.t = clk.t.Add(time.Minute)
	if r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.70", User: "sara", Password: "pw-sara", Accept: true}); r.Error != "" || r.State != StateAuthorized {
		t.Fatalf("after a minute: %+v", r)
	}
	if !slices.Contains(audits, "portal.login Sara 10.0.2.50 true") || !slices.Contains(audits, "portal.login sara 10.0.2.70 false") {
		t.Fatalf("audit %v", audits)
	}
	// Approval mode: an approved device is authorized without a login.
	cfg.Identity.AccessControl.Mode = appconfig.AccessApproval
	if _, err := st.Approve(phone, "", "admin", time.Time{}); err != nil {
		t.Fatal(err)
	}
	svc.o.MACOf = func(netip.Addr) string { return phone }
	if r = svc.Handle(ctx, Request{Op: "status", Client: "10.0.2.61"}); r.State != StateAuthorized || !r.Approved || r.Login {
		t.Fatalf("approved: %+v", r)
	}
	if r = svc.Handle(ctx, Request{Op: "login", Client: "10.0.2.61", User: "sara", Password: "pw-sara", Accept: true}); r.Error != "bad_request" {
		t.Fatalf("login in approval mode: %+v", r)
	}
	// Without access control every client is off.
	cfg.Identity.AccessControl = nil
	if r = svc.Handle(ctx, Request{Op: "status", Client: "10.0.2.61"}); r.State != StateOff {
		t.Fatalf("off: %+v", r)
	}
}

func TestServiceDevicesAndSocket(t *testing.T) {
	st, _ := Open(filepath.Join(t.TempDir(), "state.json"), nil)
	cfg := portalConfig()
	svc := NewService(Options{Store: st, Config: func() *appconfig.Config { return cfg },
		Seen: func() map[string][]netip.Addr {
			return map[string][]netip.Addr{
				laptop:              {netip.MustParseAddr("10.0.2.50")},
				phone:               {netip.MustParseAddr("10.0.2.60")},
				"02:00:00:00:00:09": {netip.MustParseAddr("10.0.2.9")},
				"02:00:00:00:00:99": {netip.MustParseAddr("10.0.1.99")}, // another zone
			}
		},
		Networks: func(*appconfig.Config) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")} },
		MACOf:    func(netip.Addr) string { return laptop },
	})
	_, _ = st.Approve(phone, "phone", "admin", time.Time{})
	var got []string
	for _, d := range svc.Devices() {
		got = append(got, d.MAC+" "+d.Status)
	}
	want := []string{laptop + " pending", phone + " approved", "02:00:00:00:00:09 exempt"}
	if !slices.Equal(got, want) {
		t.Fatalf("devices %v, want %v", got, want)
	}
	sock := filepath.Join(t.TempDir(), "p", "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = svc.Serve(ctx, sock, -1) }()
	var r Reply
	var err error
	for i := 0; i < 50; i++ {
		if r, err = Ask(ctx, sock, Request{Op: "status", Client: "10.0.2.50"}); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || r.State != StateRestricted || r.MAC != laptop {
		t.Fatalf("over the socket: %+v %v", r, err)
	}
}
