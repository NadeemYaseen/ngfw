package appconfig

import (
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/policy"
)

func TestAccessControlValidation(t *testing.T) {
	base := func() *Config {
		c := &Config{}
		c.Policy = &policy.Policy{Zones: []policy.Zone{{Name: "guest", Interfaces: []string{"guest0"}}},
			AddressObjects: []policy.AddressObject{{Name: "printer", Type: policy.AddressMAC, Values: []string{"02:00:00:00:00:09"}}}}
		c.Network.DNS.Resolver = &Resolver{ListenInterfaces: []string{"guest0"}}
		c.Identity = &Identity{Groups: []NetworkGroup{{Name: "staff"}}, AccessControl: &AccessControl{Zones: []string{"guest"}, Exempt: []string{"printer"},
			Portal: &CaptivePortal{DirectoryGroups: []string{"staff"}}}}
		return c
	}
	codes := func(c *Config) string {
		v := &validator{c: c}
		v.accessControl()
		var out []string
		for _, p := range v.problems {
			out = append(out, p.Code)
		}
		return strings.Join(out, ",")
	}
	if got := codes(base()); got != "" {
		t.Fatalf("valid: %s", got)
	}
	for _, tc := range []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"unknown zone", func(c *Config) { c.Identity.AccessControl.Zones = []string{"lan"} }, "access.zone"},
		{"bad mode", func(c *Config) { c.Identity.AccessControl.Mode = "open" }, "access.mode"},
		{"unknown exempt", func(c *Config) { c.Identity.AccessControl.Exempt = []string{"nas"} }, "access.exempt"},
		{"portal mode without settings", func(c *Config) { c.Identity.AccessControl.Mode = AccessPortal; c.Identity.AccessControl.Portal = nil }, "access.portal"},
		{"nobody can log in", func(c *Config) { c.Identity.AccessControl.Portal.DirectoryGroups = nil }, "access.no_users"},
		{"unknown group", func(c *Config) { c.Identity.AccessControl.Portal.DirectoryGroups = []string{"guests"} }, "access.group"},
		{"plain RADIUS secret", func(c *Config) {
			c.Identity.AccessControl.Portal.RADIUS = []RADIUSServer{{Address: "10.0.0.5", Secret: "plain"}}
		}, "sys.secret_ref"},
		{"short session", func(c *Config) { c.Identity.AccessControl.Portal.SessionMinutes = 2 }, "access.session"},
		{"two-line title", func(c *Config) { c.Identity.AccessControl.Portal.Title = "a\nb" }, "access.title"},
		{"no resolver there", func(c *Config) { c.Network.DNS.Resolver = nil }, "access.no_resolver"},
	} {
		c := base()
		tc.mod(c)
		if got := codes(c); !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %s", tc.name, got, tc.want)
		}
	}
	// Approval mode needs no portal settings.
	c := base()
	c.Identity.AccessControl.Mode, c.Identity.AccessControl.Portal = AccessApproval, nil
	if got := codes(c); got != "" {
		t.Fatalf("approval mode: %s", got)
	}
}
