package appconfig

import (
	"fmt"
	"strings"
	"testing"
)

func TestCustomAppsValid(t *testing.T) {
	c := load(t)
	c.Security.DPI.CustomApps = []CustomApp{
		{Name: "Payroll", Description: "in-house payroll", Hosts: []string{"payroll.example.com", "pay-cdn.example.net"}},
		{Name: "Branch_VPN-2", Prefixes: []string{"203.0.113.0/24", "2001:db8:10::/48"}, Ports: []string{"udp:5000-5010", "tcp:8443"}},
	}
	if ps := Validate(c); ps.HasErrors() {
		t.Fatalf("unexpected errors:\n%s", ps.Errors().Error())
	}
}

func TestCustomAppsInvalid(t *testing.T) {
	tooMany := func(n int, f func(i int) string) []string {
		var out []string
		for i := range n {
			out = append(out, f(i))
		}
		return out
	}
	for _, tc := range []struct {
		app        CustomApp
		code, path string
	}{
		{CustomApp{Name: "TLS.Payroll", Hosts: []string{"a.example"}}, "dpi.custom_name", "/security/dpi/custom_apps/0/name"},
		{CustomApp{Name: "9app", Hosts: []string{"a.example"}}, "dpi.custom_name", "/security/dpi/custom_apps/0/name"},
		{CustomApp{Name: "with space", Hosts: []string{"a.example"}}, "dpi.custom_name", "/security/dpi/custom_apps/0/name"},
		{CustomApp{Name: strings.Repeat("a", 49), Hosts: []string{"a.example"}}, "dpi.custom_name", "/security/dpi/custom_apps/0/name"},
		{CustomApp{Name: "Empty"}, "sec.app_empty", "/security/dpi/custom_apps/0"},
		{CustomApp{Name: "Wild", Hosts: []string{"*.example.com"}}, "dpi.custom_host", "/security/dpi/custom_apps/0/hosts/0"},
		{CustomApp{Name: "Upper", Hosts: []string{"Example.com"}}, "dpi.custom_host", "/security/dpi/custom_apps/0/hosts/0"},
		{CustomApp{Name: "Quote", Hosts: []string{`a".example`}}, "dpi.custom_host", "/security/dpi/custom_apps/0/hosts/0"},
		{CustomApp{Name: "Comma", Hosts: []string{"a.example,b"}}, "dpi.custom_host", "/security/dpi/custom_apps/0/hosts/0"},
		{CustomApp{Name: "Hosts", Hosts: tooMany(65, func(i int) string { return fmt.Sprintf("h%d.example", i) })}, "dpi.custom_hosts", "/security/dpi/custom_apps/0/hosts"},
		{CustomApp{Name: "Net", Prefixes: []string{"203.0.113.1/24"}}, "sec.app_prefix", "/security/dpi/custom_apps/0/prefixes/0"},
		{CustomApp{Name: "Net2", Prefixes: []string{"203.0.113.1"}}, "sec.app_prefix", "/security/dpi/custom_apps/0/prefixes/0"},
		{CustomApp{Name: "Port", Ports: []string{"sctp:5"}}, "sec.app_port", "/security/dpi/custom_apps/0/ports/0"},
		{CustomApp{Name: "Port2", Ports: []string{"tcp:0"}}, "sec.app_port", "/security/dpi/custom_apps/0/ports/0"},
		{CustomApp{Name: "Port3", Ports: []string{"tcp:90-80"}}, "sec.app_port", "/security/dpi/custom_apps/0/ports/0"},
		{CustomApp{Name: "Port4", Ports: []string{"tcp:80,81"}}, "sec.app_port", "/security/dpi/custom_apps/0/ports/0"},
		{CustomApp{Name: "Ports", Ports: tooMany(6, func(i int) string { return fmt.Sprintf("tcp:%d", 100+i) })}, "dpi.custom_ports", "/security/dpi/custom_apps/0/ports/5"},
		{CustomApp{Name: "Desc", Description: strings.Repeat("x", 201), Hosts: []string{"a.example"}}, "dpi.custom_description", "/security/dpi/custom_apps/0/description"},
	} {
		c := load(t)
		c.Security.DPI.CustomApps = []CustomApp{tc.app}
		mustHave(t, Validate(c), tc.code, tc.path)
	}

	// Five TCP and five UDP ports are fine.
	c := load(t)
	c.Security.DPI.CustomApps = []CustomApp{{Name: "Ports", Ports: append(
		tooMany(5, func(i int) string { return fmt.Sprintf("tcp:%d", 100+i) }),
		tooMany(5, func(i int) string { return fmt.Sprintf("udp:%d", 100+i) })...)}}
	if ps := Validate(c); ps.HasErrors() {
		t.Fatalf("5+5 ports: %s", ps.Errors().Error())
	}

	// Names are unique without case: nDPI looks them up that way.
	c.Security.DPI.CustomApps = []CustomApp{{Name: "Payroll", Hosts: []string{"a.example"}}, {Name: "payroll", Hosts: []string{"b.example"}}}
	mustHave(t, Validate(c), "sec.duplicate", "/security/dpi/custom_apps/1/name")

	c.Security.DPI.CustomApps = nil
	for i := range MaxCustomApps + 1 {
		c.Security.DPI.CustomApps = append(c.Security.DPI.CustomApps, CustomApp{Name: fmt.Sprintf("A%d", i), Hosts: []string{"a.example"}})
	}
	mustHave(t, Validate(c), "dpi.custom_too_many", "/security/dpi/custom_apps")

	c.Security.DPI.CustomApps = c.Security.DPI.CustomApps[:1]
	c.Security.DPI.Disabled = true
	mustHave(t, Validate(c), "dpi.custom_unused", "/security/dpi/custom_apps")
}

func TestParseCustomAppPort(t *testing.T) {
	for _, tc := range []struct {
		in     string
		proto  string
		lo, hi uint16
		ok     bool
	}{
		{"tcp:443", "tcp", 443, 443, true}, {"udp:5000-5010", "udp", 5000, 5010, true},
		{"tcp:65536", "", 0, 0, false}, {"icmp:1", "", 0, 0, false}, {"tcp:", "", 0, 0, false},
	} {
		p, lo, hi, ok := ParseCustomAppPort(tc.in)
		if ok != tc.ok || (ok && (p != tc.proto || lo != tc.lo || hi != tc.hi)) {
			t.Errorf("%q: %q %d %d %v", tc.in, p, lo, hi, ok)
		}
	}
}
