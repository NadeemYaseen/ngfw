package render

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func snmpSecrets(m map[string]string) func(string) (string, error) {
	return func(ref string) (string, error) {
		if v, ok := m[ref]; ok {
			return v, nil
		}
		return "", fmt.Errorf("no secret %s", ref)
	}
}

// TestSNMPDGolden: communities per source (IPv4 and IPv6), a v3 user with authPriv, one view,
// the AgentX master, a stable engine ID (ADR-0080).
func TestSNMPDGolden(t *testing.T) {
	cfg := example(t)
	cfg.System.SNMP = &appconfig.SNMP{Enabled: true, Location: "Rack 4, Karachi DC", Contact: "noc@example.com",
		Communities: []appconfig.SNMPCommunity{{Community: "secret://ro", Sources: []string{"10.10.0.0/24", "2001:db8::5"}}},
		Users:       []appconfig.SNMPUser{{Name: "librenms", AuthPassword: "secret://a", PrivacyPassword: "secret://p"}, {Name: "zabbix", Auth: "sha", AuthPassword: "secret://a", PrivacyPassword: "secret://p"}}}
	sec := snmpSecrets(map[string]string{"secret://ro": "n0t-public", "secret://a": "auth-pass-1", "secret://p": "priv-pass-1"})
	e := SNMPD{Product: "Gencore NGFW 0.0.3", EngineSeed: "0123456789abcdef"}
	out, err := e.Render(&Context{Config: cfg, Secret: sec})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || len(out.Files) != 1 || out.Files[0].Mode != 0o640 || out.Files[0].Group != "Debian-snmp" {
		t.Fatalf("output %+v", out)
	}
	golden(t, "snmpd.conf", out.Files[0].Content)
	s := string(out.Files[0].Content)
	for _, want := range []string{
		"rocommunity n0t-public 10.10.0.0/24 -V gencore\n",
		"rocommunity6 n0t-public 2001:db8::5 -V gencore\n",
		"createUser librenms SHA-256 auth-pass-1 AES priv-pass-1\nrouser librenms priv -V gencore\n",
		"createUser zabbix SHA auth-pass-1 AES priv-pass-1\n",
		"agentXSocket unix:/run/gencore-snmp/agentx\n",
		"view gencore excluded .1.3.6.1.2.1.25.4\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The engine ID depends on the seed only.
	again, _ := e.Render(&Context{Config: cfg, Secret: sec})
	other, _ := SNMPD{EngineSeed: "x"}.Render(&Context{Config: cfg, Secret: sec})
	line := func(o *Output) string {
		for l := range strings.Lines(string(o.Files[0].Content)) {
			if strings.HasPrefix(l, "exactEngineID") {
				return l
			}
		}
		return ""
	}
	if line(again) != line(out) || line(other) == line(out) || len(line(out)) != len("exactEngineID 0x80001f8805")+32+1 {
		t.Fatalf("engine IDs %q %q %q", line(out), line(again), line(other))
	}

	// Off: no unit.
	cfg.System.SNMP.Enabled = false
	if out, err := e.Render(&Context{Config: cfg, Secret: sec}); err != nil || out.Enabled {
		t.Fatalf("disabled: %+v %v", out, err)
	}
}

// TestSNMPDRefusesUnsafeValues: secret values that would break snmpd.conf's syntax fail the
// render (and so the commit) instead of being written.
func TestSNMPDRefusesUnsafeValues(t *testing.T) {
	for _, tc := range []struct{ community, pass string }{
		{"two words", "auth-pass-1"},
		{"-V", "auth-pass-1"},
		{`quo"te`, "auth-pass-1"},
		{"ok", "short"},
		{"ok", "has#hash1"},
		{"ok", "new\nline1"},
	} {
		cfg := example(t)
		cfg.System.SNMP = &appconfig.SNMP{Enabled: true,
			Communities: []appconfig.SNMPCommunity{{Community: "secret://c", Sources: []string{"10.0.0.1"}}},
			Users:       []appconfig.SNMPUser{{Name: "u", AuthPassword: "secret://p", PrivacyPassword: "secret://p"}}}
		_, err := SNMPD{}.Render(&Context{Config: cfg, Secret: snmpSecrets(map[string]string{"secret://c": tc.community, "secret://p": tc.pass})})
		if err == nil {
			t.Errorf("%q / %q accepted", tc.community, tc.pass)
		}
	}
}

func TestSNMPExposure(t *testing.T) {
	managers := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	cfg := &appconfig.SNMP{Enabled: true, Communities: []appconfig.SNMPCommunity{{Community: "secret://c", Sources: []string{"10.0.0.5"}}}}
	e, ok := SNMPExposure(cfg, managers)
	if !ok || len(e.Sources) != 1 || e.Sources[0].String() != "10.0.0.5/32" || e.Ports[0] != 161 {
		t.Fatalf("v2c: %+v", e)
	}
	cfg.Users = []appconfig.SNMPUser{{Name: "u"}}
	if e, _ := SNMPExposure(cfg, managers); len(e.Sources) != 2 {
		t.Fatalf("v3 adds the managers: %+v", e)
	}
	if e, _ := SNMPExposure(cfg, nil); e.Sources != nil {
		t.Fatalf("v3 with no managers list is open: %+v", e)
	}
	cfg.Enabled = false
	if _, ok := SNMPExposure(cfg, managers); ok {
		t.Fatal("disabled SNMP exposed")
	}
	// In the management filter.
	c := example(t)
	c.System.API.AllowedCIDRs = []string{"192.0.2.0/24"}
	c.System.SNMP = &appconfig.SNMP{Enabled: true, Communities: []appconfig.SNMPCommunity{{Community: "secret://c", Sources: []string{"10.0.0.5"}}}}
	out, err := MgmtFilter{APIPort: 443}.Render(&Context{Config: c, Net: NewNetInfo(c)})
	if err != nil {
		t.Fatal(err)
	}
	if s := string(out.Files[0].Content); !strings.Contains(s, `ip saddr { 10.0.0.5/32 } udp dport { 161 } accept comment "snmp"`) {
		t.Fatalf("no SNMP rule:\n%s", s)
	}
}
