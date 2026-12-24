package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestPortalRender: the portal listens on the guest interface's address, the namespace filter
// admits HTTP there only, and the resolver answers the probe names with that address to guest
// clients alone (ADR-0112 §4, §5).
func TestPortalRender(t *testing.T) {
	cfg := dnsCatConfig()
	c := &Context{Config: cfg, Net: NewNetInfo(cfg)}
	if out, err := (Portal{}).Render(c); err != nil || out.Enabled {
		t.Fatalf("without access control the portal runs: %+v %v", out, err)
	}
	cfg.Identity = &appconfig.Identity{AccessControl: &appconfig.AccessControl{Zones: []string{"guest"}}}
	c = &Context{Config: cfg, Net: NewNetInfo(cfg)}
	out, err := Portal{}.Render(c)
	if err != nil || !out.Enabled || len(out.Files) != 1 {
		t.Fatalf("render: %+v %v", out, err)
	}
	var pc PortalConfig
	if err := json.Unmarshal(out.Files[0].Content, &pc); err != nil || len(pc.Listen) != 1 || pc.Listen[0] != "10.0.2.1:80" || pc.Socket != PortalSocket {
		t.Fatalf("portal file: %s %v", out.Files[0].Content, err)
	}
	exps := Portal{}.Exposures(c)
	if len(exps) != 1 || exps[0].Ports[0] != 80 || len(exps[0].Interfaces) != 1 || exps[0].Interfaces[0] != "guest0" {
		t.Fatalf("exposures: %+v", exps)
	}
	u, err := Unbound{RPZDir: "/var/lib/unbound/rpz"}.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(u.Files[0].Content)
	for _, want := range []string{
		"access-control-view: 10.0.2.0/24 portal0",
		"view:\n  name: \"portal0\"\n  view-first: yes\n  local-zone: \"connectivitycheck.gstatic.com.\" redirect\n  local-data: \"connectivitycheck.gstatic.com. 10 IN A 10.0.2.1\"",
		`local-data: "captive.apple.com. 10 IN A 10.0.2.1"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Count(s, "access-control-view:") != 1 {
		t.Errorf("a network outside the controlled zone got the portal view:\n%s", s)
	}
}
