package render

import (
	"encoding/json"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestTLSProxyRender: the proxy's file and the CA while TLS inspection is on; nothing (the unit
// stopped) otherwise.
func TestTLSProxyRender(t *testing.T) {
	cfg := example(t)
	e := TLSProxy{Listen: "169.254.45.2:8443", CA: func() (string, string, error) { return "CERT", "KEY", nil }}
	out, err := e.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || out.Enabled || len(out.Files) != 0 {
		t.Fatalf("off: %+v %v", out, err)
	}
	cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24"},
		BypassDomains: []string{"NHS.uk.", "nhs.uk"}}
	out, err = e.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || !out.Enabled || len(out.Files) != 3 {
		t.Fatalf("on: %+v %v", out, err)
	}
	var pc TLSProxyConfig
	if err := json.Unmarshal(out.Files[0].Content, &pc); err != nil {
		t.Fatal(err)
	}
	if pc.Listen != "169.254.45.2:8443" || pc.Socket != TLSProxySocket || len(pc.BypassDomains) != 1 || pc.BypassDomains[0] != "nhs.uk" ||
		len(pc.BypassCategories) != len(appconfig.DefaultTLSBypassCategories) || pc.LogURLs {
		t.Fatalf("config %+v", pc)
	}
	if f := out.Files[2]; f.Path != TLSProxyDir+"/ca.key" || f.Mode != 0o600 || string(f.Content) != "KEY" {
		t.Fatalf("key file %+v", f)
	}
	for _, f := range out.Files {
		if !owns(e, f) {
			t.Fatalf("%s is not declared", f.Path)
		}
	}
}
