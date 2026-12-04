package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func pppoeCtx(pp appconfig.PPPoE, password string) *Context {
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{{Name: "wan0"}}
	cfg.Network.PPPoE = []appconfig.PPPoE{pp}
	return &Context{Config: cfg, Net: NewNetInfo(cfg), Secret: func(ref string) (string, error) {
		if ref != "secret://pppoe" {
			return "", errors.New("unknown secret")
		}
		return password, nil
	}}
}

func TestPPPoERender(t *testing.T) {
	pp := appconfig.PPPoE{Name: "pppoe0", Source: "wan0", Username: "customer@isp.example", Password: "secret://pppoe", ServiceName: "internet", MTU: 1480}
	out, err := PPPoE{}.Render(pppoeCtx(pp, `p"a\ss word`))
	if err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || len(out.Files) != 1 || out.Files[0].Path != "/etc/ppp/peers/gencore" || out.Files[0].Mode != 0o600 {
		t.Fatalf("output %+v", out)
	}
	got := string(out.Files[0].Content)
	for _, want := range []string{
		"plugin pppoe.so\nnic-gc-pppoe\n", `rp_pppoe_service "internet"`, `user "customer@isp.example"`,
		`password "p\"a\\ss word"`, "hide-password", "nodefaultroute", "persist", "maxfail 0", "mtu 1480\nmru 1480",
		"ipparam pppoe0", "ip-up-script /usr/lib/gencore/pppoe-up", "ip-down-script /usr/lib/gencore/pppoe-down",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "rp_pppoe_ac") {
		t.Fatal("access concentrator filter without ac_name")
	}

	// A password cannot end the line and add options.
	if _, err := (PPPoE{}).Render(pppoeCtx(pp, "x\nplugin evil.so")); err == nil {
		t.Fatal("password with a newline accepted")
	}
	// Neither can the user name (appconfig refuses it first; the renderer checks again).
	bad := pp
	bad.Username = "u\" plugin evil.so \""
	if _, err := (PPPoE{}).Render(pppoeCtx(bad, "pw")); err == nil {
		t.Fatal("user name with quotes accepted")
	}
	// No secret, no options file.
	bad = pp
	bad.Password = "secret://other"
	if _, err := (PPPoE{}).Render(pppoeCtx(bad, "pw")); err == nil {
		t.Fatal("unknown secret accepted")
	}
	// Disabled or absent: pppd is stopped.
	off := pp
	off.Disabled = true
	if out, err := (PPPoE{}).Render(pppoeCtx(off, "pw")); err != nil || out.Enabled {
		t.Fatalf("disabled: %+v %v", out, err)
	}
}
