package render

import (
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestPPPoEServerRender(t *testing.T) {
	cfg := &appconfig.Config{Network: appconfig.Network{PPPoEServer: &appconfig.PPPoEServer{Name: "subs", Interfaces: []string{"lan"},
		Address: "100.64.255.1", ServiceName: "internet", MaxSessions: 500, DirectoryGroups: []string{"*"}, DefaultProfile: "home",
		Profiles: []appconfig.PPPoEProfile{{Name: "home", Pool: "100.64.0.0/20"}}}}}
	e := PPPoEServer{Secret: func() string { return "s3cr3t" }, AuthPort: 18120, AcctPort: 18130, Device: "gc-pppoes"}
	out, err := e.Render(&Context{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range out.Files {
		files[f.Path] = string(f.Content)
		if strings.HasSuffix(f.Path, "/servers") && f.Mode != 0o600 {
			t.Errorf("servers file mode %o", f.Mode)
		}
	}
	opts := files["/etc/gencore/pppoe-server/options"]
	for _, want := range []string{"plugin radius.so", "require-chap", "require-mschap-v2", "refuse-pap", "noccp", "novj", "noipv6", "mtu 1492",
		"ms-dns 100.64.255.1", "ip-up-script /usr/lib/gencore/pppoe-server-up"} {
		if !strings.Contains(opts, want+"\n") {
			t.Errorf("options lack %q:\n%s", want, opts)
		}
	}
	if !strings.Contains(files["/etc/gencore/pppoe-server/servers"], "127.0.0.1 s3cr3t") {
		t.Error("servers file lacks the secret")
	}
	rc := files["/etc/gencore/pppoe-server/radiusclient.conf"]
	if !strings.Contains(rc, "authserver 127.0.0.1:18120\n") || !strings.Contains(rc, "mapfile /etc/gencore/pppoe-server/port-id-map\n") {
		t.Errorf("radiusclient.conf:\n%s", rc)
	}
	args := files["/etc/gencore/pppoe-server/args"]
	if !strings.Contains(args, "PPPOE_SERVER_ARGS=-I gc-pppoes -k -g pppoe.so -L 100.64.255.1 -R 0.0.0.0 -N 500 -x 1 -C gencore ") || !strings.HasSuffix(args, "-S internet\n") {
		t.Errorf("args: %s", args)
	}
	cfg.Network.PPPoEServer.Disabled = true
	if out, _ := e.Render(&Context{Config: cfg}); out.Enabled {
		t.Error("a disabled server is enabled")
	}
}
