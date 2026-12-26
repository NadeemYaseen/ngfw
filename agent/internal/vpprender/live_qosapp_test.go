package vpprender

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveQoSApp checks a QoS class per application (DPI-04, ADR-0057 §3) with real TCP between
// the tools/vpp-dev hosts: an app rule marks DSCP 46 on its application's flows once gdpi has
// classified them (the class of the deciding app segment), while another flow of the same
// zones, matched by the plain rule after it, keeps its DSCP 0. The application is a custom one
// by server port (ADR-0120), so the classification does not depend on nDPI's heuristics.
func TestLiveQoSApp(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI || st.NoQoS || st.NoCustomApps {
		t.Skip("this VPP's gdpi has no QoS or custom applications (ADR-0057, ADR-0120)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	vpp.CustomAppsPath = filepath.Join(filepath.Dir(os.Getenv("GENCORE_VPP_SOCKET")), "custom-protocols.txt")
	vpp.CustomAppsVPPPath = "/run/vpp/custom-protocols.txt"

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.DPI.CustomApps = []appconfig.CustomApp{{Name: "GencoreVoice", Ports: []string{"tcp:5001"}}}
	ef := uint8(46)
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:      []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AppObjects: []policy.AppObject{{Name: "voice", Apps: []string{"GencoreVoice"}}},
		Rules: []policy.Rule{
			{ID: "q-voice", Name: "voice EF", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"voice"}, Action: policy.ActionAllow, DSCP: &ef},
			{ID: "q-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	if st, err = vpp.Dump(ctx); err != nil || len(st.QoS.Classes) != 1 {
		t.Fatalf("QoS class not read back: %+v %v", st.QoS, err)
	}

	// The data segments of a flow as h2 receives them (nc may send the lines as one); the last
	// one decides, as one before classification could still be unmarked.
	tos := func(port string) string {
		t.Helper()
		_ = sh("rm -f /tmp/qosapp.txt")
		if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c",
			"timeout 9 tcpdump -l -nv -i any 'tcp dst port "+port+" and tcp[tcpflags] & tcp-push != 0' > /tmp/qosapp.txt 2>&1").CombinedOutput(); err != nil {
			t.Fatalf("tcpdump: %v %s", err, out)
		}
		time.Sleep(time.Second)
		// One segment per second: each waits for the previous one's acknowledgement (Nagle).
		_ = sh("(for i in 1 2 3 4; do echo data-$i; sleep 1; done) | timeout 6 ip netns exec h1 nc -q 1 10.0.2.2 " + port + " >/dev/null 2>&1; true")
		var last string
		for range 20 {
			lines := strings.Split(sh("grep -o 'tos 0x[0-9a-f]*' /tmp/qosapp.txt"), "\n")
			if lines[0] != "" {
				last = lines[len(lines)-1]
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if last == "" {
			t.Fatalf("port %s: no data segments seen: %s", port, sh("cat /tmp/qosapp.txt"))
		}
		t.Logf("port %s: %s", port, strings.ReplaceAll(sh("grep -o 'tos 0x[0-9a-f]*' /tmp/qosapp.txt"), "\n", ", "))
		return last
	}
	if got := tos("5001"); got != "tos 0xb8" { // DSCP 46 << 2
		t.Errorf("the application's flow: %s, want DSCP 46 (tos 0xb8)", got)
	}
	if got := tos("5000"); got != "tos 0x0" {
		t.Errorf("another flow of the same zones: %s, want DSCP 0", got)
	}
}
