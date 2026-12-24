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

// TestLiveCustomApps checks custom application signatures (DPI-06, ADR-0120) with real TLS
// between the tools/vpp-dev hosts: a custom application by host name, denied by an app rule,
// blocks a TLS connection whose server name is that host (or under it) and lets another name
// through to the same server; a custom application by server port is classified as well; a
// name that is already an nDPI application fails the commit and leaves the loaded set.
// The file is written into VPP's run directory, shared with the container.
func TestLiveCustomApps(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI || st.NoCustomApps {
		t.Skip("this VPP's gdpi has no custom applications (ADR-0120)")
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
	cfg.Security.DPI.CustomApps = []appconfig.CustomApp{
		{Name: "GencorePayroll", Hosts: []string{"payroll.example"}},
		{Name: "GencoreLegacy", Ports: []string{"tcp:5001"}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:      []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AppObjects: []policy.AppObject{{Name: "payroll", Apps: []string{"GencorePayroll"}}},
		Rules: []policy.Rule{
			{ID: "c-deny", Name: "no payroll", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"payroll"}, Action: policy.ActionDeny},
			{ID: "c-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	want, _ := CompileWith(cfg, map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, CompileOptions{})
	if st, err = vpp.Dump(ctx); err != nil || st.CustomApps.ID != want.CustomApps.ID || st.CustomApps.N != 2 {
		t.Fatalf("custom applications not loaded: %+v %v", st.CustomApps, err)
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("plain TCP refused")
	}

	_ = sh(`cd /tmp && [ -f live-tls.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout live-tls.pem -out live-tls.pem -days 2 -subj /CN=test 2>/dev/null`)
	t.Cleanup(func() { _ = sh("pkill -x openssl; true") })
	handshake := func(name string) (bool, string) {
		_ = sh("pkill -x openssl; true")
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2",
			"openssl", "s_server", "-quiet", "-accept", "8443", "-cert", "/tmp/live-tls.pem", "-naccept", "1").CombinedOutput(); err != nil {
			t.Fatalf("s_server: %v %s", err, b)
		}
		for range 20 {
			if strings.Contains(sh("ip netns exec h2 ss -ltn"), ":8443") {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		out := sh("echo | timeout 5 ip netns exec h1 openssl s_client -connect 10.0.2.2:8443 -servername " + name + " 2>&1")
		return strings.Contains(out, "Certificate chain"), out
	}
	for _, c := range []struct {
		name    string
		blocked bool
	}{{"www.example.org", false}, {"payroll.example", true}, {"eu.payroll.example", true}, {"notpayroll.example.org", false}} {
		if ok, out := handshake(c.name); ok == c.blocked {
			t.Errorf("TLS to %s: completed=%v, want blocked=%v\n%s", c.name, ok, c.blocked, out)
		}
	}
	// The port-based application is classified (gdpi's flow table names it).
	_ = tcp("h1", "10.0.2.2", "5001")
	if out := sh("vppctl show gdpi flows"); !strings.Contains(out, "GencoreLegacy") {
		t.Errorf("no flow classified as GencoreLegacy:\n%s", out)
	}

	// A name nDPI already has: the commit fails, the loaded set stays.
	bad := *cfg
	bad.Security.DPI.CustomApps = append([]appconfig.CustomApp{}, cfg.Security.DPI.CustomApps...)
	bad.Security.DPI.CustomApps = append(bad.Security.DPI.CustomApps, appconfig.CustomApp{Name: "YouTube", Hosts: []string{"video.example"}})
	if err := r.Apply(ctx, &bad, nil); err == nil {
		t.Fatal("a custom application named like an nDPI application must fail")
	}
	if st, err = vpp.Dump(ctx); err != nil || st.CustomApps.ID != want.CustomApps.ID {
		t.Fatalf("a failed load changed the set: %+v %v", st.CustomApps, err)
	}
}
