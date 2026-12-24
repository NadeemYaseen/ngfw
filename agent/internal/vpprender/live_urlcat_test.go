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
	"github.com/gencore/ngfw/pkg/urlcat"
)

// TestLiveURLCategories checks web filtering by URL category (DPI-09, ADR-0089) with real TLS
// between the tools/vpp-dev hosts: a rule denying web category gambling blocks a TLS connection
// whose server name is in the list (or under a listed domain) and lets another name through,
// to the same server, over IPv4 and IPv6 (ADR-0098). The database is built by pkg/urlcat and
// loaded by the renderer.
func TestLiveURLCategories(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI || st.NoURLDB {
		t.Skip("this VPP's gdpi has no URL categories (ADR-0089)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	// The database, copied into the container where VPP maps it.
	f := filepath.Join(t.TempDir(), "url.db")
	out, err := os.Create(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := urlcat.Build(out, []urlcat.Category{{Name: "news", Domains: []string{"news.example"}}, {Name: "gambling", Domains: []string{"casino.example", "bets.example"}}}); err != nil {
		t.Fatal(err)
	}
	out.Close()
	if b, err := exec.CommandContext(ctx, "docker", "cp", f, ctr+":/tmp/live-url.db").CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v %s", err, b)
	}

	// IPv6 on the hosts, as in TestLiveConformanceIPv6.
	if out := sh(`ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace default via 2001:db8:2::1; echo ok`); !strings.HasSuffix(out, "ok") {
		t.Fatalf("hosts: %s", out)
	}
	t.Cleanup(func() {
		_ = sh("ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h2 -6 addr flush dev veth-bp scope global")
	})
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		URLDB: func() (string, uint64) { return "/tmp/live-url.db", 0x5eed }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24", "2001:db8:2::1/64"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:      []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		AppObjects: []policy.AppObject{{Name: "betting", WebCategories: []string{"gambling"}}},
		Rules: []policy.Rule{
			{ID: "w-deny", Name: "no gambling", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"betting"}, Action: policy.ActionDeny},
			{ID: "w-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	if st, err = vpp.Dump(ctx); err != nil || st.URLDB.ID != 0x5eed {
		t.Fatalf("database not loaded: %+v %v", st.URLDB, err)
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("plain TCP refused")
	}

	// A TLS server on h2 (openssl s_server serves one connection at a time, and a blocked
	// connection never ends on its side: a fresh server for each attempt); h1 connects with
	// different server names.
	_ = sh(`cd /tmp && [ -f live-tls.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout live-tls.pem -out live-tls.pem -days 2 -subj /CN=test 2>/dev/null`)
	t.Cleanup(func() { _ = sh("pkill -x openssl; true") })
	handshake := func(name, server string) (bool, string) {
		_ = sh("pkill -x openssl; true")
		accept := "8443" // IPv4; "[::]:8443" is IPv6 only
		if strings.HasPrefix(server, "[") {
			accept = "[::]:8443"
		}
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2",
			"openssl", "s_server", "-quiet", "-accept", accept, "-cert", "/tmp/live-tls.pem", "-naccept", "1").CombinedOutput(); err != nil {
			t.Fatalf("s_server: %v %s", err, b)
		}
		for range 20 {
			if strings.Contains(sh("ip netns exec h2 ss -ltn"), ":8443") {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		out := sh("echo | timeout 5 ip netns exec h1 openssl s_client -connect " + server + " -servername " + name + " 2>&1")
		return strings.Contains(out, "Certificate chain"), out
	}
	servers := []string{"10.0.2.2:8443", "[2001:db8:2::2]:8443"}
	if _, err := vpp.AddrBlocks(ctx); isUnknownMsg(err) {
		// A gdpi before ADR-0098 (its address messages changed with IPv6): IPv4 only.
		servers = servers[:1]
	}
	for _, server := range servers {
		for _, c := range []struct {
			name    string
			blocked bool
		}{{"www.example.org", false}, {"casino.example", true}, {"news.example", false}, {"www.bets.example", true}, {"www.example.org", false}} {
			if ok, out := handshake(c.name, server); ok == c.blocked {
				t.Errorf("TLS to %s at %s: blocked %t, want %t\n%s", c.name, server, !ok, c.blocked, out)
			}
		}
	}
	if t.Failed() {
		t.Log(sh("vppctl -s /run/vpp/cli.sock show gdpi app-policy; vppctl -s /run/vpp/cli.sock show gdpi flows verbose | grep -A1 8443"))
	}
	if out := sh("vppctl -s /run/vpp/cli.sock show gdpi app-policy"); !strings.Contains(out, "web:gambling") {
		t.Errorf("app rule not shown: %s", out)
	}
	// The rule no longer names a web category: the database is unloaded.
	cfg.Policy.AppObjects[0] = policy.AppObject{Name: "betting", Categories: []string{"Gambling"}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, err = vpp.Dump(ctx); err != nil || st.URLDB.ID != 0 {
		t.Fatalf("database still loaded: %+v %v", st.URLDB, err)
	}
}
