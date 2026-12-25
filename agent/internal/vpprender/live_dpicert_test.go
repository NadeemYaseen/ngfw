package vpprender

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveDPICertificate checks classification from the server's certificate (DPI-12,
// ADR-0142) with real TLS between the tools/vpp-dev hosts. A client hello without a server name
// to a TLS 1.2 server whose certificate names www.youtube.com is classified as YouTube, as nDPI
// 5.0 did and gdpi's client-hello path alone could not. The same server under TLS 1.3, which
// encrypts the certificate, stays plain TLS.
func TestLiveDPICertificate(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI {
		t.Skip("this VPP has no gdpi")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "c-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("plain TCP refused")
	}

	_ = sh(`cd /tmp && [ -f live-cert-yt.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes ` +
		`-keyout live-cert-yt.pem -out live-cert-yt.pem -days 2 -subj /CN=media-test -addext subjectAltName=DNS:www.youtube.com 2>/dev/null`)
	t.Cleanup(func() { _ = sh("pkill -x openssl; true") })
	handshake := func(port, version string) string {
		_ = sh("pkill -x openssl; true")
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2",
			"openssl", "s_server", "-quiet", "-accept", port, "-cert", "/tmp/live-cert-yt.pem", "-naccept", "1", version).CombinedOutput(); err != nil {
			t.Fatalf("s_server: %v %s", err, b)
		}
		for range 20 {
			if strings.Contains(sh("ip netns exec h2 ss -ltn"), ":"+port) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		// The client holds the connection open while the flow table is read: gdpi frees a
		// flow soon after its FIN.
		_ = sh("rm -f /tmp/live-cert-client.out")
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "sh", "-c",
			"sleep 4 | timeout 6 ip netns exec h1 openssl s_client -connect 10.0.2.2:"+port+" -noservername "+version+
				" > /tmp/live-cert-client.out 2>&1").CombinedOutput(); err != nil {
			t.Fatalf("s_client: %v %s", err, b)
		}
		done := false
		for range 30 {
			if c := sh("cat /tmp/live-cert-client.out"); strings.Contains(c, "Certificate chain") || strings.Contains(c, "Server certificate") {
				done = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !done {
			t.Fatalf("TLS to port %s (%s) did not complete:\n%s", port, version, sh("cat /tmp/live-cert-client.out"))
		}
		time.Sleep(200 * time.Millisecond)
		out := sh("vppctl show gdpi flows verbose max 1000 | grep -A1 ':" + port + "'")
		if out == "" {
			t.Logf("no flow to port %s:\n%s", port, sh("vppctl show gdpi flows verbose max 1000"))
		}
		_ = sh("pkill -x openssl; true")
		return out
	}
	if out := handshake("8444", "-tls1_2"); !strings.Contains(out, "YouTube") {
		t.Errorf("TLS 1.2 without a server name, certificate www.youtube.com: not YouTube\n%s", out)
	}
	if out := handshake("8445", "-tls1_3"); strings.Contains(out, "YouTube") || !strings.Contains(out, "TLS") {
		t.Errorf("TLS 1.3 (certificate encrypted): want plain TLS\n%s", out)
	}
}
