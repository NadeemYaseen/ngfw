package render

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestMgmtFilterGolden: the API and SSH from the managers' networks, a host service from its
// own sources, DHCP client replies, the drop counter (ADR-0070).
func TestMgmtFilterGolden(t *testing.T) {
	cfg := example(t)
	cfg.System.API.AllowedCIDRs = []string{"192.0.2.0/24", "2001:db8:1::/48"}
	cfg.System.API.HostServices = []appconfig.HostService{{Name: "node-exporter", Protocol: "tcp", Ports: []int{9100}, Sources: []string{"192.0.2.10/32"}}}
	out, err := MgmtFilter{APIPort: 443, SSHPorts: []uint16{22, 2222}}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "management.nft", out.Files[0].Content)
	s := string(out.Files[0].Content)
	for _, want := range []string{
		`ip saddr { 192.0.2.0/24 } tcp dport { 443 } accept comment "management-api"`,
		`ip6 saddr { 2001:db8:1::/48 } tcp dport { 443 } accept comment "management-api"`,
		`ip saddr { 192.0.2.0/24 } tcp dport { 22, 2222 } accept comment "ssh"`,
		`ip saddr { 192.0.2.10/32 } tcp dport { 9100 } accept comment "host-node-exporter"`,
		`udp sport 67 udp dport 68 accept comment "dhcp-client"`,
		"table inet gencore-mgmt {",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "chain forward") {
		t.Error("the host filter must not touch forwarding")
	}
	// No managers configured: the API and SSH from anywhere.
	cfg.System.API.AllowedCIDRs = nil
	out, _ = MgmtFilter{APIPort: 443, SSHPorts: []uint16{22}}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if !strings.Contains(string(out.Files[0].Content), `tcp dport { 443 } accept comment "management-api"`+"\n") ||
		strings.Contains(string(out.Files[0].Content), `saddr { 0.0.0.0`) {
		t.Errorf("open API:\n%s", out.Files[0].Content)
	}
	// Off: the file removes the table.
	out, _ = MgmtFilter{Off: true}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if !out.Enabled || !strings.Contains(string(out.Files[0].Content), "delete table inet gencore-mgmt") || strings.Contains(string(out.Files[0].Content), "policy drop") {
		t.Errorf("off:\n%s", out.Files[0].Content)
	}
}

// TestMgmtFilterKernel loads the filter into a namespace standing for the host: a manager
// reaches the API and SSH, another address reaches neither, an unlisted port is closed, and
// "off" removes the table. Needs root, nft, ip and python3.
func TestMgmtFilterKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"nft", "ip", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	cfg := example(t)
	cfg.System.API.AllowedCIDRs = []string{"198.51.100.1/32"}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	sh := func(script string) (string, error) {
		b, err := exec.CommandContext(ctx, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(b)), err
	}
	host, peer := "gctest-host", "gctest-mgr"
	_, _ = sh("ip netns del " + host + " 2>/dev/null; ip netns del " + peer + " 2>/dev/null")
	t.Cleanup(func() { _ = exec.Command("sh", "-c", "ip netns del "+host+"; ip netns del "+peer).Run() })
	if o, err := sh(`set -e
ip netns add ` + host + `; ip netns add ` + peer + `
ip link add eth0 netns ` + host + ` type veth peer name p0 netns ` + peer + `
ip -n ` + host + ` link set lo up; ip -n ` + host + ` link set eth0 up
ip -n ` + peer + ` link set lo up; ip -n ` + peer + ` link set p0 up
ip -n ` + host + ` addr add 198.51.100.2/24 dev eth0
ip -n ` + peer + ` addr add 198.51.100.1/24 dev p0
ip -n ` + peer + ` addr add 198.51.100.9/24 dev p0`); err != nil {
		t.Fatalf("setup: %v %s", err, o)
	}
	load := func(f MgmtFilter) {
		out, err := f.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "management.nft")
		if err := os.WriteFile(file, out.Files[0].Content, 0o644); err != nil {
			t.Fatal(err)
		}
		if o, err := sh("ip netns exec " + host + " nft -f " + file); err != nil {
			t.Fatalf("load: %v %s", err, o)
		}
	}
	for _, port := range []string{"443", "22", "8080"} {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", host, "python3", "-c",
			"import socket,time\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('0.0.0.0',"+port+"))\ns.listen()\ntime.sleep(60)")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	time.Sleep(500 * time.Millisecond)
	connect := func(src, port string) bool {
		_, err := sh("ip netns exec " + peer + " python3 -c \"import socket\ns=socket.socket()\ns.settimeout(2)\ns.bind(('" + src + "',0))\ns.connect(('198.51.100.2'," + port + "))\"")
		return err == nil
	}
	load(MgmtFilter{APIPort: 443, SSHPorts: []uint16{22}})
	for _, c := range []struct {
		src, port string
		want      bool
	}{{"198.51.100.1", "443", true}, {"198.51.100.1", "22", true}, {"198.51.100.9", "443", false}, {"198.51.100.9", "22", false}, {"198.51.100.1", "8080", false}} {
		if got := connect(c.src, c.port); got != c.want {
			t.Errorf("%s → %s: reachable %v, want %v", c.src, c.port, got, c.want)
		}
	}
	load(MgmtFilter{Off: true})
	if o, _ := sh("ip netns exec " + host + " nft list tables"); strings.Contains(o, "gencore-mgmt") {
		t.Errorf("off left the table: %s", o)
	}
	if !connect("198.51.100.9", "8080") {
		t.Error("off: the host is still filtered")
	}
}
