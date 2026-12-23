package snmp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveSNMP checks SNMP end to end on the dev VPP (ENG-06, ADR-0080): snmpd runs in the
// container with the rendered configuration, the subagent registers over AgentX, and snmpwalk
// and snmpget read VPP's interfaces by their configuration names with VPP's counters, over
// SNMPv2c and SNMPv3 authPriv; the view hides the process table.
func TestLiveSNMP(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return out
	}
	if out, _ := sh("(command -v snmpd; command -v snmpwalk) | wc -l"); out != "2" {
		t.Skip("snmpd or snmpwalk missing in the dev container (tools/vpp-dev/Dockerfile)")
	}
	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Disconnect()
	vpp, err := vpprender.NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	stats := vppconn.NewStats(filepath.Join(filepath.Dir(sock), "stats.sock"))
	ports := map[string]vpprender.Port{"eth1": {Host: "veth-a"}}
	r := vpprender.New(vpprender.Options{Ports: ports, Dataplane: func() (vpprender.Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{{Name: "eth1", IPConfig: appconfig.IPConfig{Description: "uplink to core", Addresses: []string{"10.0.1.1/24"}}}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })

	// snmpd with the rendered configuration; the AgentX socket in the volume the test shares.
	cfg.System.SNMP = &appconfig.SNMP{Enabled: true, Location: "dev container",
		Communities: []appconfig.SNMPCommunity{{Community: "secret://c", Sources: []string{"127.0.0.1"}}},
		Users:       []appconfig.SNMPUser{{Name: "monitor", AuthPassword: "secret://a", PrivacyPassword: "secret://p"}}}
	secrets := map[string]string{"secret://c": "gc-test-ro", "secret://a": "auth-pass-42", "secret://p": "priv-pass-42"}
	out, err := render.SNMPD{AgentXSocket: "/run/vpp/gc-agentx", Product: "Gencore NGFW test", EngineSeed: "test"}.Render(&render.Context{Config: cfg,
		Secret: func(ref string) (string, error) { return secrets[ref], nil }})
	if err != nil {
		t.Fatal(err)
	}
	conf := strings.Replace(string(out.Files[0].Content), "agentAddress udp:161,udp6:161", "agentAddress udp:127.0.0.1:1161", 1)
	must(fmt.Sprintf("cat > /tmp/gc-snmpd.conf <<'EOF'\n%sEOF\nchgrp Debian-snmp /tmp/gc-snmpd.conf; chmod 640 /tmp/gc-snmpd.conf", conf))
	stop := "pkill -x snmpd; rm -rf /tmp/gc-snmp-persist /run/vpp/gc-agentx; true"
	must(stop + "; mkdir -p /tmp/gc-snmp-persist; chown Debian-snmp: /tmp/gc-snmp-persist")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", stop).Run() })
	// As the installer's drop-in starts it: this file only, net-snmp's interface modules left out.
	if o, err := exec.CommandContext(ctx, "docker", "exec", "-d", "-e", "SNMP_PERSISTENT_DIR=/tmp/gc-snmp-persist", "-e", "MIBS=", ctr, "sh", "-c",
		"/usr/sbin/snmpd -f -Lf /tmp/gc-snmpd.log -u Debian-snmp -g Debian-snmp -I -smux,mteTrigger,mteTriggerConf,ifTable,ifXTable,interfaces -C -c /tmp/gc-snmpd.conf").CombinedOutput(); err != nil {
		t.Fatalf("snmpd: %v %s", err, o)
	}
	agentx := filepath.Join(filepath.Dir(sock), "gc-agentx")

	idx, err := OpenIndexStore(filepath.Join(t.TempDir(), "ifindex.json"))
	if err != nil {
		t.Fatal(err)
	}
	src := func(ctx context.Context) ([]VarBind, error) {
		inv, err := vpp.Inventory(ctx)
		if err != nil {
			return nil, err
		}
		ctrs, err := stats.InterfaceCounters(ctx)
		if err != nil {
			return nil, err
		}
		return IFMIB(DataplaneRows(inv, ctrs, ports, cfg), func(n string) int32 { i, _ := idx.Index(n); return i }), nil
	}
	sctx, sstop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		New(Options{Socket: agentx, Subtrees: IFMIBTrees, Source: src, MaxAge: 100 * time.Millisecond}).Run(sctx)
		close(done)
	}()
	t.Cleanup(func() { sstop(); <-done })

	v2 := "snmpwalk -v2c -c gc-test-ro -On -Oq 127.0.0.1:1161 "
	var walk string
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(300 * time.Millisecond) {
		walk, _ = sh(v2 + "1.3.6.1.2.1.31.1.1.1.1")
		if strings.Contains(walk, "eth1") {
			break
		}
		if time.Now().After(deadline) {
			log, _ := sh("cat /tmp/gc-snmpd.log")
			t.Fatalf("ifName never served: %s\nsnmpd: %s", walk, log)
		}
	}
	// Only the data plane's interfaces: net-snmp's own interface tables are off.
	if lines := strings.Count(walk, "\n") + 1; lines != 1 {
		t.Fatalf("ifName has other rows: %s", walk)
	}
	i, _ := idx.Index("eth1")
	n := strconv.Itoa(int(i))
	get := func(prefix, oid string) string {
		t.Helper()
		out := must(prefix + " " + oid + "." + n)
		f := strings.Fields(out)
		return strings.Trim(strings.Join(f[1:], " "), `"`)
	}
	g2 := "snmpget -v2c -c gc-test-ro -On -Oqv 127.0.0.1:1161"
	if a := must(g2 + " 1.3.6.1.2.1.31.1.1.1.18." + n); strings.Trim(a, `"`) != "uplink to core" {
		t.Fatalf("ifAlias %q", a)
	}
	if typ := must(g2 + " 1.3.6.1.2.1.2.2.1.3." + n); typ != "6" {
		t.Fatalf("ifType %q", typ)
	}
	before, _ := strconv.ParseUint(must(g2+" 1.3.6.1.2.1.31.1.1.1.6."+n), 10, 64)
	must("ip netns exec h1 ip addr replace 10.0.1.2/24 dev veth-ap; ip netns exec h1 ping -c 5 -i 0.2 -s 1000 -W 1 10.0.1.1 >/dev/null")
	time.Sleep(300 * time.Millisecond)
	after, _ := strconv.ParseUint(must(g2+" 1.3.6.1.2.1.31.1.1.1.6."+n), 10, 64)
	if after < before+5*1000 {
		t.Fatalf("ifHCInOctets did not count the pings: %d → %d", before, after)
	}
	// SNMPv3 authPriv: the right passwords read, a wrong one does not.
	v3 := "snmpget -v3 -l authPriv -u monitor -a SHA-256 -A auth-pass-42 -x AES -X priv-pass-42 -On -Oqv 127.0.0.1:1161"
	if name := must(v3 + " 1.3.6.1.2.1.31.1.1.1.1." + n); strings.Trim(name, `"`) != "eth1" {
		t.Fatalf("v3 ifName %q", name)
	}
	if out, err := sh("snmpget -v3 -l authPriv -u monitor -a SHA-256 -A wrong-pass-1 -x AES -X priv-pass-42 -r 0 -t 2 127.0.0.1:1161 1.3.6.1.2.1.1.5.0"); err == nil {
		t.Fatalf("a wrong password read: %s", out)
	}
	// The view: system objects yes, the process table no; no writes.
	if loc := must(g2 + " 1.3.6.1.2.1.1.6.0"); strings.Trim(loc, `"`) != "dev container" {
		t.Fatalf("sysLocation %q", loc)
	}
	if out, _ := sh(v2 + "1.3.6.1.2.1.25.4.2.1.2"); strings.Contains(out, "snmpd") {
		t.Fatalf("the process table is visible: %s", out)
	}
	if out, err := sh("snmpset -v2c -c gc-test-ro 127.0.0.1:1161 1.3.6.1.2.1.31.1.1.1.18." + n + " s x"); err == nil {
		t.Fatalf("a set succeeded: %s", out)
	}
	_ = get
	if os.Getenv("GC_SNMP_DEBUG") != "" {
		o, _ := sh("cat /tmp/gc-snmpd.log; " + v2 + "1.3.6.1.2.1.2.2.1 | head -30; " + v2 + "1.3.6.1.2.1.25.4.2.1.2 | head -3; " + v2 + "1.3.6.1.2.1.1")
		t.Log(o)
	}
}
