package vpprender

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveIPSSuricata runs the real Suricata (the packaged build, in the image of
// tools/vpp-dev/suricata-image.sh named by GENCORE_SURICATA_IMAGE) inline over the memif
// transport (IDS-03, ADR-0099), with the configuration the agent renders:
//   - one memif, two Suricata threads: VPP takes Suricata's two queues;
//   - a drop rule stops its connections over IPv4 and IPv6 and is logged, others pass;
//   - connections spread over both queues;
//   - fail-closed drops while Suricata is stopped, and a restarted Suricata reconnects.
func TestLiveIPSSuricata(t *testing.T) {
	image := os.Getenv("GENCORE_SURICATA_IMAGE")
	if image == "" {
		t.Skip("GENCORE_SURICATA_IMAGE not set (tools/vpp-dev/suricata-image.sh)")
	}
	if runtime.NumCPU() < 6 {
		t.Skip("needs 6 CPUs: VPP's three and Suricata's three")
	}
	ctx, vpp, _, _ := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	if s, err := vpp.SteerStatus(ctx); err != nil || s == nil {
		t.Skipf("this VPP has no gsteer: %v", err)
	}
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	vppctl := func(cmd string) string { return sh("vppctl -s /run/vpp/cli.sock " + cmd) }
	if strings.Contains(vppctl("show node gsteer-ip6-input"), "unknown") {
		t.Skip("this VPP's gsteer predates IPv6 steering and the one-memif transport (ADR-0098, ADR-0099)")
	}
	// IPv6 on the hosts; no TSO/GSO, so that the test traffic is inspected (gsteer passes GSO
	// frames uninspected, which af_packet makes of local TCP).
	if out := sh(`ip -n h1 addr add 2001:db8:1::2/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr add 2001:db8:2::2/64 dev veth-bp nodad; ip -n h2 -6 route replace default via 2001:db8:2::1
		ip netns exec h1 ethtool -K veth-ap tso off gso off >/dev/null; ip netns exec h2 ethtool -K veth-bp tso off gso off >/dev/null; echo ok`); !strings.HasSuffix(out, "ok") {
		t.Fatalf("hosts: %s", out)
	}
	t.Cleanup(func() {
		_ = sh("ip -n h1 -6 addr flush dev veth-ap scope global; ip -n h2 -6 addr flush dev veth-bp scope global; " +
			"ip netns exec h1 ethtool -K veth-ap tso on gso on >/dev/null; ip netns exec h2 ethtool -K veth-bp tso on gso on >/dev/null; true")
	})

	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24", "2001:db8:2::1/64"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "prevent", Mode: "ips"}}
	cfg.Security.IPSFailClosed = true
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "prevent"},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }, IPSMemif: true})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}

	// Suricata's files as the agent renders them, under /cfg in its container; VPP's workers
	// are on CPUs 1 and 2 (tools/vpp-dev), Suricata's on the last two.
	dir := t.TempDir()
	n := runtime.NumCPU()
	eng := render.Suricata{EVESocket: "/run/gencore/eve.sock", AlertDir: "/cfg/alerts", ConfigDir: "/cfg", RulesDir: "/cfg/rules",
		Gsteer: func() bool { return true }, Memif: true, WorkerCPUs: []int{n - 2, n - 1}, ManagementCPU: n - 3}
	out, err := eng.Render(&render.Context{Config: cfg, Net: render.NewNetInfo(cfg)})
	if err != nil || !out.Enabled {
		t.Fatalf("render: %+v %v", out, err)
	}
	for _, f := range out.Files {
		p := filepath.Join(dir, strings.TrimPrefix(f.Path, "/cfg"))
		if err := os.WriteFile(p, f.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if y := string(out.Files[0].Content); !strings.Contains(y, "threads: 2") || strings.Contains(y, "net_memif1") {
		t.Fatalf("rendered capture:\n%s", y)
	}
	for _, d := range []string{"rules", "alerts"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rule := `drop tcp any any -> any 5013 (msg:"gencore live test drop"; flow:to_server; sid:9005013; rev:1;)` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "rules", "local.rules"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules", "gencore.rules"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	const name = "gc-suricata-live"
	start := func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		// The capabilities gencore-suricata.service bounds Suricata to (SEC-08): memif needs none
		// of them, so the profile must not be what makes it work here.
		if b, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--network", "none",
			"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--cap-add", "DAC_OVERRIDE", "--cap-add", "DAC_READ_SEARCH",
			"-v", ctr+"-run:/run/vpp", // the VPP container's socket volume (vpp-dev.sh: <name>-run)
			"-v", dir+":/cfg", image, "sh", "-c",
			"mkdir -p "+render.MPMCacheDir+" /run/gencore-suricata /var/log/gencore-suricata && exec suricata -c /cfg/suricata.yaml --dpdk").CombinedOutput(); err != nil {
			t.Fatalf("suricata: %v %s", err, b)
		}
	}
	stop := func() { _ = exec.Command("docker", "stop", "-t", "5", name).Run() }
	t.Cleanup(stop)
	healthy := func(want bool) {
		for range 300 {
			if s, err := vpp.SteerStatus(ctx); err == nil && s != nil && s.Healthy == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		t.Fatalf("healthy did not become %t\n%s\n%s", want, vppctl("show gsteer"), logs)
	}
	conn := func(fam, port string) bool {
		_ = sh("pkill -f 'nc -" + fam + " -l -N -p " + port + "'; true")
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "sh", "-c", "echo hi | nc -"+fam+" -l -N -p "+port).CombinedOutput(); err != nil {
			t.Fatalf("listener: %v %s", err, b)
		}
		time.Sleep(200 * time.Millisecond)
		dst := map[string]string{"4": "10.0.2.2", "6": "2001:db8:2::2"}[fam]
		return strings.Contains(sh("echo x | ip netns exec h1 nc -"+fam+" -w2 -N "+dst+" "+port), "hi")
	}
	t.Cleanup(func() { _ = sh("pkill -f 'nc -[46] -l'; true") })

	start()
	healthy(true)
	if m := vppctl("show memif"); !strings.Contains(m, "num-s2m-rings 2 num-m2s-rings 2") {
		t.Fatalf("memif not connected with two queues:\n%s", m)
	}
	for _, fam := range []string{"4", "6"} {
		if !conn(fam, "5011") {
			t.Fatalf("IPv%s does not pass Suricata:\n%s", fam, vppctl("show gsteer"))
		}
		if conn(fam, "5013") {
			t.Fatalf("IPv%s: a connection Suricata drops passes", fam)
		}
	}
	// The drop is logged for both families (the alert spool: Suricata's rotated EVE files).
	var alerts []byte
	for range 50 {
		alerts = nil
		files, _ := filepath.Glob(filepath.Join(dir, "alerts", "eve-*.json"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			alerts = append(alerts, b...)
		}
		if bytes.Contains(alerts, []byte(`"dest_ip":"10.0.2.2"`)) && bytes.Contains(alerts, []byte(`"dest_ip":"2001:0db8:0002`)) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !bytes.Contains(alerts, []byte(`"signature_id":9005013`)) || !bytes.Contains(alerts, []byte(`"dest_ip":"10.0.2.2"`)) ||
		!bytes.Contains(alerts, []byte(`"dest_ip":"2001:0db8:0002`)) {
		t.Fatalf("drops not logged for both families:\n%s", alerts)
	}

	// Connections spread over both queues: the VPP worker that owns a flow sends on its queue,
	// and gdpi spreads flows over the workers by their hash.
	for k := range 16 {
		_ = conn("4", strconv.Itoa(5100+k))
	}
	if qs := memifQueuesUsed(vppctl("show memif memif4092/0")); qs < 2 {
		t.Fatalf("one queue carried all connections:\n%s", vppctl("show memif memif4092/0"))
	}

	// Stopped: fail-closed drops; restarted: Suricata reconnects and traffic passes again.
	stop()
	healthy(false)
	if conn("4", "5011") {
		t.Fatal("traffic passes while Suricata is stopped (fail-closed)")
	}
	start()
	healthy(true)
	if !conn("4", "5011") || !conn("6", "5011") {
		t.Fatal("traffic does not pass after Suricata restarted")
	}
	t.Log(vppctl("show gsteer | head -14"))
}

// memifQueuesUsed counts the master-to-slave rings (VPP, the memif server, to Suricata) that
// carried packets, from show memif: Suricata advances head to offer free slots, VPP advances
// tail as it sends.
func memifQueuesUsed(show string) int {
	n := 0
	for _, m := range regexp.MustCompile(`master-to-slave ring \d+:\r?\n[^\n]*\n\s*head \d+ tail (\d+)`).FindAllStringSubmatch(show, -1) {
		if m[1] != "0" {
			n++
		}
	}
	return n
}
