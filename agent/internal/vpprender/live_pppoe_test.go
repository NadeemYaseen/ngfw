package vpprender

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLivePPPoE dials a PPPoE server and carries the session's traffic in VPP (DP-13, ADR-0051).
// The ISP is rp-pppoe's pppoe-server in test host h2 behind veth-b (100.64.0.1, assigning
// 100.64.7.9). The appliance side is the product path: the renderer's control tap and uplink,
// pppd with the options the pppoe engine renders and the installed hook, the session watcher
// probing the container's data-plane namespace, and the renderer adding the session. Then h1
// reaches the ISP through masquerade on pppoe0, and the session is redialled after the server
// drops it. It needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER, and a VPP whose pppoe plugin
// carries patch 0002 (tools/vpp-dev, GC_VPP_PLUGIN_OVERRIDES before the CI build has it).
func TestLivePPPoE(t *testing.T) {
	ctx, vpp, ping, tcp := liveHosts(t, false)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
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
	pidOut, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Pid}}", ctr).Output()
	if err != nil {
		t.Fatal(err)
	}
	root := "/proc/" + strings.TrimSpace(string(pidOut)) + "/root"

	// The ISP.
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "pkill -x pppoe-server; pkill -x pppd; rm -rf /run/gencore/pppoe").Run()
	})
	must(`pkill -x pppoe-server; pkill -x pppd; rm -rf /run/gencore/pppoe; sleep 1
		printf 'require-pap\nlcp-echo-interval 5\nlcp-echo-failure 3\nms-dns 100.64.0.53\n' > /etc/ppp/pppoe-server-options
		echo '"customer@isp" * "pa\"ss word" *' > /etc/ppp/pap-secrets
		ip netns exec h2 pppoe-server -I veth-bp -L 100.64.0.1 -R 100.64.7.9 -N 4 -C lab-bras`)

	// The appliance's configuration: LAN on eth1, the WAN dialled over eth2.
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2"},
	}
	cfg.Network.PPPoE = []appconfig.PPPoE{{Name: "pppoe0", Source: "eth2", Username: "customer@isp", Password: "secret://pppoe-pppoe0"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"pppoe0"}}},
		Rules: []policy.Rule{{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		NATRules: []policy.NATRule{{ID: "n1", Name: "masq", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "pppoe0"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}

	// The session watcher, looking into the container: its files, processes and namespace.
	w := pppoe.NewWatcher(root+pppoe.DefaultDir, pppoe.NetnsProbe{Path: root + "/run/netns/dataplane"})
	w.Alive = func(pid int) bool {
		_, err := sh("kill -0 " + strconv.Itoa(pid))
		return err == nil
	}
	session := func(name string) (PPPoESession, bool) {
		s, ok := w.Session(name)
		return PPPoESession{ID: s.ID, PeerMAC: s.PeerMAC, Local: s.Local, Peer: s.Peer}, ok
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }, PPPoE: session,
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(root+"/run/netns/dataplane", want, rules)
		}})
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	must("ip -n dataplane link show " + PPPoEHostIf)

	// pppd with the rendered options and the installed hooks.
	out, err := render.PPPoE{}.Render(&render.Context{Config: cfg, Secret: func(string) (string, error) { return `pa"ss word`, nil }})
	if err != nil || !out.Enabled || len(out.Files) != 1 {
		t.Fatalf("render: %v %+v", err, out)
	}
	dir := t.TempDir()
	hook, err := os.ReadFile(filepath.Join("..", "..", "..", "engines", "pppoe", "pppoe-hook"))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"gencore": out.Files[0].Content, "pppoe-hook": hook} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for src, dst := range map[string]string{"gencore": out.Files[0].Path, "pppoe-hook": "/usr/lib/gencore/pppoe-hook"} {
		must("mkdir -p " + filepath.Dir(dst))
		if b, err := exec.CommandContext(ctx, "docker", "cp", filepath.Join(dir, src), ctr+":"+dst).CombinedOutput(); err != nil {
			t.Fatalf("docker cp: %v %s", err, b)
		}
	}
	must(`chmod 0600 /etc/ppp/peers/gencore; chmod 0755 /usr/lib/gencore/pppoe-hook
		ln -sf pppoe-hook /usr/lib/gencore/pppoe-up; ln -sf pppoe-hook /usr/lib/gencore/pppoe-down`)
	if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"pppd", "call", "gencore", "nodetach", "logfile", "/tmp/pppd-client.log").CombinedOutput(); err != nil {
		t.Fatalf("pppd: %v %s", err, b)
	}

	// The agent's loop: a changed session reconciles VPP.
	waitSession := func(stage string, after time.Time) pppoe.SessionState {
		t.Helper()
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if w.Refresh() {
				if _, err := r.Resync(ctx); err != nil {
					t.Fatalf("%s: resync: %v", stage, err)
				}
			}
			if s, ok := w.Session("pppoe0"); ok && s.Since.After(after) {
				return s
			}
			time.Sleep(500 * time.Millisecond)
		}
		log, _ := sh("tail -30 /tmp/pppd-client.log; ls -la /run/gencore/pppoe; cat /run/gencore/pppoe/*.session; cat /proc/net/pppoe; ip netns exec dataplane cat /proc/net/pppoe")
		t.Fatalf("%s: no session; watcher errors %v\n%s", stage, w.Errors(), log)
		return pppoe.SessionState{}
	}
	s := waitSession("dial", time.Time{})
	t.Logf("session %d %s → %s, access concentrator %s %q, DNS %v", s.ID, s.Local, s.Peer, s.PeerMAC, s.ACName, s.DNS)
	if s.Local.String() != "100.64.7.9" || s.Peer.String() != "100.64.0.1" || s.ACName != "lab-bras" || len(s.DNS) != 1 || s.DNS[0].String() != "100.64.0.53" {
		t.Fatalf("session: %+v", s)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("VPP drifted after the session came: %v\n%s", err, plan(ops))
	}
	// The kernel's ppp0 carries the control protocols only; VPP has the address.
	if a := must("ip -n dataplane -4 -o addr show dev ppp0"); a != "" {
		t.Errorf("ppp0 kept an address: %s", a)
	}
	kernelRx := func() string {
		return must(`ip -n dataplane -s link show ppp0 | awk '/RX:/{getline; print $2}'`)
	}

	// h1 sends over a veth with checksum offload: VPP receives TCP with a partial checksum and
	// passes it on, flagged, in the PPPoE frame. A real NIC (or the kernel in front of it)
	// completes it; here the frame crosses a veth into pppoe-server's packet socket, which reads
	// it unfinished. LAN hosts on a wire send complete checksums, as h1 does without offload.
	must("ip netns exec h1 ethtool -K veth-ap tx off >/dev/null")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "ip", "netns", "exec", "h1", "ethtool", "-K", "veth-ap", "tx", "on").Run()
	})
	// The appliance's own traffic (resolver, NTP) leaves through the session too (DP-14): the
	// ISP host's address is behind the default route, which the agent mirrors into the kernel.
	appliance := func(stage string) {
		t.Helper()
		if k := must("ip -n dataplane route show proto 247"); !strings.Contains(k, "default via 100.64.0.1 dev pppoe0") {
			t.Errorf("%s: kernel default route missing: %q (%s)", stage, k, r.Status().HostRoutesError)
		}
		if _, err := sh("ip netns exec dataplane ping -c2 -W1 10.0.2.2"); err != nil {
			t.Errorf("%s: the appliance does not reach the ISP's network", stage)
		}
	}
	appliance("dialled")
	before := kernelRx()
	if !ping("h1", "100.64.0.1") {
		t.Error("h1 → ISP ping through pppoe0 failed")
	}
	if !tcp("h1", "100.64.0.1", "5001") {
		t.Error("h1 → ISP tcp/5001 through pppoe0 failed")
	}
	// The connection left masqueraded to the address the ISP assigned.
	ns, err := vpp.NATSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	masq := false
	for _, n := range ns {
		masq = masq || (n.Proto == 6 && n.Inside.Addr().String() == "10.0.1.2" && n.Remote.String() == "100.64.0.1:5001" && n.Outside.Addr().String() == "100.64.7.9")
	}
	if !masq {
		t.Errorf("no connection masqueraded to the PPPoE address: %+v", ns)
	}
	if after := kernelRx(); after != before {
		t.Errorf("session data reached the kernel's ppp0: rx packets %s → %s", before, after)
	}
	// VPP names the session interface pppoe_session<N>; the agent knows it by its tag.
	if c := must("vppctl show interface | grep -A6 '^pppoe_session'"); !strings.Contains(c, "rx packets") || !strings.Contains(c, "tx packets") {
		t.Errorf("no traffic counted on pppoe0:\n%s", c)
	}

	// The ISP drops the session (its pppd ends): pppd redials, the new session replaces the old.
	client := must("cat /run/gencore/pppoe/pppoe0.session | sed -n 's/^PID=//p'")
	must("for p in $(pgrep -x pppd); do [ $p = " + client + " ] || kill $p; done")
	s2 := waitSession("redial", s.Since)
	t.Logf("redialled: session %d", s2.ID)
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("VPP drifted after the redial: %v\n%s", err, plan(ops))
	}
	if !ping("h1", "100.64.0.1") {
		t.Error("h1 → ISP ping after the redial failed")
	}
	appliance("after the redial")

	// Disabling the connection stops nothing here (the unit does), but the control plane goes.
	cfg.Network.PPPoE[0].Disabled = true
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sh("ip -n dataplane link show " + PPPoEHostIf); err == nil {
		t.Error("control tap left after disabling PPPoE")
	}
}
