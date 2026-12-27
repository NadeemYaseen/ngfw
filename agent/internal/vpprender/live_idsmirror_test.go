package vpprender

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vppapi/tapv2"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveIDSMirrorGSO runs the real Suricata (GENCORE_SURICATA_IMAGE, as TestLiveIPSSuricata)
// on the SPAN mirror of a VPP without gsteer (ADR-0033) with the configuration the agent
// renders. The test host keeps TSO on, so a 6,000-byte write leaves it as one TCP super-frame:
// VPP drops those on a TAP without GSO, and Suricata missed what they carried. On the GSO TAP
// (IDS-11) the super-frame reaches Suricata whole and a rule matching its end alerts. The test
// starts from the TAP an earlier agent made without GSO, which the commit replaces.
func TestLiveIDSMirrorGSO(t *testing.T) {
	image := os.Getenv("GENCORE_SURICATA_IMAGE")
	if image == "" {
		t.Skip("GENCORE_SURICATA_IMAGE not set (tools/vpp-dev/suricata-image.sh)")
	}
	ctx, vpp, _, _ := liveHosts(t, true)
	if s, err := vpp.SteerStatus(ctx); err == nil && s != nil {
		t.Skip("this VPP has gsteer, which IDS mode uses instead of the mirror (start one with gsteer disabled)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if out := sh("ip netns exec h1 ethtool -K veth-ap tso on gso on >/dev/null && echo ok"); out != "ok" {
		t.Fatalf("tso on h1: %s", out)
	}
	// The TAP an agent before IDS-11 made, without GSO: the commit replaces it.
	if _, err := tapv2.NewServiceClient(vpp.conn).TapCreateV3(ctx, &tapv2.TapCreateV3{ID: idsTapID, UseRandomMac: true, NumRxQueues: 1, NumTxQueues: 1,
		TxRingSz: 1024, RxRingSz: 256, HostNamespaceSet: true, HostNamespace: vpp.Netns, HostIfNameSet: true, HostIfName: IDSHostIf, Tag: IDSTag}); err != nil {
		t.Fatal(err)
	}
	if st, err := vpp.Dump(ctx); err != nil || !st.IDS.Enabled || !st.IDS.NoGSO {
		t.Fatalf("old TAP not read back as without GSO: %+v %v", st.IDS, err)
	}
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "watch", Mode: "ids"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "watch"}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	st, err := vpp.Dump(ctx)
	if err != nil || !st.IDS.Enabled || st.IDS.NoGSO || len(st.IDS.Mirror) == 0 {
		t.Fatalf("ids mirror: %+v %v", st.IDS, err)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}

	dir := t.TempDir()
	eng := render.Suricata{EVESocket: "/run/gencore/eve.sock", AlertDir: "/cfg/alerts", ConfigDir: "/cfg", RulesDir: "/cfg/rules"}
	out, err := eng.Render(&render.Context{Config: cfg, Net: render.NewNetInfo(cfg)})
	if err != nil || !out.Enabled {
		t.Fatalf("render: %+v %v", out, err)
	}
	for _, f := range out.Files {
		if err := os.WriteFile(filepath.Join(dir, strings.TrimPrefix(f.Path, "/cfg")), f.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"rules", "alerts"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	rule := `alert tcp any any -> any 5000 (msg:"gencore gso mirror"; flow:to_server; content:"GCGSO-MARK"; sid:9005020; rev:1;)` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "rules", "local.rules"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules", "gencore.rules"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	const name = "gc-suricata-mirror-live"
	_ = exec.Command("docker", "rm", "-f", name).Run()
	if b, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", name, "--privileged", "--pid", "container:"+ctr, "--network", "none",
		"-v", dir+":/cfg", image, "sh", "-c",
		// The TAP's host end is in VPP's dataplane netns, as on the appliance: enter it through
		// VPP's process (PID 1 of the shared PID namespace).
		"mkdir -p "+render.MPMCacheDir+" /run/gencore-suricata /var/log/gencore-suricata && exec nsenter --net=/proc/1/root/run/netns/dataplane suricata -c /cfg/suricata.yaml --af-packet --set logging.outputs.0.console.enabled=yes").CombinedOutput(); err != nil {
		t.Fatalf("suricata: %v %s", err, b)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	// The rendered configuration logs to a file, not the console.
	logs := func() string {
		b, _ := exec.Command("docker", "exec", name, "sh", "-c", "cat /var/log/gencore-suricata/suricata.log 2>/dev/null").CombinedOutput()
		c, _ := exec.Command("docker", "logs", name).CombinedOutput()
		return string(c) + string(b)
	}
	for i := 0; !strings.Contains(logs(), "threads created") && !strings.Contains(logs(), "Engine started"); i++ {
		if i == 300 {
			t.Fatalf("suricata did not start:\n%s", logs())
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second) // the capture threads bind

	// One file, so nc sends it in one write and the marker leaves h1 inside one super-frame (a
	// separate small write would leave as an ordinary segment, which any TAP carries).
	got := sh(`head -c 6000 /dev/zero | tr '\0' a > /tmp/gc-gso-payload; echo GCGSO-MARK >> /tmp/gc-gso-payload
		ip netns exec h1 nc -w2 -N 10.0.2.2 5000 < /tmp/gc-gso-payload; rm -f /tmp/gc-gso-payload`)
	if !strings.Contains(got, "hi") {
		t.Fatalf("connection through VPP failed: %q", got)
	}
	var alerts []byte
	for range 100 {
		alerts = nil
		files, _ := filepath.Glob(filepath.Join(dir, "alerts", "eve-*.json"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			alerts = append(alerts, b...)
		}
		if bytes.Contains(alerts, []byte(`"signature_id":9005020`)) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !bytes.Contains(alerts, []byte(`"signature_id":9005020`)) {
		t.Fatalf("no alert for the marker at the end of the super-frame:\n%s\nsuricata:\n%s", sh("vppctl -s /run/vpp/cli.sock show errors"), logs())
	}
	// VPP sent the super-frames to the TAP rather than dropping them.
	if e := sh("vppctl -s /run/vpp/cli.sock show errors | grep 'gso disabled'"); e != "" {
		t.Fatalf("VPP dropped GSO frames on a TAP: %s", e)
	}
}
