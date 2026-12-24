package render

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestSuricataGolden(t *testing.T) {
	cfg := example(t)
	cfg.Security.IPSProfiles[0].Mode = "ids"
	cfg.Security.IPSProfiles[0].Suppress = []uint32{2210044, 2013028, 2210044}
	cfg.Policy.Rules[0].Enabled = true // lan to internet, profile balanced
	cfg.Policy.NATRules = append(cfg.Policy.NATRules, policy.NATRule{ID: "4e0c2a7d-3b1f-4c5e-9d8a-6f7e8d9c0b1a", Name: "masquerade",
		Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "wan0"}})
	s := Suricata{EVESocket: "/run/gencore/eve.sock"}
	out, err := s.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || len(out.Files) != 3 || string(out.Files[2].Content) != "GENCORE_SURICATA_CAPTURE=--af-packet\n" {
		t.Fatalf("output = %+v", out)
	}
	golden(t, "suricata.yaml", out.Files[0].Content)
	if got := string(out.Files[1].Content); !strings.Contains(got, "sig_id 2013028\n") || strings.Count(got, "2210044") != 1 {
		t.Fatalf("threshold.config:\n%s", got)
	}
	// Per-host suppressions (ADR-0105): one line per address; a gid of 0 means rules (1).
	cfg.Security.Suppressions = []appconfig.Suppression{
		{SID: 2100498, Note: "everywhere"},
		{SID: 2013028, Track: "by_src", IPs: []string{"10.20.10.5", "10.20.20.0/24"}},
		{SID: 2027865, GID: 1, Track: "by_either", IPs: []string{"2001:db8::1"}},
	}
	out, err = s.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"suppress gen_id 1, sig_id 2100498\n",
		"suppress gen_id 1, sig_id 2013028, track by_src, ip 10.20.10.5\n",
		"suppress gen_id 1, sig_id 2013028, track by_src, ip 10.20.20.0/24\n",
		"suppress gen_id 1, sig_id 2027865, track by_either, ip 2001:db8::1\n",
	} {
		if got := string(out.Files[1].Content); !strings.Contains(got, line) {
			t.Fatalf("threshold.config lacks %q:\n%s", line, got)
		}
	}
	// HOME_NET: the subnets of the rule's zones (lan), without the source-NAT egress zone (wan)
	// and without zones no IDS rule selects (dmz).
	if y := string(out.Files[0].Content); !strings.Contains(y, "HOME_NET: \"[10.20.10.0/24,10.20.20.0/24,2001:db8:10::/64]\"") {
		t.Fatalf("home net:\n%s", y)
	}

	// With gsteer (ADR-0035): the TAP pair in copy-mode ips; ips-mode profiles select zones too.
	cfg.Security.IPSProfiles[0].Mode = "ips"
	gs := Suricata{EVESocket: "/run/gencore/eve.sock", Gsteer: func() bool { return true }}
	out, err = gs.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || !out.Enabled {
		t.Fatalf("gsteer: %+v %v", out, err)
	}
	golden(t, "suricata-gsteer.yaml", out.Files[0].Content)
	if y := string(out.Files[0].Content); strings.Contains(y, IDSCaptureIf) || strings.Count(y, "copy-mode: ips") != 2 {
		t.Fatalf("gsteer capture:\n%s", y)
	}

	// The memif transport (IDS-03, ADR-0099): DPDK capture on one memif echoed on itself, a thread
	// (and queue) per worker CPU, pinned, --dpdk.
	ms := Suricata{EVESocket: "/run/gencore/eve.sock", Gsteer: func() bool { return true }, Memif: true, WorkerCPUs: []int{2, 3}, ManagementCPU: 1}
	out, err = ms.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || !out.Enabled {
		t.Fatalf("memif: %+v %v", out, err)
	}
	golden(t, "suricata-memif.yaml", out.Files[0].Content)
	if y := string(out.Files[0].Content); strings.Contains(y, "af-packet:") || strings.Contains(y, "net_memif1") ||
		!strings.Contains(y, "copy-iface: net_memif0") || !strings.Contains(y, "threads: 2") ||
		!strings.Contains(y, "cpu: [ 2, 3 ]") || string(out.Files[2].Content) != "GENCORE_SURICATA_CAPTURE=--dpdk\n" {
		t.Fatalf("memif capture:\n%s\n%s", y, out.Files[2].Content)
	}
	// Without DPI a flow's directions may be on different VPP workers: one queue.
	noDPI := *cfg
	noDPI.Security.DPI.Disabled = true
	out, err = ms.Render(&Context{Config: &noDPI, Net: NewNetInfo(&noDPI)})
	if y := string(out.Files[0].Content); err != nil || !strings.Contains(y, "threads: 1") || !strings.Contains(y, "cpu: [ 2 ]") {
		t.Fatalf("memif without DPI: %v\n%s", err, y)
	}

	// The EVE spool (ADR-0036): every record to rotated files, none to the socket.
	sp := Suricata{EVESocket: "/run/gencore/eve.sock", AlertDir: "/var/lib/gencore/eve-alerts"}
	out, err = sp.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || !out.Enabled {
		t.Fatalf("spool: %+v %v", out, err)
	}
	y := string(out.Files[0].Content)
	if !strings.Contains(y, "filename: /var/lib/gencore/eve-alerts/eve-%Y-%m-%d-%H%M%S.json") || strings.Count(y, "- alert:") != 1 ||
		strings.Contains(y, "unix_stream") || !strings.Contains(y, "        - dns") {
		t.Fatalf("spool outputs:\n%s", y)
	}
	// The fields the agent maps are only in Suricata's extended TLS and HTTP records.
	if !strings.Contains(y, "        - tls:\n            extended: yes\n") || !strings.Contains(y, "        - http:\n            extended: yes\n") {
		t.Fatalf("tls and http records not extended:\n%s", y)
	}

	// A disabled rule or a deny rule selects nothing.
	for name, mutate := range map[string]func(){
		"rule disabled": func() { cfg.Policy.Rules[0].Enabled = false },
		"deny rule":     func() { cfg.Policy.Rules[0].Action = "deny" },
	} {
		cfg = example(t)
		cfg.Security.IPSProfiles[0].Mode = "ids"
		cfg.Policy.Rules[0].Enabled = true
		mutate()
		if out, err := s.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)}); err != nil || out.Enabled {
			t.Errorf("%s: enabled=%v err=%v", name, out != nil && out.Enabled, err)
		}
	}

	cfg = example(t)
	cfg.Security.IPSProfiles[0].Mode = "ids"
	cfg.Policy.Rules[0].Enabled = true
	if _, err := (Suricata{}).Render(&Context{Config: cfg, Net: NewNetInfo(cfg)}); err == nil {
		t.Error("IDS without an EVE socket must be refused (alerts would be lost)")
	}
	if _, err := (Suricata{EVESocket: "/run/x.sock\nfilename: /etc/passwd"}).Render(&Context{Config: cfg, Net: NewNetInfo(cfg)}); err == nil {
		t.Error("a path with a newline must be refused")
	}
}

type argRunner struct {
	args []string
	ok   func(args []string) error
}

func (r *argRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	r.args = args
	return nil, r.ok(args)
}

// suricata -T must find everything it needs before the unit ever ran: an existing log directory
// (LogsDirectory is created at first start, lab run 2026-11-26) and the rule files.
func TestSuricataValidateStandsAlone(t *testing.T) {
	root := t.TempDir()
	rules := filepath.Join(t.TempDir(), "rules") // not created: no ruleset downloaded yet
	s := Suricata{EVESocket: "/run/eve.sock", RulesDir: rules}
	run := &argRunner{ok: func(args []string) error {
		for i, a := range args {
			if a == "-l" {
				if st, err := os.Stat(args[i+1]); err != nil || !st.IsDir() {
					return fmt.Errorf("log dir %s: %v", args[i+1], err)
				}
			}
			if v, ok := strings.CutPrefix(a, "default-rule-path="); ok {
				for _, f := range ruleFiles {
					if _, err := os.Stat(filepath.Join(v, f)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}}
	if err := s.Validate(context.Background(), run, root, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(run.args, "-l") {
		t.Fatalf("no -l: %v", run.args)
	}
}

// VPP recreated the capture TAPs: the pipeline restarts Suricata (a reload keeps af-packet on
// the deleted interfaces), also when the files did not change, and only once (ADR-0035).
func TestSuricataRestartsOnRecreatedCapture(t *testing.T) {
	cfg := example(t)
	cfg.Security.IPSProfiles[0].Mode = "ips"
	cfg.Policy.Rules[0].Enabled = true
	gen, ran := uint64(1), uint64(0)
	s := Suricata{EVESocket: "/run/gencore/eve.sock", RulesDir: t.TempDir(), Gsteer: func() bool { return true },
		Recreated: func() bool { return gen != ran }, Restarted: func() { ran = gen }}
	run := &fakeRunner{}
	p, err := New(Options{Engines: []Engine{s}, Root: t.TempDir(), Runner: run, StageDir: t.TempDir(), Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i, want := range []string{"restart", "start", "restart"} {
		if i == 2 {
			gen++ // VPP recreated the TAPs again, configuration unchanged
		}
		run.reset()
		if err := p.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		if run.has("systemctl "+want+" gencore-suricata.service") != 1 || run.has("systemctl reload-or-restart") != 0 {
			t.Fatalf("apply %d: want systemctl %s, calls %v", i, want, run.calls)
		}
	}
}
