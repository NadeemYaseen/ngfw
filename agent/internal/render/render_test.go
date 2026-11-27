package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var update = flag.Bool("update", false, "rewrite golden files")

func example(t *testing.T) *appconfig.Config {
	t.Helper()
	b, err := os.ReadFile("../../../pkg/appconfig/testdata/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var c appconfig.Config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if ps := appconfig.Validate(&c); ps.HasErrors() {
		t.Fatalf("example invalid: %v", ps)
	}
	return &c
}

func secret(ref string) (string, error) {
	if ref == "secret://bgp-isp" {
		return "s3cr3t-md5", nil
	}
	return "", fmt.Errorf("unknown secret %s", ref)
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden file:\n--- got\n%s", name, got)
	}
}

func TestGoldenExample(t *testing.T) {
	cfg := example(t)
	c := &Context{Config: cfg, Secret: secret, Net: NewNetInfo(cfg)}
	for _, tc := range []struct {
		e    Engine
		file string
	}{{Kea{}, "kea-dhcp4.conf"}, {Unbound{}, "unbound.conf"}, {FRR{}, "frr.conf"}} {
		out, err := tc.e.Render(c)
		if err != nil {
			t.Fatalf("%s: %v", tc.e.Name(), err)
		}
		if !out.Enabled || len(out.Files) != 1 {
			t.Fatalf("%s output = %+v", tc.e.Name(), out)
		}
		golden(t, tc.file, out.Files[0].Content)
	}
	// Kea output is valid JSON with the expected derived values.
	out, _ := Kea{}.Render(c)
	var doc struct {
		Dhcp4 struct {
			Subnet4 []struct {
				OptionData []struct{ Name, Data string } `json:"option-data"`
				Valid      int64                         `json:"valid-lifetime"`
				Pools      []struct{ Pool string }       `json:"pools"`
			} `json:"subnet4"`
		}
	}
	if err := json.Unmarshal(out.Files[0].Content, &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Dhcp4.Subnet4[0]
	if s.Valid != 43200 || s.Pools[0].Pool != "10.20.10.100 - 10.20.10.200" {
		t.Fatalf("kea subnet = %+v", s)
	}
	dns := ""
	for _, o := range s.OptionData {
		if o.Name == "domain-name-servers" {
			dns = o.Data
		}
	}
	if dns != "10.20.10.1" {
		t.Fatalf("default DNS should be the resolver address on the interface, got %q", dns)
	}
}

func TestDisabledEngines(t *testing.T) {
	cfg := appconfig.Factory()
	c := &Context{Config: cfg, Net: NewNetInfo(cfg)}
	for _, e := range []Engine{Kea{}, Unbound{}, FRR{}} {
		out, err := e.Render(c)
		if err != nil || out.Enabled {
			t.Fatalf("%s on factory config: %+v %v", e.Name(), out, err)
		}
	}
}

func TestInjectionIsImpossible(t *testing.T) {
	cfg := example(t)
	c := &Context{Config: cfg, Secret: secret, Net: NewNetInfo(cfg)}
	// A description with a newline and FRR syntax stays on one line and loses comment markers.
	cfg.Network.Routing.BGP.Neighbors[0].Description = "isp\n router bgp 666 ! evil"
	out, err := FRR{}.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(out.Files[0].Content)
	for _, line := range strings.Split(conf, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "router bgp 666") {
			t.Fatalf("injected command became a config line:\n%s", conf)
		}
	}
	if !strings.Contains(conf, " neighbor 203.0.113.1 description isp router bgp 666 evil\n") {
		t.Fatalf("description not neutralised:\n%s", conf)
	}
	for name, mutate := range map[string]func(*appconfig.Config){
		"password with space": func(c *appconfig.Config) { c.Network.Routing.BGP.Neighbors[0].Password = "a b" },
		"unknown secret":      func(c *appconfig.Config) { c.Network.Routing.BGP.Neighbors[0].Password = "secret://nope" },
		"bad router id":       func(c *appconfig.Config) { c.Network.Routing.BGP.RouterID = "1.2.3.4\nrouter bgp 1" },
		"bad network":         func(c *appconfig.Config) { c.Network.Routing.BGP.Networks = []string{"10.0.0.0/8 route-map x"} },
		"bad hostname":        func(c *appconfig.Config) { c.System.Hostname = "fw\nlog file /etc/shadow" },
	} {
		cp := example(t)
		mutate(cp)
		if _, err := (FRR{}).Render(&Context{Config: cp, Secret: secret, Net: NewNetInfo(cp)}); err == nil {
			t.Errorf("frr: %s accepted", name)
		}
	}
	for name, mutate := range map[string]func(*appconfig.Config){
		"rpz url with space": func(c *appconfig.Config) { c.Network.DNS.Resolver.RPZ[0].URL = "https://x/ y\nserver:" },
		"rpz bad name":       func(c *appconfig.Config) { c.Network.DNS.Resolver.RPZ[0].Name = "a b" },
		"upstream injection": func(c *appconfig.Config) { c.Network.DNS.Resolver.Upstreams = []string{"1.1.1.1\nserver:"} },
		"no listen address":  func(c *appconfig.Config) { c.Network.DNS.Resolver.ListenInterfaces = []string{"eth1"} },
	} {
		cp := example(t)
		mutate(cp)
		if _, err := (Unbound{}).Render(&Context{Config: cp, Net: NewNetInfo(cp)}); err == nil {
			t.Errorf("unbound: %s accepted", name)
		}
	}
	for name, mutate := range map[string]func(*appconfig.Config){
		"pool outside subnet": func(c *appconfig.Config) { c.Network.DHCP.Server.Subnets[0].Pools = []string{"10.99.0.1-10.99.0.9"} },
		"bad mac":             func(c *appconfig.Config) { c.Network.DHCP.Server.Subnets[0].Reservations[0].MAC = "zz" },
		"bad hostname":        func(c *appconfig.Config) { c.Network.DHCP.Server.Subnets[0].Reservations[0].Hostname = "a\"b" },
	} {
		cp := example(t)
		mutate(cp)
		if _, err := (Kea{}).Render(&Context{Config: cp, Net: NewNetInfo(cp)}); err == nil {
			t.Errorf("kea: %s accepted", name)
		}
	}
}

func TestForwardLine(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1":            "forward-addr: 1.1.1.1@853",
		"9.9.9.9:8853":       "forward-addr: 9.9.9.9@8853",
		"[2620:fe::fe]:853":  "forward-addr: 2620:fe::fe@853",
		"dns.quad9.net":      "forward-host: dns.quad9.net@853",
		"dns.example.:10853": "forward-host: dns.example@10853",
	} {
		got, err := forwardLine(in, true)
		if err != nil || got != want {
			t.Errorf("forwardLine(%q) = %q %v, want %q", in, got, err, want)
		}
	}
	if got, _ := forwardLine("8.8.8.8", false); got != "forward-addr: 8.8.8.8@53" {
		t.Fatalf("plain DNS port: %s", got)
	}
	if _, err := forwardLine("host:99999", true); err == nil {
		t.Fatal("bad port accepted")
	}
}

// ---------------------------------------------------------------------------------------------
// Pipeline

type fakeRunner struct {
	mu      sync.Mutex
	calls   []string
	missing map[string]bool
	fail    map[string]string // binary → output of a failing run
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if f.missing[name] {
		return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	if out, ok := f.fail[name]; ok {
		return []byte(out), errors.New("exit status 1")
	}
	if name != "systemctl" && len(args) > 0 {
		// Validators must see the staged file.
		path := args[len(args)-1]
		if _, err := os.Stat(path); err != nil {
			return []byte("missing staged file " + path), err
		}
	}
	return nil, nil
}

func (f *fakeRunner) has(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeRunner) reset() { f.mu.Lock(); f.calls = nil; f.mu.Unlock() }

func pipeline(t *testing.T, run *fakeRunner, strict bool) (*Pipeline, string) {
	t.Helper()
	root := t.TempDir()
	p, err := New(Options{Engines: []Engine{FRR{}, Kea{}, Unbound{}}, Root: root, Runner: run, Secret: secret, Strict: strict, StageDir: t.TempDir(), Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return p, root
}

func TestDryRun(t *testing.T) {
	cfg := example(t)
	run := &fakeRunner{}
	p, _ := pipeline(t, run, false)
	ps, err := p.DryRun(context.Background(), cfg)
	if err != nil || len(ps) != 0 {
		t.Fatalf("clean dry-run = %v %v", ps, err)
	}
	if run.has("kea-dhcp4 -t ") != 1 || run.has("unbound-checkconf ") != 1 || run.has("vtysh --dryrun --inputfile ") != 1 || run.has("systemctl") != 0 {
		t.Fatalf("calls = %v", run.calls)
	}
	run = &fakeRunner{fail: map[string]string{"unbound-checkconf": "unbound.conf:12: error: syntax error"}, missing: map[string]bool{"vtysh": true}}
	p, _ = pipeline(t, run, false)
	ps, _ = p.DryRun(context.Background(), cfg)
	codes := map[string]appconfig.Severity{}
	for _, pr := range ps {
		codes[pr.Code] = pr.Severity
		if pr.Code == "engine.unbound.invalid" && (pr.Path != "/network/dns/resolver" || !strings.Contains(pr.Message, "syntax error")) {
			t.Fatalf("problem = %+v", pr)
		}
	}
	if codes["engine.unbound.invalid"] != appconfig.SeverityError || codes["engine.frr.validator_missing"] != appconfig.SeverityWarning {
		t.Fatalf("problems = %+v", ps)
	}
	p, _ = pipeline(t, run, true)
	ps, _ = p.DryRun(context.Background(), cfg)
	for _, pr := range ps {
		if pr.Code == "engine.frr.validator_missing" && pr.Severity != appconfig.SeverityError {
			t.Fatal("strict mode must make a missing validator an error")
		}
	}
	// Render errors surface as problems too.
	bad := example(t)
	bad.Network.Routing.BGP.Neighbors[0].Password = "secret://nope"
	ps, _ = p.DryRun(context.Background(), bad)
	found := false
	for _, pr := range ps {
		if pr.Code == "engine.frr.render" && pr.Path == "/network/routing" {
			found = true
		}
	}
	if !found {
		t.Fatalf("render error not reported: %+v", ps)
	}
}

// TestDryRunSkipsUnchanged: an engine whose rendered files equal those on disk (validated when
// they were applied) is not validated again; a changed one is.
func TestDryRunSkipsUnchanged(t *testing.T) {
	cfg := example(t)
	run := &fakeRunner{}
	p, _ := pipeline(t, run, true)
	ctx := context.Background()
	if err := p.Apply(ctx, cfg, cfg); err != nil {
		t.Fatal(err)
	}
	run.reset()
	if ps, err := p.DryRun(ctx, cfg); err != nil || len(ps) != 0 || run.has("kea-dhcp4 -t ")+run.has("unbound-checkconf ")+run.has("vtysh ") != 0 {
		t.Fatalf("unchanged dry-run: %v %v calls %v", ps, err, run.calls)
	}
	changed := example(t)
	changed.Network.Routing.BGP.ASN++
	run.reset()
	if _, err := p.DryRun(ctx, changed); err != nil || run.has("vtysh --dryrun ") != 1 || run.has("kea-dhcp4 -t ") != 0 {
		t.Fatalf("only the changed engine is validated: %v calls %v", err, run.calls)
	}
}

func TestApplyIdempotentAndRestore(t *testing.T) {
	cfg := example(t)
	run := &fakeRunner{}
	p, root := pipeline(t, run, true)
	ctx := context.Background()
	if err := p.Apply(ctx, cfg, cfg); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"etc/frr/frr.conf", "etc/kea/kea-dhcp4.conf", "etc/unbound/unbound.conf"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Fatalf("%s not written: %v", f, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(root, "etc/frr/frr.conf")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("frr.conf mode = %v", fi.Mode())
	}
	if run.has("systemctl reload-or-restart ") != 3 {
		t.Fatalf("reloads = %v", run.calls)
	}
	// Same config again: nothing rewritten or reloaded, units only ensured running.
	run.reset()
	if err := p.Apply(ctx, cfg, cfg); err != nil {
		t.Fatal(err)
	}
	if run.has("systemctl reload-or-restart ") != 0 || run.has("systemctl start ") != 3 {
		t.Fatalf("idempotent apply calls = %v", run.calls)
	}
	// Change the hostname; FRR reload fails → frr.conf restored, error returned.
	before, _ := os.ReadFile(filepath.Join(root, "etc/frr/frr.conf"))
	changed := example(t)
	changed.System.Hostname = "bo-fw-02"
	run.reset()
	run.fail = map[string]string{"systemctl": "Job for frr.service failed"}
	err := p.Apply(ctx, changed, cfg)
	if err == nil || !strings.Contains(err.Error(), "frr") {
		t.Fatalf("expected frr failure, got %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(root, "etc/frr/frr.conf"))
	if !bytes.Equal(before, after) {
		t.Fatal("frr.conf not restored after failed reload")
	}
	// Disabling DHCP stops Kea.
	run.fail = nil
	run.reset()
	noDHCP := example(t)
	noDHCP.Network.DHCP.Server = nil
	if err := p.Apply(ctx, noDHCP, cfg); err != nil {
		t.Fatal(err)
	}
	if run.has("systemctl stop kea-dhcp4-server.service") != 1 {
		t.Fatalf("kea not stopped: %v", run.calls)
	}
}

func TestNewRejectsDuplicates(t *testing.T) {
	if _, err := New(Options{Engines: []Engine{Kea{}, Kea{}}, Runner: &fakeRunner{}}); err == nil {
		t.Fatal("duplicate engines accepted")
	}
	if _, err := New(Options{}); err == nil {
		t.Fatal("missing runner accepted")
	}
	if err := (Systemd{Runner: &fakeRunner{}}).Stop(context.Background(), "x; rm -rf /"); err == nil {
		t.Fatal("bad unit name accepted")
	}
}

type exitErr int

func (e exitErr) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

type exitRunner struct{ code int }

func (r exitRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return []byte("Unit x.service not loaded."), exitErr(r.code)
}

func TestStopToleratesMissingUnit(t *testing.T) {
	ctx := context.Background()
	if err := (Systemd{Runner: exitRunner{5}}).Stop(ctx, "frr.service"); err != nil {
		t.Fatalf("missing unit not treated as stopped: %v", err)
	}
	if err := (Systemd{Runner: exitRunner{1}}).Stop(ctx, "frr.service"); err == nil {
		t.Fatal("stop failure swallowed")
	}
	if err := (Systemd{Runner: exitRunner{5}}).ReloadOrRestart(ctx, "frr.service"); err == nil {
		t.Fatal("reload of a missing unit accepted")
	}
}

func withIPsec(t *testing.T) *appconfig.Config {
	t.Helper()
	cfg := example(t)
	cfg.VPN.IPsec = []appconfig.IPsecConnection{
		{Name: "hq", LocalAddr: "203.0.113.2", RemoteAddr: "198.51.100.77", LocalID: "bo-fw-01.example.net", RemoteID: "C=PK, O=Gencore, CN=hq-fw",
			PSK: "secret://ipsec-hq", LocalTS: []string{"10.20.0.0/16"}, RemoteTS: []string{"10.0.0.0/16"}, Interface: "ipsec0"},
		{Name: "roadwarrior", RemoteAddr: "%any", LocalTS: []string{"10.20.10.0/24"}},
		{Name: "old", Disabled: true, RemoteAddr: "192.0.2.1"},
	}
	if ps := appconfig.Validate(cfg); ps.HasErrors() {
		t.Fatalf("ipsec example invalid: %v", ps.Errors())
	}
	return cfg
}

func ipsecSecret(ref string) (string, error) {
	if ref == "secret://ipsec-hq" {
		return `a "tricky" psk; with = signs}`, nil
	}
	return secret(ref)
}

func TestStrongSwanGolden(t *testing.T) {
	cfg := withIPsec(t)
	out, err := StrongSwan{}.Render(&Context{Config: cfg, Secret: ipsecSecret, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || out.Files[0].Mode != 0o600 {
		t.Fatalf("output = %+v", out)
	}
	golden(t, "swanctl-gencore.conf", out.Files[0].Content)
	conf := string(out.Files[0].Content)
	if strings.Contains(conf, "tricky") || strings.Contains(conf, "old {") {
		t.Fatalf("psk leaked in clear or disabled connection rendered:\n%s", conf)
	}
	// Nothing enabled → engine disabled.
	cfg.VPN.IPsec = cfg.VPN.IPsec[2:]
	if out, err := (StrongSwan{}).Render(&Context{Config: cfg, Net: NewNetInfo(cfg)}); err != nil || out.Enabled {
		t.Fatalf("only disabled connections: %+v %v", out, err)
	}
	for name, mutate := range map[string]func(*appconfig.IPsecConnection){
		"id with quote":     func(c *appconfig.IPsecConnection) { c.RemoteID = `x" } secrets { y` },
		"id with newline":   func(c *appconfig.IPsecConnection) { c.LocalID = "a\nb" },
		"bad proposal":      func(c *appconfig.IPsecConnection) { c.IKEProposal = "aes256 }" },
		"bad ts":            func(c *appconfig.IPsecConnection) { c.LocalTS = []string{"10.0.0.0/8 }"} },
		"bad tunnel if":     func(c *appconfig.IPsecConnection) { c.Interface = "tun0" },
		"short psk":         func(c *appconfig.IPsecConnection) { c.PSK = "short" },
		"remote injection":  func(c *appconfig.IPsecConnection) { c.RemoteAddr = "1.2.3.4 }" },
		"unresolved secret": func(c *appconfig.IPsecConnection) { c.PSK = "secret://missing" },
	} {
		cp := withIPsec(t)
		mutate(&cp.VPN.IPsec[0])
		if _, err := (StrongSwan{}).Render(&Context{Config: cp, Secret: ipsecSecret, Net: NewNetInfo(cp)}); err == nil {
			t.Errorf("strongswan: %s accepted", name)
		}
	}
	dup := withIPsec(t)
	dup.VPN.IPsec[1].Interface = "ipsec0"
	if _, err := (StrongSwan{}).Render(&Context{Config: dup, Secret: ipsecSecret, Net: NewNetInfo(dup)}); err == nil {
		t.Error("strongswan: two connections on one tunnel interface accepted")
	}
}
