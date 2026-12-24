package vpprender

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestRenderCustomApps(t *testing.T) {
	got := string(RenderCustomApps([]appconfig.CustomApp{
		{Name: "Payroll", Hosts: []string{"payroll.example.com", "cdn.example.net"}, Ports: []string{"tcp:8443"}},
		{Name: "Branch", Prefixes: []string{"203.0.113.0/24", "2001:db8:10::/48"}, Ports: []string{"udp:5000-5010"}},
	}))
	want := "# Gencore custom applications (security.dpi.custom_apps), written by gencore-agent (ADR-0120).\n" +
		`host:"payroll.example.com",host:"cdn.example.net",tcp:8443@Payroll` + "\n" +
		`ip:203.0.113.0/24,ipv6:[2001:db8:10::]/48,udp:5000-5010@Branch` + "\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func customAppsConfig(apps ...appconfig.CustomApp) *appconfig.Config {
	deny := policy.Rule{ID: "c1", Name: "no payroll", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"payroll"}, Action: policy.ActionDeny}
	cfg := appConfig(deny)
	cfg.Policy.AppObjects = append(cfg.Policy.AppObjects, policy.AppObject{Name: "payroll", Apps: []string{"Payroll"}})
	cfg.Security.DPI.CustomApps = apps
	return cfg
}

func TestCustomApps(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	payroll := appconfig.CustomApp{Name: "Payroll", Hosts: []string{"payroll.example.com"}}
	cfg := customAppsConfig(payroll)

	st, probs := CompileWith(cfg, fwPorts, CompileOptions{})
	if probs.HasErrors() || st.CustomApps.ID == 0 || st.CustomApps.N != 1 || len(st.CustomApps.Text) == 0 {
		t.Fatalf("compile: %v %+v", probs, st.CustomApps)
	}

	// Loaded before the rule that names the application, and not again while unchanged.
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	load := slices.IndexFunc(fake.Ops, func(o Op) bool { return o.Kind == OpLoadCustomApps })
	rule := slices.IndexFunc(fake.Ops, func(o Op) bool { return o.Kind == OpSetAppRule })
	if load < 0 || rule < 0 || load > rule {
		t.Fatalf("custom applications must load before the app rules: %v", fake.Ops)
	}
	if s, _ := fake.Dump(ctx); s.CustomApps.ID != st.CustomApps.ID || s.CustomApps.N != 1 {
		t.Fatalf("not loaded: %+v", s.CustomApps)
	}
	fake.Ops = nil
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(fake.Ops, func(o Op) bool { return o.Kind == OpLoadCustomApps }) {
		t.Fatal("reloaded unchanged custom applications")
	}

	// A change reloads.
	payroll.Hosts = append(payroll.Hosts, "pay.example.org")
	cfg = customAppsConfig(payroll)
	fake.Ops = nil
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fake.Ops, func(o Op) bool { return o.Kind == OpLoadCustomApps }) {
		t.Fatal("a changed set was not loaded")
	}

	// Drift: VPP restarted without them; the next pass loads them again.
	fake.st.CustomApps = CustomApps{}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if s, _ := fake.Dump(ctx); s.CustomApps.ID == 0 {
		t.Fatal("drift not repaired")
	}

	// None configured: unloaded.
	if err := r.Apply(ctx, appConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if s, _ := fake.Dump(ctx); s.CustomApps.ID != 0 {
		t.Fatalf("not unloaded: %+v", s.CustomApps)
	}

	// DPI off: nothing to load.
	off := customAppsConfig(payroll)
	off.Security.DPI.Disabled = true
	off.Policy.Rules = nil
	if st, _ := CompileWith(off, fwPorts, CompileOptions{}); st.CustomApps.ID != 0 {
		t.Fatalf("DPI off: %+v", st.CustomApps)
	}
}

func TestCustomAppsOldGDPI(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	fake.st.NoCustomApps = true
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	err := r.Apply(context.Background(), customAppsConfig(appconfig.CustomApp{Name: "Payroll", Hosts: []string{"payroll.example.com"}}), nil)
	if err == nil {
		t.Fatal("custom applications on a gdpi without them must fail the commit")
	}
	if probs, ok := err.(appconfig.Problems); ok && !hasCode(probs, "dataplane.custom_apps_unsupported") {
		t.Fatalf("problem: %v", err)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dpi", "custom-protocols.txt")
	for _, s := range []string{"first\n", "second\n"} {
		if err := writeFileAtomic(p, []byte(s)); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil || string(b) != s {
			t.Fatalf("%q %v", b, err)
		}
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode: %v %v", fi.Mode(), err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("temporary files left: %v", ents)
	}
}
