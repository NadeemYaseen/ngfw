package render

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestZeekRender(t *testing.T) {
	cfg := example(t)
	z := Zeek{}
	out, err := z.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || out.Enabled {
		t.Fatalf("off by default: %+v %v", out, err)
	}
	cfg.Security.Zeek = appconfig.Zeek{Enabled: true}
	cfg.Policy.NATRules = append(cfg.Policy.NATRules, policy.NATRule{ID: "4e0c2a7d-3b1f-4c5e-9d8a-6f7e8d9c0b1a", Name: "masquerade",
		Enabled: true, Type: policy.NATSource, Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "wan0"}})
	out, err = z.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil || !out.Enabled || len(out.Files) != 1 || out.Files[0].Path != "/etc/gencore/zeek/gencore.zeek" {
		t.Fatalf("output = %+v %v", out, err)
	}
	golden(t, "gencore.zeek", out.Files[0].Content)
	s := string(out.Files[0].Content)
	for _, want := range []string{"redef LogAscii::use_json = T;", "redef ignore_checksums = T;", "redef Log::default_rotation_dir = \"rotated\";",
		"Conn::LOG, DNS::LOG, HTTP::LOG, SSL::LOG, Files::LOG, Notice::LOG, Weird::LOG"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// Every zone but the source-NAT egress zone (wan).
	if !strings.Contains(s, "redef Site::local_nets += { 10.20.10.0/24") || strings.Contains(s, "203.0.113.") {
		t.Errorf("local nets:\n%s", s)
	}
	// One zone only.
	cfg.Security.Zeek.Zones = []string{"dmz"}
	out, _ = z.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if s := string(out.Files[0].Content); strings.Contains(s, "10.20.10.0/24") {
		t.Errorf("zone dmz only, lan's subnet listed:\n%s", s)
	}
	// A recreated TAP asks for a restart.
	restarted := false
	z = Zeek{Recreated: func() bool { return true }, Restarted: func() { restarted = true }}
	if out, _ = z.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)}); !out.Restart || out.Applied == nil {
		t.Fatalf("recreated: %+v", out)
	}
	out.Applied()
	if !restarted {
		t.Error("Applied did not record the restart")
	}
}

func TestZeekValidate(t *testing.T) {
	cfg := example(t)
	cfg.Security.Zeek = appconfig.Zeek{Enabled: true}
	root := t.TempDir()
	z := Zeek{Binary: filepath.Join(root, "no-such-zeek")}
	out, _ := z.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	writeStaged(t, root, out)
	if err := z.Validate(context.Background(), ExecRunner{}, root, out); !errors.Is(err, ErrValidatorMissing) {
		t.Fatalf("missing binary: %v", err)
	}
	run := &fakeRunner{fail: map[string]string{"/opt/zeek/bin/zeek": "error in gencore.zeek, line 3: unknown identifier"}}
	if err := (Zeek{}).Validate(context.Background(), run, root, out); err == nil || !strings.Contains(err.Error(), "unknown identifier") {
		t.Fatalf("failing check: %v", err)
	}
	run = &fakeRunner{}
	if err := (Zeek{}).Validate(context.Background(), run, root, out); err != nil || run.has("/opt/zeek/bin/zeek -a "+filepath.Join(root, "/etc/gencore/zeek/gencore.zeek")) != 1 {
		t.Fatalf("check: %v %v", err, run.calls)
	}
}

// TestZeekValidateReal runs the rendered script through the real Zeek in a container
// (GENCORE_ZEEK_IMAGE, an image with upstream's zeek-9.0-core package, ADR-0126).
func TestZeekValidateReal(t *testing.T) {
	img := os.Getenv("GENCORE_ZEEK_IMAGE")
	if img == "" {
		t.Skip("GENCORE_ZEEK_IMAGE not set")
	}
	cfg := example(t)
	cfg.Security.Zeek = appconfig.Zeek{Enabled: true}
	out, _ := Zeek{}.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gencore.zeek"), out.Files[0].Content, 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("docker", "run", "--rm", "-v", dir+":/c:ro", img, "/opt/zeek/bin/zeek", "-a", "/c/gencore.zeek").CombinedOutput()
	if err != nil || len(strings.TrimSpace(string(b))) != 0 {
		t.Fatalf("zeek -a: %v\n%s", err, b)
	}
}

func writeStaged(t *testing.T, root string, out *Output) {
	t.Helper()
	for _, f := range out.Files {
		p := filepath.Join(root, f.Path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
