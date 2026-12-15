package render

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestTimesyncd(t *testing.T) {
	c := &appconfig.Config{}
	c.System.NTP.Servers = []string{"192.0.2.123", "ntp.example.org", "2001:db8::123"}
	out, err := Timesyncd{}.Render(&Context{Config: c})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out.Files[0].Content); !strings.Contains(got, "[Time]\nNTP=192.0.2.123 ntp.example.org 2001:db8::123\n") || out.Files[0].Path != TimesyncdDropIn {
		t.Fatalf("drop-in:\n%s", got)
	}
	// No servers: the distribution's.
	out, _ = Timesyncd{}.Render(&Context{Config: &appconfig.Config{}})
	if !strings.HasSuffix(string(out.Files[0].Content), "\nNTP=\n") {
		t.Fatalf("empty drop-in:\n%s", out.Files[0].Content)
	}
	// A value that would inject a line is refused.
	c.System.NTP.Servers = []string{"pool.ntp.org\nFallbackNTP=evil"}
	if _, err := (Timesyncd{}).Render(&Context{Config: c}); err == nil {
		t.Fatal("newline accepted")
	}
}

// absentUnits fails every action on its units as systemctl does for a unit not installed.
type absentUnits struct{ units map[string]bool }

func (a absentUnits) err(unit string) error {
	if a.units[unit] {
		return exitErr(systemctlNotLoaded)
	}
	return nil
}
func (a absentUnits) ReloadOrRestart(_ context.Context, u string) error { return a.err(u) }
func (a absentUnits) Restart(_ context.Context, u string) error         { return a.err(u) }
func (a absentUnits) Start(_ context.Context, u string) error           { return a.err(u) }
func (a absentUnits) Stop(_ context.Context, u string) error            { return a.err(u) }

// TestOptionalEngineAbsent: an optional engine without its unit (chrony instead of timesyncd)
// writes its file and lets the commit through; a required engine without its unit fails it.
func TestOptionalEngineAbsent(t *testing.T) {
	root := t.TempDir()
	c := &appconfig.Config{}
	c.System.NTP.Servers = []string{"192.0.2.123"}
	svc := absentUnits{units: map[string]bool{"systemd-timesyncd.service": true, "unbound.service": true}}
	p, err := New(Options{Engines: []Engine{Timesyncd{}}, Root: root, Runner: &fakeRunner{}, Services: svc, StageDir: t.TempDir(), Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(context.Background(), c, nil); err != nil {
		t.Fatalf("optional engine without its unit: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, TimesyncdDropIn)); err != nil || !strings.Contains(string(b), "NTP=192.0.2.123") {
		t.Fatalf("drop-in not written: %v %s", err, b)
	}
	// Unchanged files: the start of the absent unit is not an error either.
	if err := p.Apply(context.Background(), c, nil); err != nil {
		t.Fatalf("second apply: %v", err)
	}

	c.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"lan"}}
	c.Network.Interfaces = []appconfig.Interface{{Name: "lan", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.0.1/24"}}}}
	p, _ = New(Options{Engines: []Engine{Unbound{}}, Root: t.TempDir(), Runner: &fakeRunner{}, Services: svc, StageDir: t.TempDir(), Logger: slog.New(slog.DiscardHandler)})
	if err := p.Apply(context.Background(), c, nil); err == nil {
		t.Fatal("required engine without its unit applied")
	}
}
