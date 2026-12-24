package render

import (
	"context"
	"strings"
	"sync"
	"testing"
)

// stateRunner answers systemctl show with the given unit states and records the units asked.
type stateRunner struct {
	fakeRunner
	mu     sync.Mutex
	states map[string]string // unit → "LoadState ActiveState SubState"
	asked  []string
}

func (s *stateRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "systemctl" || len(args) == 0 || args[0] != "show" {
		return s.fakeRunner.Run(ctx, name, args...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for _, u := range args[3:] {
		s.asked = append(s.asked, u)
		st := s.states[u]
		if st == "" {
			st = "loaded active running"
		}
		f := strings.Fields(st)
		b.WriteString("Id=" + u + "\nLoadState=" + f[0] + "\nActiveState=" + f[1] + "\nSubState=" + f[2] + "\n\n")
	}
	return []byte(b.String()), nil
}

// TestServicesHealth reproduces the chaos-test finding of 2026-12-24: the DHCP server, killed,
// stayed dead and the appliance reported ready. The check names an enabled engine that is
// failed, stopped or crash-restarting, ignores engines the configuration leaves off and units
// that are not installed.
func TestServicesHealth(t *testing.T) {
	cfg := example(t) // FRR, Kea and Unbound enabled
	run := &stateRunner{states: map[string]string{}}
	p, err := New(Options{Engines: []Engine{FRR{}, Kea{}, Unbound{}, Portal{}}, Root: t.TempDir(), Runner: run, Secret: secret, StageDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Health(context.Background()); err != nil {
		t.Fatalf("before the first apply: %v", err)
	}
	if err := p.Apply(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.EnabledUnits(), " "); got != "frr.service kea-dhcp4-server.service unbound.service" {
		t.Fatalf("enabled units = %q", got)
	}
	if err := p.Health(context.Background(), "gencore-capd.service"); err != nil {
		t.Fatalf("all running: %v", err)
	}
	run.states["kea-dhcp4-server.service"] = "loaded failed failed"
	run.states["gencore-capd.service"] = "loaded activating auto-restart"
	err = p.Health(context.Background(), "gencore-capd.service")
	if err == nil || !strings.Contains(err.Error(), "kea-dhcp4-server.service failed") || !strings.Contains(err.Error(), "gencore-capd.service crashed, restarting") {
		t.Fatalf("health = %v", err)
	}
	if strings.Contains(err.Error(), "unbound") || strings.Contains(err.Error(), "portal") {
		t.Fatalf("health names a running or disabled unit: %v", err)
	}
	// Not installed (a lab without the capture writer): skipped.
	run.states = map[string]string{"gencore-capd.service": "not-found inactive dead"}
	if err := p.Health(context.Background(), "gencore-capd.service"); err != nil {
		t.Fatalf("absent unit: %v", err)
	}
	// The configuration turns DHCP off: Kea stopped on purpose is not a fault.
	off := *cfg
	off.Network.DHCP.Server = nil
	if err := p.Apply(context.Background(), &off, cfg); err != nil {
		t.Fatal(err)
	}
	run.states = map[string]string{"kea-dhcp4-server.service": "loaded inactive dead"}
	if err := p.Health(context.Background()); err != nil {
		t.Fatalf("disabled engine reported: %v", err)
	}
}
