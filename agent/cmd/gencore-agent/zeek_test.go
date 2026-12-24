package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
)

type unitRunner struct {
	out string
	err error
	n   int
}

func (u *unitRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	u.n++
	if name != "systemctl" || args[len(args)-1] != "gencore-zeek.service" {
		return nil, errors.New("unexpected command " + name + " " + strings.Join(args, " "))
	}
	return []byte(u.out), u.err
}

// The zeek readiness check fails only while the sensor is on and its unit does not run.
func TestZeekUnitState(t *testing.T) {
	cfg := agentcfg.Config{}
	cfg.Renderers.Enabled = true
	z := newZeekLink(cfg, slog.New(slog.DiscardHandler))
	run := &unitRunner{out: "loaded\nactive\n"}
	z.run, z.unitEvery = run, 0
	ctx := context.Background()
	if s := z.unitState(ctx); s != "active" {
		t.Fatalf("state %q", s)
	}
	run.out = "not-found\ninactive\n"
	if s := z.unitState(ctx); s != "not-installed" {
		t.Fatalf("state %q", s)
	}
	run.out = "loaded\nfailed\n"
	if s := z.unitState(ctx); s != "failed" {
		t.Fatalf("state %q", s)
	}
	// Off (no configuration store): no check, whatever the unit.
	if err := z.check(ctx); err != nil {
		t.Fatalf("off: %v", err)
	}
	if st := z.status(); st.Enabled || st.Collecting || st.Unit != "failed" || st.Interfaces == nil {
		t.Fatalf("status %+v", st)
	}
	// Cached between calls.
	z.unitEvery = 1 << 62
	n := run.n
	z.unitState(ctx)
	z.unitState(ctx)
	if run.n != n {
		t.Fatalf("systemctl ran %d more times while cached", run.n-n)
	}
	// Renderers off: the agent does not manage the unit.
	z.cfg.Renderers.Enabled = false
	if s := z.unitState(ctx); s != "" {
		t.Fatalf("renderers off: %q", s)
	}
}
