package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestApplyAtStartupRetries reproduces the power-cut finding of the chaos test: the first
// startup apply fails (Unbound could not bind yet), and the agent must try again until the
// engines run, applying the configuration that is running at each attempt.
func TestApplyAtStartupRetries(t *testing.T) {
	var mu sync.Mutex
	cfgs := map[uint64]*appconfig.Config{1: {}, 2: {}}
	n := uint64(1)
	running := func() (*appconfig.Config, configstore.Version) {
		mu.Lock()
		defer mu.Unlock()
		return cfgs[n], configstore.Version{N: n}
	}
	var applied []*appconfig.Config
	calls := 0
	apply := func(_ context.Context, c *appconfig.Config) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		applied = append(applied, c)
		switch calls {
		case 1, 2:
			return errors.New("render: unbound: start unbound.service: exit status 1")
		case 3:
			n = 2 // a commit lands while the third attempt runs
		}
		return nil
	}
	done := make(chan struct{})
	go func() {
		applyAtStartup(context.Background(), slog.New(slog.DiscardHandler), running, apply, time.Millisecond, 4*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("applyAtStartup did not finish")
	}
	if calls != 4 || applied[2] != cfgs[1] || applied[3] != cfgs[2] {
		t.Fatalf("calls %d; the last attempt must apply the configuration committed meanwhile", calls)
	}
	// It stops when the agent does.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	applyAtStartup(ctx, slog.New(slog.DiscardHandler), running, func(context.Context, *appconfig.Config) error { return errors.New("down") }, time.Hour, time.Hour)
}
