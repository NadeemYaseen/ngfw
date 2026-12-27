package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

type fakeHolder struct {
	mu   sync.Mutex
	held int
}

func (h *fakeHolder) WithRunning(f func(*appconfig.Config)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.held++
	f(&appconfig.Config{})
}

type fakeRepairer struct {
	calls   chan struct{}
	drifted []string
	err     error
}

func (r *fakeRepairer) Repair(context.Context, *appconfig.Config) ([]string, error) {
	r.calls <- struct{}{}
	return r.drifted, r.err
}

type fakeBus struct {
	mu     sync.Mutex
	events []string
}

func (b *fakeBus) Publish(typ string, _ any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, typ)
}

// TestRepairEngines: the loop repairs under the commit lock at each interval and reports drift
// as an event; an error is only logged.
func TestRepairEngines(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	h := &fakeHolder{}
	r := &fakeRepairer{calls: make(chan struct{}, 4), drifted: []string{"/etc/kea/kea-dhcp4.conf"}, err: errors.New("reload failed")}
	b := &fakeBus{}
	done := make(chan struct{})
	go func() {
		repairEngines(ctx, slog.New(slog.DiscardHandler), h, r, b, 10*time.Millisecond)
		close(done)
	}()
	for range 2 {
		select {
		case <-r.calls:
		case <-time.After(5 * time.Second):
			t.Fatal("no repair")
		}
	}
	cancel()
	<-done
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) < 2 || b.events[0] != "engines.drift_repaired" {
		t.Fatalf("events %v", b.events)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held < 2 {
		t.Fatalf("held the lock %d times", h.held)
	}
}
