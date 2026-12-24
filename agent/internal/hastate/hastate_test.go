package hastate

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMonitor(t *testing.T) {
	cfg := Config{}
	var groups []Group
	var readErr error
	var changes []string
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := New(Options{
		Config:   func() Config { return cfg },
		Read:     func(context.Context) ([]Group, error) { return groups, readErr },
		OnChange: func(prev, cur Status) { changes = append(changes, prev.State+">"+cur.State) },
		Now:      func() time.Time { return now },
	})
	ctx := context.Background()
	m.Poll(ctx)
	if s := m.Status(); s.State != Standalone || !m.Active("eth1") || len(changes) != 0 {
		t.Fatalf("standalone %+v %v", s, changes)
	}
	cfg = Config{Mode: "active-passive", Role: "secondary", Peer: "10.0.1.2", Groups: 2}
	groups = []Group{{Interface: "eth1", VRID: 7, State: "backup"}, {Interface: "eth2", VRID: 8, State: "backup"}}
	now = now.Add(time.Minute)
	m.Poll(ctx)
	if s := m.Status(); s.State != Standby || s.Role != "secondary" || !s.Since.Equal(now) || m.Active("eth1") || m.Active("") {
		t.Fatalf("standby %+v", s)
	}
	groups[0].State = "master"
	m.Poll(ctx)
	if s := m.Status(); s.State != Partial || !m.Active("eth1") || m.Active("eth2") || !m.Active("") {
		t.Fatalf("partial %+v", s)
	}
	groups[1].State = "master"
	since := now
	now = now.Add(time.Minute)
	m.Poll(ctx)
	m.Poll(ctx) // unchanged: no event, Since kept
	if s := m.Status(); s.State != Active || !m.Active("eth2") || !s.Since.Equal(now) || s.Since.Equal(since) {
		t.Fatalf("active %+v", s)
	}
	cfg.Groups = 0
	m.Poll(ctx)
	if s := m.Status(); s.State != Unknown || s.Error != errNoGroups.Error() {
		t.Fatalf("no groups %+v", s)
	}
	cfg.Groups = 2
	m.Poll(ctx)
	readErr = errors.New("VPP is not connected")
	m.Poll(ctx)
	if s := m.Status(); s.State != Unknown || s.Error == "" || m.Active("eth1") {
		t.Fatalf("unknown %+v", s)
	}
	want := []string{"standalone>standby", "standby>partial", "partial>active", "active>unknown", "unknown>active", "active>unknown"}
	if len(changes) != len(want) {
		t.Fatalf("changes %v", changes)
	}
	for i := range want {
		if changes[i] != want[i] {
			t.Fatalf("changes %v", changes)
		}
	}
}
