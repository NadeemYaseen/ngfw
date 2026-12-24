package reports

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/mailer"
	"github.com/gencore/ngfw/pkg/policy"
)

// fakeQuery answers every query with no rows, and records them.
type fakeQuery struct {
	mu  sync.Mutex
	sql []string
}

func (f *fakeQuery) Query(_ context.Context, sql string, params map[string]string, dst any) error {
	f.mu.Lock()
	f.sql = append(f.sql, sql)
	f.mu.Unlock()
	return json.Unmarshal([]byte("[]"), dst)
}

func TestScheduler(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 30, 0, 0, time.UTC) // Monday 00:30 UTC
	cfg := &appconfig.Config{System: appconfig.System{Hostname: "fw1",
		Notifications: appconfig.Notifications{Email: &appconfig.EmailNotifications{Host: "smtp.example.com", Port: 587, From: "fw@example.com", To: []string{"ops@example.com"}, Password: "secret://smtp"}}},
		Policy: &policy.Policy{Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "vpn", Interfaces: []string{"wg0"}}}},
		VPN:    appconfig.VPN{WireGuard: []appconfig.WireGuardInterface{{Name: "wg0"}}},
	}
	cfg.Telemetry.Reports = []appconfig.Report{
		{Name: "weekly", Title: "Weekly overview", Schedule: "weekly", Formats: []string{"pdf", "csv"}, To: []string{"boss@example.com"}},
		{Name: "adhoc"},
	}
	var sent []mailer.Message
	var sentTo [][]string
	q := &fakeQuery{}
	state := filepath.Join(t.TempDir(), "reports", "state.json")
	opts := Options{Query: q, Running: func() *appconfig.Config { return cfg }, StateFile: state,
		Secret: func(ref string) (string, error) { return "pw-of-" + ref, nil },
		Send: func(_ context.Context, c mailer.Config, pw string, m mailer.Message) error {
			if pw != "pw-of-secret://smtp" {
				t.Errorf("password %q", pw)
			}
			sent, sentTo = append(sent, m), append(sentTo, c.To)
			return nil
		},
		Now: func() time.Time { return now }}
	s := NewScheduler(opts)
	ctx := context.Background()

	// A new schedule starts with the next period: last week is not sent.
	s.Tick(ctx)
	if len(sent) != 0 {
		t.Fatalf("sent at creation: %d", len(sent))
	}
	// The next week ends Monday 28th 00:00; due an hour later.
	now = time.Date(2026, 12, 28, 0, 59, 0, 0, time.UTC)
	s.Tick(ctx)
	if len(sent) != 0 {
		t.Fatal("sent before the delay")
	}
	now = now.Add(2 * time.Minute)
	// A restart in between keeps the state.
	s = NewScheduler(opts)
	s.Tick(ctx)
	s.Tick(ctx)
	if len(sent) != 1 || sentTo[0][0] != "boss@example.com" {
		t.Fatalf("sent %d to %v", len(sent), sentTo)
	}
	m := sent[0]
	if m.Subject != "[fw1] Weekly report: Weekly overview, Week 52: 21 Dec to 27 Dec 2026" {
		t.Fatalf("subject %q", m.Subject)
	}
	var names []string
	for _, a := range m.Attachments {
		names = append(names, a.Name)
	}
	if len(names) != 10 || names[0] != "gencore-weekly-2026-W52.pdf" || names[1] != "gencore-weekly-2026-W52-bandwidth.csv" {
		t.Fatalf("attachments %v", names)
	}
	if !strings.Contains(m.Body, "gencore-weekly-2026-W52-threats.csv") {
		t.Fatalf("body %s", m.Body)
	}
	// The VPN users section reads the VPN zone.
	if !strings.Contains(strings.Join(q.sql, "\n"), "zone IN {vpnzones:Array(String)}") {
		t.Fatal("no VPN zone query")
	}
	st := s.Status()
	if len(st) != 1 || st[0].LastPeriod != "Week 52: 21 Dec to 27 Dec 2026" || st[0].NextDue.Format(time.RFC3339) != "2027-01-04T01:00:00Z" {
		t.Fatalf("status %+v next %v", st, st[0].NextDue)
	}

	// A failure is retried after 15 minutes, and the error shown meanwhile.
	now = time.Date(2027, 1, 4, 1, 0, 0, 0, time.UTC)
	fail := true
	opts.Send = func(context.Context, mailer.Config, string, mailer.Message) error {
		if fail {
			return context.DeadlineExceeded
		}
		sent = append(sent, mailer.Message{})
		return nil
	}
	s = NewScheduler(opts)
	s.Tick(ctx)
	if st := s.Status(); st[0].LastError == "" || st[0].NextDue.Format(time.RFC3339) != "2027-01-04T01:15:00Z" {
		t.Fatalf("after failure %+v", st[0])
	}
	fail = false
	now = now.Add(10 * time.Minute)
	s.Tick(ctx)
	if len(sent) != 1 {
		t.Fatal("retried too early")
	}
	now = now.Add(6 * time.Minute)
	s.Tick(ctx)
	if len(sent) != 2 || s.Status()[0].LastError != "" {
		t.Fatalf("not retried: %d %+v", len(sent), s.Status())
	}

	// Send now: an on-demand report mails last week.
	p, to, err := s.SendNow(ctx, "adhoc")
	if err != nil || p.Kind != "weekly" || to[0] != "ops@example.com" {
		t.Fatalf("send now: %v %v %v", p, to, err)
	}
	if _, _, err := s.SendNow(ctx, "nope"); err != ErrNotFound {
		t.Fatal(err)
	}
	// A deleted report's state goes.
	cfg.Telemetry.Reports = cfg.Telemetry.Reports[1:]
	s.Tick(ctx)
	if len(s.state) != 0 {
		t.Fatalf("state kept: %v", s.state)
	}
}
