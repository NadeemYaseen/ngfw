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

func TestPeriods(t *testing.T) {
	kar, _ := time.LoadLocation("Asia/Karachi")
	now := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC) // Thursday 08:00 in Karachi
	cases := []struct {
		kind, from, to, label, slug string
	}{
		{"daily", "2026-12-23T00:00:00+05:00", "2026-12-24T00:00:00+05:00", "Wednesday 23 December 2026", "2026-12-23"},
		{"weekly", "2026-12-14T00:00:00+05:00", "2026-12-21T00:00:00+05:00", "Week 51: 14 Dec to 20 Dec 2026", "2026-W51"},
		{"monthly", "2026-11-01T00:00:00+05:00", "2026-12-01T00:00:00+05:00", "November 2026", "2026-11"},
	}
	for _, c := range cases {
		p, err := Previous(c.kind, now, kar)
		if err != nil {
			t.Fatal(err)
		}
		if p.From.Format(time.RFC3339) != c.from || p.To.Format(time.RFC3339) != c.to || p.Label() != c.label || p.Slug() != c.slug {
			t.Errorf("%s: %s..%s %q %q", c.kind, p.From.Format(time.RFC3339), p.To.Format(time.RFC3339), p.Label(), p.Slug())
		}
	}
	// A day with a DST change has 23 or 25 hourly bars, each with its own key.
	ber, _ := time.LoadLocation("Europe/Berlin")
	p, _ := PeriodOf("daily", time.Date(2026, 10, 25, 12, 0, 0, 0, ber), ber)
	labels, keys := p.buckets()
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k] = true
	}
	if len(labels) != 25 || len(seen) != 25 {
		t.Fatalf("fall-back day: %d bars, %d keys", len(labels), len(seen))
	}
	w, _ := PeriodOf("weekly", time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC), time.UTC) // a Sunday
	if w.From.Format("2006-01-02") != "2026-12-28" || w.Slug() != "2026-W53" {
		t.Fatalf("ISO week across the year: %s %s", w.From, w.Slug())
	}
}

func TestAddrRange(t *testing.T) {
	for in, want := range map[string][2]string{
		"10.1.2.0/23":   {"::ffff:10.1.2.0", "::ffff:10.1.3.255"},
		"192.168.1.5":   {"::ffff:192.168.1.5", "::ffff:192.168.1.5"},
		"2001:db8::/32": {"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
	} {
		lo, hi, ok := addrRange(in)
		if !ok || lo != want[0] || hi != want[1] {
			t.Errorf("%s: %s %s", in, lo, hi)
		}
	}
}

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

func TestCSVSafety(t *testing.T) {
	s := Section{Columns: []Column{{"Site", Text}, {"Traffic", Bytes}}, Rows: [][]string{{"=HYPERLINK(\"x\")", "100"}, {"ok.com", "5"}}}
	if got := string(s.CSV()); got != "Site,Traffic (bytes)\n\"'=HYPERLINK(\"\"x\"\")\",100\nok.com,5\n" {
		t.Fatalf("%q", got)
	}
	if groupDigits("1234567") != "1,234,567" || groupDigits("123") != "123" {
		t.Fatal(groupDigits("1234567"))
	}
}
