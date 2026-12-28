package notify

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/mailer"
)

type harness struct {
	n      *Notifier
	cfg    appconfig.Notifications
	checks []Check
	tuns   []Tunnel
	nets   []NetState
	mails  []mailer.Message
	pw     []string
	fail   bool
	now    time.Time
}

func newHarness() *harness {
	h := &harness{now: time.Unix(1_800_000_000, 0)}
	h.cfg = appconfig.Notifications{Email: &appconfig.EmailNotifications{Host: "smtp.example.com", Port: 587, From: "fw@example.com",
		To: []string{"noc@example.com"}, Username: "fw", Password: "secret://smtp"}}
	h.n = New(Options{
		Config:  func() (appconfig.Notifications, string) { return h.cfg, "fw1" },
		Secret:  func(ref string) (string, error) { return "pw-" + ref, nil },
		Health:  func(context.Context) []Check { return h.checks },
		Tunnels: func(context.Context) ([]Tunnel, error) { return h.tuns, nil },
		Network: func(context.Context) ([]NetState, error) { return h.nets, nil },
		Send: func(_ context.Context, c mailer.Config, pw string, m mailer.Message) error {
			if h.fail {
				return errors.New("smtp down")
			}
			h.mails = append(h.mails, m)
			h.pw = append(h.pw, pw)
			return nil
		},
		MaxPerHour: 2, Now: func() time.Time { return h.now }, Logger: slog.New(slog.DiscardHandler),
	})
	return h
}

func (h *harness) poll(times int) {
	for range times {
		h.n.PollOnce(context.Background())
	}
}

func TestTransitionsNeedTwoObservations(t *testing.T) {
	h := newHarness()
	h.checks = []Check{{Name: "vpp", OK: true}}
	h.tuns = []Tunnel{{Name: "branch", Up: true}}
	h.poll(1) // baseline: nothing to report
	h.checks = []Check{{Name: "vpp", OK: false, Error: "not connected"}}
	h.tuns = []Tunnel{{Name: "branch", Up: false}}
	h.poll(1) // seen once: a blip is not reported
	h.checks = []Check{{Name: "vpp", OK: true}}
	h.tuns = []Tunnel{{Name: "branch", Up: true}}
	h.poll(1)
	h.n.Flush(context.Background())
	if len(h.mails) != 0 {
		t.Fatalf("a one-poll blip was mailed: %+v", h.mails)
	}
	h.checks = []Check{{Name: "vpp", OK: false, Error: "not connected"}}
	h.tuns = []Tunnel{{Name: "branch", Up: false}}
	h.poll(2)
	h.n.IDSAlert(1, "ET EXPLOIT x", "203.0.113.9", "10.1.0.5")
	h.n.IDSAlert(2, "ET POLICY y", "203.0.113.9", "10.1.0.5") // below the default severity
	h.n.Flush(context.Background())
	if len(h.mails) != 1 {
		t.Fatalf("mails = %d", len(h.mails))
	}
	m := h.mails[0]
	if m.Subject != "[fw1] 3 problem(s) need attention" || !strings.Contains(m.Body, `readiness check "vpp" fails: not connected`) ||
		!strings.Contains(m.Body, `IPsec connection "branch" is down`) || !strings.Contains(m.Body, "1 critical IDS alert(s); latest: ET EXPLOIT x") ||
		strings.Contains(m.Body, "ET POLICY") || h.pw[0] != "pw-secret://smtp" {
		t.Fatalf("mail = %+v", m)
	}
	if strings.Index(m.Body, "PROBLEM") > strings.Index(m.Body, "ALERT") {
		t.Fatalf("problems must come first:\n%s", m.Body)
	}
}

func TestRateLimitAndRetry(t *testing.T) {
	h := newHarness()
	h.checks = []Check{{Name: "vpp", OK: true}}
	h.poll(1)
	flip := func(ok bool) {
		h.checks = []Check{{Name: "vpp", OK: ok, Error: "x"}}
		h.poll(2)
		h.n.Flush(context.Background())
	}
	flip(false)
	flip(true)
	flip(false) // third mail in the hour: held back
	if len(h.mails) != 2 {
		t.Fatalf("mails = %d, want 2 (limit)", len(h.mails))
	}
	h.now = h.now.Add(61 * time.Minute)
	h.fail = true
	h.n.Flush(context.Background()) // fails: kept for the next try
	h.fail = false
	h.n.Flush(context.Background())
	if len(h.mails) != 3 || !strings.Contains(h.mails[2].Body, "fails") {
		t.Fatalf("held-back event not delivered after the hour: %d mails", len(h.mails))
	}
}

func TestEventSelectionAndTest(t *testing.T) {
	h := newHarness()
	h.cfg.Events = []string{"vpn"}
	h.checks = []Check{{Name: "vpp", OK: true}}
	h.poll(1)
	h.checks = []Check{{Name: "vpp", OK: false}}
	h.poll(2)
	h.n.IDSAlert(1, "x", "a", "b")
	h.n.Flush(context.Background())
	if len(h.mails) != 0 {
		t.Fatal("unselected events were mailed")
	}
	if err := h.n.Test(context.Background(), h.cfg, "fw1"); err != nil || len(h.mails) != 1 || !strings.Contains(h.mails[0].Body, "TEST") {
		t.Fatalf("test mail: %v %d", err, len(h.mails))
	}
	if err := h.n.Test(context.Background(), appconfig.Notifications{}, "fw1"); err == nil {
		t.Fatal("test without settings succeeded")
	}
}

// TestNetworkEvents: a data port losing its link and a BGP session going down are mailed (seen
// twice, like the other states), with the BGP state; recovery is mailed; an object removed from
// the configuration is forgotten, not reported; the "network" kind can be turned off.
func TestNetworkEvents(t *testing.T) {
	h := newHarness()
	wan := NetState{Key: "link/wan", Name: `link of interface "wan"`, Up: true}
	isp := NetState{Key: "bgp/10.2.0.10", Name: "BGP session with 10.2.0.10 (ISP)", Up: true}
	h.nets = []NetState{wan, isp}
	h.poll(1)
	wan.Up, isp.Up, isp.Detail = false, false, "Active"
	h.nets = []NetState{wan, isp}
	h.poll(2)
	h.n.Flush(context.Background())
	if len(h.mails) != 1 || !strings.Contains(h.mails[0].Body, `PROBLEM    link of interface "wan" is down`) ||
		!strings.Contains(h.mails[0].Body, "PROBLEM    BGP session with 10.2.0.10 (ISP) is down (Active)") {
		t.Fatalf("down: %+v", h.mails)
	}
	wan.Up = true
	h.nets = []NetState{wan} // the BGP neighbor was removed from the configuration
	h.poll(2)
	h.now = h.now.Add(2 * time.Hour)
	h.n.Flush(context.Background())
	if len(h.mails) != 2 || !strings.Contains(h.mails[1].Body, `RECOVERED  link of interface "wan" is up again`) || strings.Contains(h.mails[1].Body, "BGP") {
		t.Fatalf("recovery: %+v", h.mails[1:])
	}
	h.cfg.Events = []string{"health"}
	wan.Up = false
	h.nets = []NetState{wan}
	h.poll(3)
	h.now = h.now.Add(2 * time.Hour)
	h.n.Flush(context.Background())
	if len(h.mails) != 2 {
		t.Fatalf("network events mailed although not selected: %+v", h.mails[2:])
	}
}

func TestSubscriberEvents(t *testing.T) {
	h := newHarness()
	h.n.Subscriber(`user "alice" reached the daily traffic quota of profile "home"; moved to "slow"`)
	h.n.Flush(context.Background())
	if len(h.mails) != 1 || !strings.Contains(h.mails[0].Body, `SUBSCRIBER user "alice" reached the daily traffic quota`) {
		t.Fatalf("mails: %+v", h.mails)
	}
	h.cfg.Events = []string{"health"}
	h.n.Subscriber("not wanted")
	h.now = h.now.Add(2 * time.Hour)
	h.n.Flush(context.Background())
	if len(h.mails) != 1 {
		t.Fatalf("subscriber events mailed although not selected: %+v", h.mails[1:])
	}
}

// ADR-0173: a licence reminder is mailed once; the licensing manager remembers it.
func TestLicenseReminder(t *testing.T) {
	h := newHarness()
	key, acked := "GC-1:expiring:30", ""
	h.n.o.License = func() (string, string) {
		if key == acked {
			return "", ""
		}
		return key, "Licence GC-1 expires in 30 days (2028-01-01). Ask Gencore for the renewal."
	}
	h.n.o.LicenseReminded = func(k string) { acked = k }
	h.poll(2)
	h.n.Flush(context.Background())
	if len(h.mails) != 1 || !strings.Contains(h.mails[0].Body, "LICENCE    Licence GC-1 expires in 30 days") || acked != key {
		t.Fatalf("mails %+v, acked %q", h.mails, acked)
	}
	// Not selected: nothing is mailed and nothing acknowledged.
	h.cfg.Events = []string{"health"}
	key = "GC-1:expiring:14"
	h.poll(1)
	h.n.Flush(context.Background())
	if len(h.mails) != 1 || acked == key {
		t.Fatalf("mailed without the license event: %d mails, acked %q", len(h.mails), acked)
	}
}
