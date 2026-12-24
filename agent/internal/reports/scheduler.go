package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/mailer"
)

// Delay after a period ends before its report is mailed: the hourly summaries of its last
// hour are complete by then (flow records arrive up to the flow active timeout late).
const Delay = time.Hour

// retryAfter is the wait after a failed attempt.
const retryAfter = 15 * time.Minute

// Options configures the scheduler.
type Options struct {
	Query   Querier
	Running func() *appconfig.Config
	// Secret resolves the mail server password reference.
	Secret func(ref string) (string, error)
	// Send delivers mail (mailer.Send; tests replace it).
	Send      func(ctx context.Context, cfg mailer.Config, password string, m mailer.Message) error
	StateFile string
	Log       *slog.Logger
	Now       func() time.Time
}

// Scheduler mails scheduled reports and remembers what it sent.
type Scheduler struct {
	o     Options
	mu    sync.Mutex
	state map[string]*runState // by report name
}

type runState struct {
	Schedule    string    `json:"schedule"`
	LastTo      time.Time `json:"last_to"` // end of the last period sent (or skipped at creation)
	LastSent    time.Time `json:"last_sent,omitzero"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
}

// Status is a scheduled report's delivery state (GET /api/v1/reports/status).
type Status struct {
	Name       string     `json:"name"`
	Schedule   string     `json:"schedule"`
	LastPeriod string     `json:"last_period,omitempty" jsonschema:"description=The last period mailed"`
	LastSent   *time.Time `json:"last_sent,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	NextDue    *time.Time `json:"next_due,omitempty"`
}

// NewScheduler loads the state file (a missing or damaged one starts empty).
func NewScheduler(o Options) *Scheduler {
	if o.Send == nil {
		o.Send = mailer.Send
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	s := &Scheduler{o: o, state: map[string]*runState{}}
	if b, err := os.ReadFile(o.StateFile); err == nil {
		if err := json.Unmarshal(b, &s.state); err != nil {
			o.Log.Warn("report schedule state unreadable; starting afresh", "err", err)
			s.state = map[string]*runState{}
		}
	}
	return s
}

func (s *Scheduler) save() {
	b, _ := json.MarshalIndent(s.state, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.o.StateFile), 0o750); err == nil {
		tmp := s.o.StateFile + ".tmp"
		if err = os.WriteFile(tmp, b, 0o640); err == nil {
			err = os.Rename(tmp, s.o.StateFile)
		}
		if err != nil {
			s.o.Log.Warn("report schedule state not saved", "err", err)
		}
	}
}

// Location is the appliance's time zone (system.timezone; UTC when unset or unknown).
func Location(cfg *appconfig.Config) *time.Location {
	if cfg != nil && cfg.System.Timezone != "" {
		if l, err := time.LoadLocation(cfg.System.Timezone); err == nil {
			return l
		}
	}
	return time.UTC
}

// Run checks the schedules every minute until ctx ends.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick mails every report that is due.
func (s *Scheduler) Tick(ctx context.Context) {
	cfg := s.o.Running()
	if cfg == nil {
		return
	}
	now := s.o.Now()
	loc := Location(cfg)
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	changed := false
	for _, r := range cfg.Telemetry.Reports {
		names[r.Name] = true
		if r.Schedule == "" || r.Disabled {
			continue
		}
		p, err := Previous(r.Schedule, now, loc)
		if err != nil {
			continue
		}
		st := s.state[r.Name]
		if st == nil || st.Schedule != r.Schedule {
			// A new schedule starts with the next period: the one just ended is not sent.
			s.state[r.Name] = &runState{Schedule: r.Schedule, LastTo: p.To}
			changed = true
			continue
		}
		if !st.LastTo.Before(p.To) || now.Before(p.To.Add(Delay)) || now.Sub(st.LastAttempt) < retryAfter {
			continue
		}
		st.LastAttempt = now
		changed = true
		to, err := s.deliver(ctx, cfg, r, p, now)
		if err != nil {
			st.LastError = err.Error()
			s.o.Log.Warn("report not mailed", "report", r.Name, "period", p.Slug(), "err", err)
			continue
		}
		st.LastTo, st.LastSent, st.LastError = p.To, now, ""
		s.o.Log.Info("report mailed", "report", r.Name, "period", p.Slug(), "to", strings.Join(to, ", "))
	}
	for name := range s.state { // forget deleted reports
		if !names[name] {
			delete(s.state, name)
			changed = true
		}
	}
	if changed {
		s.save()
	}
}

// SendNow mails the previous period of a saved report at once (it does not change the
// schedule's state).
func (s *Scheduler) SendNow(ctx context.Context, name string) (Period, []string, error) {
	cfg := s.o.Running()
	if cfg == nil {
		return Period{}, nil, errors.New("no running configuration")
	}
	i := slices.IndexFunc(cfg.Telemetry.Reports, func(r appconfig.Report) bool { return r.Name == name })
	if i < 0 {
		return Period{}, nil, ErrNotFound
	}
	r := cfg.Telemetry.Reports[i]
	kind := r.Schedule
	if kind == "" {
		kind = "weekly"
	}
	now := s.o.Now()
	p, err := Previous(kind, now, Location(cfg))
	if err != nil {
		return Period{}, nil, err
	}
	to, err := s.deliver(ctx, cfg, r, p, now)
	return p, to, err
}

// ErrNotFound is returned for a report name not in the running configuration.
var ErrNotFound = errors.New("no such report")

// ErrNoMail is returned when no mail server is configured.
var ErrNoMail = errors.New("no mail server: set it under System › Notifications")

func (s *Scheduler) deliver(ctx context.Context, cfg *appconfig.Config, r appconfig.Report, p Period, now time.Time) ([]string, error) {
	e := cfg.System.Notifications.Email
	if e == nil {
		return nil, ErrNoMail
	}
	to := r.To
	if len(to) == 0 {
		to = e.To
	}
	rep, err := Generate(ctx, s.o.Query, cfg, r, p, now)
	if err != nil {
		return nil, err
	}
	pw := ""
	if e.Password != "" {
		if s.o.Secret == nil {
			return nil, errors.New("mail password cannot be resolved")
		}
		if pw, err = s.o.Secret(e.Password); err != nil {
			return nil, fmt.Errorf("mail password: %w", err)
		}
	}
	m := Mail(rep, r.Formats)
	return to, s.o.Send(ctx, mailer.Config{Host: e.Host, Port: e.Port, From: e.From, To: to, Username: e.Username, TLS: e.TLS}, pw, m)
}

// Mail is the report as a message with its files attached (formats: pdf, csv; default pdf).
func Mail(rep *Report, formats []string) mailer.Message {
	if len(formats) == 0 {
		formats = []string{"pdf"}
	}
	kind := map[string]string{"daily": "Daily", "weekly": "Weekly", "monthly": "Monthly"}[rep.Period.Kind]
	m := mailer.Message{
		Subject: fmt.Sprintf("[%s] %s report: %s, %s", rep.Hostname, kind, rep.Title, rep.Period.Label()),
		Time:    rep.Generated,
	}
	var body strings.Builder
	fmt.Fprintf(&body, "%s report \"%s\" of the Gencore NGFW appliance %s\nPeriod: %s (%s)\n\n",
		kind, rep.Title, rep.Hostname, rep.Period.Label(), rep.Period.Loc)
	for _, kv := range rep.Filters {
		fmt.Fprintf(&body, "%s: %s\n", kv[0], kv[1])
	}
	for _, kv := range rep.Summary {
		fmt.Fprintf(&body, "  %-20s %s\n", kv[0]+":", kv[1])
	}
	body.WriteString("\nAttached:\n")
	if slices.Contains(formats, "pdf") {
		m.Attachments = append(m.Attachments, mailer.Attachment{Name: rep.FileBase() + ".pdf", ContentType: "application/pdf", Data: rep.PDF()})
	}
	if slices.Contains(formats, "csv") {
		for _, f := range rep.CSVFiles() {
			m.Attachments = append(m.Attachments, mailer.Attachment{Name: f.Name, ContentType: f.Type, Data: f.Data})
		}
	}
	for _, a := range m.Attachments {
		fmt.Fprintf(&body, "  %s\n", a.Name)
	}
	fmt.Fprintf(&body, "\nSent %s by gencore-agent. Change or stop it under Reports on the appliance.\n", rep.Generated.UTC().Format(time.RFC3339))
	m.Body = body.String()
	return m
}

// Status reports each scheduled report's delivery state.
func (s *Scheduler) Status() []Status {
	cfg := s.o.Running()
	if cfg == nil {
		return nil
	}
	now := s.o.Now()
	loc := Location(cfg)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Status{}
	for _, r := range cfg.Telemetry.Reports {
		if r.Schedule == "" || r.Disabled {
			continue
		}
		st := Status{Name: r.Name, Schedule: r.Schedule}
		if rs := s.state[r.Name]; rs != nil && rs.Schedule == r.Schedule {
			if !rs.LastSent.IsZero() {
				t := rs.LastSent
				st.LastSent = &t
				if p, err := PeriodOf(r.Schedule, rs.LastTo.Add(-time.Hour), loc); err == nil {
					st.LastPeriod = p.Label()
				}
			}
			st.LastError = rs.LastError
			next, _ := PeriodOf(r.Schedule, rs.LastTo, loc)
			due := next.To.Add(Delay)
			if p, err := Previous(r.Schedule, now, loc); err == nil && rs.LastTo.Before(p.To) {
				due = p.To.Add(Delay) // an overdue period (e.g. after a failure) is next
				if rs.LastError != "" {
					due = rs.LastAttempt.Add(retryAfter)
				}
			}
			st.NextDue = &due
		} else if p, err := PeriodOf(r.Schedule, now, loc); err == nil {
			due := p.To.Add(Delay)
			st.NextDue = &due
		}
		out = append(out, st)
	}
	return out
}
