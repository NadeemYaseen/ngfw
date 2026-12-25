// Package reporting runs Central's fleet reports (ADR-0116): it resolves a template's scope to
// devices, generates the report with the shared generator (pkg/reports) from Central's
// ClickHouse, and mails scheduled reports through alerting email channels.
package reporting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/mailer"
	"github.com/gencore/ngfw/pkg/reports"
)

const (
	// Delay is how long after a period ends its report is mailed (late flow records).
	Delay = time.Hour
	// RetryAfter is the wait after a failed delivery.
	RetryAfter = 15 * time.Minute
	leaderKey  = 0x7265706f7274 // "report"
)

// Store is what reporting needs from PostgreSQL.
type Store interface {
	ListReportTemplates(ctx context.Context) ([]store.ReportTemplate, error)
	RecordReportDelivery(ctx context.Context, id, period, errMsg string, at time.Time) error
	ListDevices(ctx context.Context, f store.DeviceFilter) ([]store.Device, error)
	ListGroups(ctx context.Context) ([]store.Group, error)
	DesiredConfig(ctx context.Context, deviceID string, withDoc bool) (store.ConfigVersion, error)
	GetChannel(ctx context.Context, id string) (store.AlertChannel, error)
	TryLeader(ctx context.Context, key int64) (release func(), ok bool, err error)
	ForEachTenant(ctx context.Context, fn func(ctx context.Context, tenantID string) error) error
}

// Service generates and delivers fleet reports.
type Service struct {
	St  Store
	CH  reports.Querier // nil: no telemetry store, reports are unavailable
	Box *seal.Box
	Log *slog.Logger
	// Send delivers a mail (default mailer.Send; tests replace it).
	Send func(ctx context.Context, cfg mailer.Config, password string, m mailer.Message) error
	// Now is the clock (tests).
	Now func() time.Time
}

// ErrUnavailable means Central has no telemetry store.
var ErrUnavailable = errors.New("reports need the telemetry store (GENCORE_CENTRAL_CLICKHOUSE_URL)")

// ErrNoDevices means the template's scope holds no appliance.
var ErrNoDevices = errors.New("no appliance is in the report's scope")

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log.With("component", "reporting")
}

// Location is the template's time zone (UTC when empty).
func Location(t store.ReportTemplateInput) (*time.Location, error) {
	if t.Timezone == "" {
		return time.UTC, nil
	}
	return time.LoadLocation(t.Timezone)
}

// Scope resolves a template's devices now: the listed devices, or the group's (or every)
// non-pending device.
func (s *Service) Scope(ctx context.Context, t store.ReportTemplateInput) (reports.Scope, error) {
	f := store.DeviceFilter{}
	if t.GroupID != nil {
		f.GroupID = *t.GroupID
	}
	devs, err := s.St.ListDevices(ctx, f)
	if err != nil {
		return reports.Scope{}, err
	}
	sc := reports.Scope{DeviceNames: map[string]string{}}
	zones := map[string]bool{}
	for _, d := range devs {
		if d.Status == "pending" || (len(t.DeviceIDs) > 0 && !slices.Contains(t.DeviceIDs, d.ID)) {
			continue
		}
		sc.Devices = append(sc.Devices, d.ID)
		sc.DeviceNames[d.ID] = d.Name
		if v, err := s.St.DesiredConfig(ctx, d.ID, true); err == nil && len(v.Document) > 0 {
			var cfg appconfig.Config
			if json.Unmarshal(v.Document, &cfg) == nil {
				for _, z := range reports.VPNZones(&cfg) {
					zones[z] = true
				}
			}
		}
	}
	if len(sc.Devices) == 0 {
		return sc, ErrNoDevices
	}
	sort.Strings(sc.Devices)
	for z := range zones {
		sc.VPNZones = append(sc.VPNZones, z)
	}
	sort.Strings(sc.VPNZones)
	where := "the fleet"
	if t.GroupID != nil {
		if gs, err := s.St.ListGroups(ctx); err == nil {
			for _, g := range gs {
				if g.ID == *t.GroupID {
					where = "group " + g.Name
				}
			}
		}
	}
	if len(sc.Devices) == 1 {
		sc.Hostname = sc.DeviceNames[sc.Devices[0]] + " (" + where + ")"
	} else {
		sc.Hostname = fmt.Sprintf("%d appliances in %s", len(sc.Devices), where)
	}
	return sc, nil
}

// Generate builds template t's report for period p.
func (s *Service) Generate(ctx context.Context, t store.ReportTemplateInput, p reports.Period) (*reports.Report, error) {
	if s.CH == nil {
		return nil, ErrUnavailable
	}
	sc, err := s.Scope(ctx, t)
	if err != nil {
		return nil, err
	}
	r := appconfig.Report{Name: t.Name, Title: t.Title, Sections: t.Sections, Clients: t.Clients, Users: t.Users, Zones: t.Zones, Top: t.Top}
	return reports.Generate(ctx, s.CH, sc, r, p, s.now())
}

// Attachments renders a report in the template's formats (default pdf).
func Attachments(rep *reports.Report, formats []string) []mailer.Attachment {
	if len(formats) == 0 {
		formats = []string{"pdf"}
	}
	var out []mailer.Attachment
	if slices.Contains(formats, "pdf") {
		out = append(out, mailer.Attachment{Name: rep.FileBase() + ".pdf", ContentType: "application/pdf", Data: rep.PDF()})
	}
	if slices.Contains(formats, "csv") {
		for _, f := range rep.CSVFiles() {
			out = append(out, mailer.Attachment{Name: f.Name, ContentType: "text/csv", Data: f.Data})
		}
	}
	return out
}

// Deliver generates t's report for p and mails it through each of its email channels. It
// fails if any channel fails (the period is then retried for all of them).
func (s *Service) Deliver(ctx context.Context, t store.ReportTemplate, p reports.Period) error {
	if len(t.ChannelIDs) == 0 {
		return errors.New("the template has no email channel")
	}
	rep, err := s.Generate(ctx, t.ReportTemplateInput, p)
	if err != nil {
		return err
	}
	title := rep.Title
	msg := mailer.Message{
		Subject: mailer.HeaderSafe(fmt.Sprintf("[Gencore Central] Report %s: %s", title, p.Label())),
		Body: fmt.Sprintf("Report %q for %s, %s.\nGenerated %s.\n", title, rep.Hostname, p.Label(),
			rep.Generated.UTC().Format(time.RFC3339)),
		Time: s.now(), Attachments: Attachments(rep, t.Formats),
	}
	send := s.Send
	if send == nil {
		send = mailer.Send
	}
	var errs []string
	for _, id := range t.ChannelIDs {
		c, err := s.St.GetChannel(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Sprintf("channel %s: %v", id, err))
			continue
		}
		if c.Kind != "email" {
			errs = append(errs, fmt.Sprintf("channel %s is not an email channel", c.Name))
			continue
		}
		var cfg mailer.Config
		if err := json.Unmarshal(c.Config, &cfg); err != nil {
			errs = append(errs, fmt.Sprintf("channel %s: %v", c.Name, err))
			continue
		}
		password := ""
		if c.SealedSecret() != "" {
			if s.Box == nil {
				errs = append(errs, fmt.Sprintf("channel %s: the secrets key is not configured", c.Name))
				continue
			}
			if password, err = s.Box.Open(c.SealedSecret(), c.ID); err != nil {
				errs = append(errs, fmt.Sprintf("channel %s: %v", c.Name, err))
				continue
			}
		}
		if err := send(ctx, cfg, password, msg); err != nil {
			errs = append(errs, fmt.Sprintf("channel %s: %v", c.Name, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// FirstPeriod is what a new or rescheduled template records as already handled, so that its
// first delivery is the next complete period.
func FirstPeriod(t store.ReportTemplateInput, now time.Time) string {
	if t.Schedule == "" {
		return ""
	}
	loc, err := Location(t)
	if err != nil {
		return ""
	}
	p, err := reports.Previous(t.Schedule, now, loc)
	if err != nil {
		return ""
	}
	return p.Slug()
}

// Due returns the period t should be mailed for now, if any.
func Due(t store.ReportTemplate, now time.Time) (reports.Period, bool) {
	if t.Schedule == "" || t.Paused || len(t.ChannelIDs) == 0 {
		return reports.Period{}, false
	}
	loc, err := Location(t.ReportTemplateInput)
	if err != nil {
		return reports.Period{}, false
	}
	// Only the latest complete period is ever sent: a Central that was down sends no backlog.
	p, err := reports.Previous(t.Schedule, now, loc)
	if err != nil || now.Before(p.To.Add(Delay)) {
		return reports.Period{}, false
	}
	if t.LastPeriod == p.Slug() {
		return reports.Period{}, false
	}
	if t.LastError != "" && t.LastAttemptAt != nil && now.Sub(*t.LastAttemptAt) < RetryAfter {
		return reports.Period{}, false
	}
	return p, true
}

// Tick mails every due report once.
func (s *Service) Tick(ctx context.Context) error {
	ts, err := s.St.ListReportTemplates(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, t := range ts {
		p, ok := Due(t, now)
		if !ok {
			continue
		}
		err := s.Deliver(ctx, t, p)
		msg := ""
		if err != nil {
			msg = err.Error()
			if len(msg) > 1000 {
				msg = msg[:1000]
			}
			s.log().Warn("report not mailed", "report", t.Name, "period", p.Slug(), "err", err)
		} else {
			s.log().Info("report mailed", "report", t.Name, "period", p.Slug(), "channels", len(t.ChannelIDs))
		}
		if err := s.St.RecordReportDelivery(ctx, t.ID, p.Slug(), msg, now); err != nil {
			return err
		}
	}
	return nil
}

// Run delivers scheduled reports every interval on the replica holding the reporting lock.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		release, leader, err := s.St.TryLeader(ctx, leaderKey)
		if err != nil {
			s.log().Warn("reporting leader election", "err", err)
		}
		for leader {
			// Each tenant's templates report on that tenant's devices only (ADR-0136 §7, §10).
			if err := s.St.ForEachTenant(ctx, func(ctx context.Context, _ string) error { return s.Tick(ctx) }); err != nil {
				s.log().Warn("report scheduling", "err", err)
			}
			select {
			case <-ctx.Done():
				release()
				return
			case <-t.C:
			}
		}
		if release != nil {
			release()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
