package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/reporting"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/mailer"
	"github.com/gencore/ngfw/pkg/openapi"
	"github.com/gencore/ngfw/pkg/reports"
)

// Fleet reports (ADR-0116).

var (
	reReportName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	reZoneName   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
)

// ReportRun asks for one report: a saved template (by id) or an unsaved one, for a period.
type ReportRun struct {
	// Template is an unsaved template (preview); ignored when running a saved one.
	Template *store.ReportTemplateInput `json:"template,omitempty"`
	Period   string                     `json:"period" jsonschema:"enum=,enum=daily,enum=weekly,enum=monthly,description=Default the template's schedule\\, else weekly"`
	Date     string                     `json:"date" jsonschema:"description=A day in the period (YYYY-MM-DD\\, in the template's time zone); default the last complete period"`
	Format   string                     `json:"format" jsonschema:"enum=,enum=pdf,enum=csv,description=pdf (default) or csv (a zip of one file per section)"`
}

// ReportSent says what Send now mailed.
type ReportSent struct {
	Period   string `json:"period"`
	Channels int    `json:"channels"`
}

func (s *Server) needReports() error {
	if s.reports == nil || s.reports.CH == nil {
		return errf(http.StatusServiceUnavailable, "reports.unavailable", "%v", reporting.ErrUnavailable)
	}
	return nil
}

// validReport checks and normalises a template (ADR-0116).
func (s *Server) validReport(r *http.Request, in *store.ReportTemplateInput) error {
	bad := func(format string, a ...any) error {
		return errf(http.StatusUnprocessableEntity, "report.invalid", format, a...)
	}
	in.Name, in.Title = strings.TrimSpace(in.Name), strings.TrimSpace(in.Title)
	if !reReportName.MatchString(in.Name) {
		return bad("name: 1-32 letters, digits, - or _")
	}
	if len(in.Title) > 100 || mailer.HeaderSafe(in.Title) != in.Title {
		return bad("title: one line of at most 100 characters")
	}
	for _, list := range [][]string{in.Sections, in.Clients, in.Users, in.Zones, in.Formats, in.DeviceIDs, in.ChannelIDs} {
		if len(list) > 100 {
			return bad("lists hold at most 100 entries")
		}
	}
	for _, sec := range in.Sections {
		if !slices.Contains(reports.FleetSections, sec) {
			return bad("sections: unknown section %q (one of %s)", sec, strings.Join(reports.FleetSections, ", "))
		}
	}
	for _, c := range in.Clients {
		if _, err := netip.ParsePrefix(c); err != nil {
			if _, err := netip.ParseAddr(c); err != nil {
				return bad("clients: %q is not an address or network", c)
			}
		}
	}
	for _, u := range in.Users {
		if u == "" || len(u) > 128 {
			return bad("users: names are 1-128 characters")
		}
	}
	for _, z := range in.Zones {
		if !reZoneName.MatchString(z) {
			return bad("zones: %q is not a zone name", z)
		}
	}
	if in.Top == 0 {
		in.Top = 10
	}
	if in.Top < 1 || in.Top > 100 {
		return bad("top: 1-100")
	}
	for _, f := range in.Formats {
		if f != "pdf" && f != "csv" {
			return bad("formats: pdf or csv")
		}
	}
	if in.Schedule != "" && !slices.Contains([]string{"daily", "weekly", "monthly"}, in.Schedule) {
		return bad("schedule: daily, weekly, monthly or empty")
	}
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil || in.Timezone == "Local" {
		return bad("timezone: %q is not an IANA time zone", in.Timezone)
	}
	ctx := r.Context()
	if in.GroupID != nil {
		if !reUUID.MatchString(*in.GroupID) {
			return bad("group_id: not an id")
		}
		gs, err := s.b.ListGroups(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(gs, func(g store.Group) bool { return g.ID == *in.GroupID }) {
			return bad("group_id: no such group")
		}
	}
	for _, id := range in.DeviceIDs {
		if !reUUID.MatchString(id) {
			return bad("device_ids: %q is not an id", id)
		}
		d, err := s.b.GetDevice(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return bad("device_ids: no device %s", id)
		}
		if err != nil {
			return err
		}
		if in.GroupID != nil && (d.GroupID == nil || *d.GroupID != *in.GroupID) {
			return bad("device_ids: %s is not in the report's group", d.Name)
		}
	}
	for _, id := range in.ChannelIDs {
		if !reUUID.MatchString(id) {
			return bad("channel_ids: %q is not an id", id)
		}
		c, err := s.b.GetChannel(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return bad("channel_ids: no channel %s", id)
		}
		if err != nil {
			return err
		}
		if c.Kind != "email" {
			return bad("channel_ids: %s is a %s channel; reports go to email channels", c.Name, c.Kind)
		}
	}
	if in.Schedule != "" && !in.Paused && len(in.ChannelIDs) == 0 {
		return bad("channel_ids: a scheduled report needs an email channel")
	}
	return nil
}

// reportPeriod resolves a run's period in the template's time zone.
func reportPeriod(t store.ReportTemplateInput, kind, date string, now time.Time) (reports.Period, error) {
	if kind == "" {
		kind = t.Schedule
	}
	if kind == "" {
		kind = "weekly"
	}
	loc, err := reporting.Location(t)
	if err != nil {
		return reports.Period{}, errf(http.StatusUnprocessableEntity, "report.invalid", "timezone: %v", err)
	}
	if date == "" {
		p, err := reports.Previous(kind, now, loc)
		if err != nil {
			return p, errf(http.StatusBadRequest, "request.bad_period", "%v", err)
		}
		return p, nil
	}
	d, err := time.ParseInLocation(time.DateOnly, date, loc)
	if err != nil {
		return reports.Period{}, errf(http.StatusBadRequest, "request.bad_date", "date: YYYY-MM-DD expected")
	}
	p, err := reports.PeriodOf(kind, d, loc)
	if err != nil {
		return p, errf(http.StatusBadRequest, "request.bad_period", "%v", err)
	}
	return p, nil
}

func (s *Server) runReport(w http.ResponseWriter, r *http.Request, t store.ReportTemplateInput, run ReportRun) (any, error) {
	if err := s.needReports(); err != nil {
		return nil, err
	}
	p, err := reportPeriod(t, run.Period, run.Date, time.Now())
	if err != nil {
		return nil, err
	}
	if run.Format != "" && run.Format != "pdf" && run.Format != "csv" {
		return nil, errf(http.StatusBadRequest, "request.bad_format", "format: pdf or csv")
	}
	rep, err := s.reports.Generate(r.Context(), t, p)
	if errors.Is(err, reporting.ErrNoDevices) {
		return nil, errf(http.StatusConflict, "report.no_devices", "%v", err)
	}
	if err != nil {
		return nil, errf(http.StatusBadGateway, "reports.query_failed", "%v", err)
	}
	body, name, ctype := rep.PDF(), rep.FileBase()+".pdf", "application/pdf"
	if run.Format == "csv" {
		body, name, ctype = reports.Zip(rep.CSVFiles()), rep.FileBase()+"-csv.zip", "application/zip"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	return nil, nil
}

func (s *Server) reportRoutes() []Route {
	file := map[string]any{"description": "The report", "content": map[string]any{
		"application/pdf": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}},
		"application/zip": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}},
	}}
	idP := []openapi.Param{idParam}
	return []Route{
		{Method: "GET", Path: "/api/v1/report-templates", ID: "report_templates.list", Tag: "reports", Summary: "List fleet report templates with their delivery state", MinRole: RoleAuditor, Response: []store.ReportTemplate{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListReportTemplates(r.Context()) }},
		{Method: "POST", Path: "/api/v1/report-templates", ID: "report_templates.create", Tag: "reports", Summary: "Create a fleet report template", MinRole: RoleOperator, Audit: true,
			Request: store.ReportTemplateInput{}, Response: store.ReportTemplate{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in store.ReportTemplateInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := s.validReport(r, &in); err != nil {
					return nil, err
				}
				t, err := s.b.CreateReportTemplate(r.Context(), in, reporting.FirstPeriod(in, time.Now()), principal(r.Context()).Name)
				if errors.Is(err, store.ErrConflict) {
					return nil, errf(http.StatusConflict, "report.duplicate", "a report named %q exists", in.Name)
				}
				return t, err
			}},
		{Method: "GET", Path: "/api/v1/report-templates/{id}", ID: "report_templates.get", Tag: "reports", Summary: "Get a fleet report template", MinRole: RoleAuditor, Params: idP, Response: store.ReportTemplate{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return s.b.GetReportTemplate(r.Context(), id)
			}},
		{Method: "PUT", Path: "/api/v1/report-templates/{id}", ID: "report_templates.update", Tag: "reports", Summary: "Replace a fleet report template (a new schedule or time zone starts with the next period)", MinRole: RoleOperator, Audit: true,
			Params: idP, Request: store.ReportTemplateInput{}, Response: store.ReportTemplate{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var in store.ReportTemplateInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := s.validReport(r, &in); err != nil {
					return nil, err
				}
				old, err := s.b.GetReportTemplate(r.Context(), id)
				if err != nil {
					return nil, err
				}
				restart := ""
				if old.Schedule != in.Schedule || old.Timezone != in.Timezone {
					restart = reporting.FirstPeriod(in, time.Now())
				}
				t, err := s.b.UpdateReportTemplate(r.Context(), id, in, restart)
				if errors.Is(err, store.ErrConflict) {
					return nil, errf(http.StatusConflict, "report.duplicate", "a report named %q exists", in.Name)
				}
				return t, err
			}},
		{Method: "DELETE", Path: "/api/v1/report-templates/{id}", ID: "report_templates.delete", Tag: "reports", Summary: "Delete a fleet report template", MinRole: RoleOperator, Audit: true, Params: idP,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteReportTemplate(r.Context(), id)
			}},
		{Method: "POST", Path: "/api/v1/report-templates/{id}/run", ID: "report_templates.run", Tag: "reports", Summary: "Generate a saved fleet report as PDF or CSV (zip) for a period", MinRole: RoleAuditor, Audit: true,
			Params: idP, Request: ReportRun{}, RawSuccess: file, MaxBody: 64 << 10,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var run ReportRun
				if err := decode(r, &run); err != nil {
					return nil, err
				}
				t, err := s.b.GetReportTemplate(r.Context(), id)
				if err != nil {
					return nil, err
				}
				return s.runReport(w, r, t.ReportTemplateInput, run)
			}},
		{Method: "POST", Path: "/api/v1/reports/run", ID: "reports.run", Tag: "reports", Summary: "Generate an unsaved fleet report (preview) as PDF or CSV (zip)", MinRole: RoleAuditor, Audit: true,
			Request: ReportRun{}, RawSuccess: file, MaxBody: 64 << 10,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var run ReportRun
				if err := decode(r, &run); err != nil {
					return nil, err
				}
				if run.Template == nil {
					return nil, errf(http.StatusUnprocessableEntity, "report.invalid", "template: required")
				}
				t := *run.Template
				if t.Name == "" {
					t.Name = "report"
				}
				t.Schedule, t.Paused = "", true // a preview is never scheduled; channels are not needed
				if err := s.validReport(r, &t); err != nil {
					return nil, err
				}
				return s.runReport(w, r, t, run)
			}},
		{Method: "POST", Path: "/api/v1/report-templates/{id}/send", ID: "report_templates.send", Tag: "reports", Summary: "Mail a fleet report now to its email channels (the last complete period)", MinRole: RoleOperator, Audit: true,
			Params: idP, Response: ReportSent{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needReports(); err != nil {
					return nil, err
				}
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				t, err := s.b.GetReportTemplate(r.Context(), id)
				if err != nil {
					return nil, err
				}
				if len(t.ChannelIDs) == 0 {
					return nil, errf(http.StatusConflict, "report.no_channel", "the report has no email channel")
				}
				p, err := reportPeriod(t.ReportTemplateInput, "", "", time.Now())
				if err != nil {
					return nil, err
				}
				if err := s.reports.Deliver(r.Context(), t, p); err != nil {
					if errors.Is(err, reporting.ErrNoDevices) {
						return nil, errf(http.StatusConflict, "report.no_devices", "%v", err)
					}
					return nil, errf(http.StatusBadGateway, "report.not_sent", "%v", err)
				}
				return ReportSent{Period: p.Slug(), Channels: len(t.ChannelIDs)}, nil
			}},
	}
}
