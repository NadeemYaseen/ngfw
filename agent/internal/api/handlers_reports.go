package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/reports"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// ReportsSource runs and mails reports (TEL-15, ADR-0111; nil = no local analytics store).
type ReportsSource interface {
	Generate(ctx context.Context, cfg *appconfig.Config, r appconfig.Report, p reports.Period) (*reports.Report, error)
	SendNow(ctx context.Context, name string) (reports.Period, []string, error)
	Status() []reports.Status
}

// ReportRunRequest is POST /api/v1/reports/run.
type ReportRunRequest struct {
	Report appconfig.Report `json:"report" jsonschema:"required,description=A saved template or an unsaved one (preview)"`
	Period string           `json:"period,omitempty" jsonschema:"enum=daily,enum=weekly,enum=monthly,description=Default: the report's schedule\\, else weekly"`
	// Date picks the period that contains it; default the last complete one.
	Date   string `json:"date,omitempty" jsonschema:"format=date,description=YYYY-MM-DD in the appliance's time zone; the period containing it (default: the last complete period)"`
	Format string `json:"format,omitempty" jsonschema:"enum=pdf,enum=csv,description=pdf (default) or csv (a zip of one CSV per section)"`
}

// ReportSendResult is POST /api/v1/reports/{name}/send.
type ReportSendResult struct {
	Period string   `json:"period"`
	To     []string `json:"to"`
}

// ReportsStatus is GET /api/v1/reports/status.
type ReportsStatus struct {
	Reports []reports.Status `json:"reports"`
}

func (s *Server) reportsSource() (ReportsSource, error) {
	if s.opts.Reports == nil {
		return nil, errf(http.StatusServiceUnavailable, "analytics.unavailable", "this appliance has no local analytics store")
	}
	return s.opts.Reports, nil
}

func (s *Server) handleReportRun(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	src, err := s.reportsSource()
	if err != nil {
		return nil, err
	}
	var req ReportRunRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	cfg, _ := s.opts.Store.Running()
	if cfg == nil {
		return nil, errf(http.StatusServiceUnavailable, "config.unavailable", "no running configuration")
	}
	// The template is checked as the configuration would check it (zones must exist, ...);
	// whether mail is set up does not matter for a download.
	trial := *cfg
	trial.Telemetry.Reports = []appconfig.Report{req.Report}
	var problems appconfig.Problems
	for _, p := range appconfig.Validate(&trial) {
		if strings.HasPrefix(p.Path, "/telemetry/reports/0") && p.Code != "report.no_mail" {
			problems = append(problems, p)
		}
	}
	if len(problems.Errors()) > 0 {
		out := errf(http.StatusUnprocessableEntity, "report.invalid", "the report has %d error(s): %s", len(problems.Errors()), problems.Errors()[0].Message)
		out.Problems = problems
		return nil, out
	}
	kind := req.Period
	if kind == "" {
		kind = req.Report.Schedule
	}
	if kind == "" {
		kind = "weekly"
	}
	loc := reports.Location(cfg)
	var p reports.Period
	if req.Date != "" {
		d, err := time.ParseInLocation(time.DateOnly, req.Date, loc)
		if err != nil {
			return nil, errf(http.StatusBadRequest, "request.bad_date", "date: YYYY-MM-DD expected")
		}
		p, err = reports.PeriodOf(kind, d, loc)
		if err != nil {
			return nil, errf(http.StatusBadRequest, "request.bad_period", "%v", err)
		}
	} else if p, err = reports.Previous(kind, time.Now(), loc); err != nil {
		return nil, errf(http.StatusBadRequest, "request.bad_period", "%v", err)
	}
	if req.Report.Name == "" {
		req.Report.Name = "report"
	}
	rep, err := src.Generate(r.Context(), cfg, req.Report, p)
	if err != nil {
		return nil, errf(http.StatusBadGateway, "analytics.query_failed", "%v", err)
	}
	var body []byte
	var name, ctype string
	switch req.Format {
	case "", "pdf":
		body, name, ctype = rep.PDF(), rep.FileBase()+".pdf", "application/pdf"
	case "csv":
		body, name, ctype = reports.Zip(rep.CSVFiles()), rep.FileBase()+"-csv.zip", "application/zip"
	default:
		return nil, errf(http.StatusBadRequest, "request.bad_format", "format: pdf or csv")
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	return responded, nil
}

func (s *Server) handleReportSend(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	src, err := s.reportsSource()
	if err != nil {
		return nil, err
	}
	p, to, err := src.SendNow(r.Context(), r.PathValue("name"))
	switch {
	case errors.Is(err, reports.ErrNotFound):
		return nil, errf(http.StatusNotFound, "report.not_found", "no saved report %q in the running configuration", r.PathValue("name"))
	case errors.Is(err, reports.ErrNoMail):
		return nil, errf(http.StatusConflict, "report.no_mail", "%v", err)
	case err != nil:
		return nil, errf(http.StatusBadGateway, "report.send_failed", "%v", err)
	}
	return ReportSendResult{Period: p.Label(), To: to}, nil
}

func (s *Server) handleReportsStatus(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	src, err := s.reportsSource()
	if err != nil {
		return nil, err
	}
	return ReportsStatus{Reports: src.Status()}, nil
}
