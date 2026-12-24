package api

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/reports"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type fakeReports struct {
	got     appconfig.Report
	period  reports.Period
	sendErr error
}

func (f *fakeReports) Generate(_ context.Context, cfg *appconfig.Config, r appconfig.Report, p reports.Period) (*reports.Report, error) {
	f.got, f.period = r, p
	return &reports.Report{Name: r.Name, Title: "T", Hostname: cfg.System.Hostname, Period: p, Generated: time.Now(),
		Sections: []reports.Section{{ID: "clients", Title: "Top clients", Columns: []reports.Column{{Title: "Client"}}, Rows: [][]string{{"10.0.0.5"}}}}}, nil
}

func (f *fakeReports) SendNow(_ context.Context, name string) (reports.Period, []string, error) {
	if name != "weekly" {
		return reports.Period{}, nil, reports.ErrNotFound
	}
	p, _ := reports.PeriodOf("weekly", time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), time.UTC)
	return p, []string{"ops@example.com"}, f.sendErr
}

func (f *fakeReports) Status() []reports.Status {
	return []reports.Status{{Name: "weekly", Schedule: "weekly"}}
}

func TestReportEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	admin := env.login("admin", adminPW)
	run := ReportRunRequest{Report: appconfig.Report{Name: "adhoc", Sections: []string{"clients"}}, Period: "monthly", Date: "2026-11-15"}
	if body := aud.expect(http.MethodPost, "/api/v1/reports/run", run, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("no store: %s", body)
	}
	fr := &fakeReports{}
	env.srv.opts.Reports = fr
	pdf := aud.expect(http.MethodPost, "/api/v1/reports/run", run, 200)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || fr.got.Name != "adhoc" || fr.period.Slug() != "2026-11" {
		t.Fatalf("run: %q, period %s", pdf[:min(len(pdf), 20)], fr.period.Slug())
	}
	run.Format = "csv"
	if z := aud.expect(http.MethodPost, "/api/v1/reports/run", run, 200); !bytes.HasPrefix(z, []byte("PK")) {
		t.Fatal("csv download is not a zip")
	}
	// The template is validated as telemetry.reports would be.
	bad := ReportRunRequest{Report: appconfig.Report{Name: "x", Zones: []string{"nowhere"}}}
	if body := aud.expect(http.MethodPost, "/api/v1/reports/run", bad, 422); errCode(t, body) != "report.invalid" {
		t.Fatalf("bad template: %s", body)
	}
	if body := aud.expect(http.MethodPost, "/api/v1/reports/run", ReportRunRequest{Report: appconfig.Report{Name: "x"}, Date: "24/12"}, 400); errCode(t, body) != "request.bad_date" {
		t.Fatalf("bad date: %s", body)
	}
	// Send now needs config:write.
	aud.expect(http.MethodPost, "/api/v1/reports/weekly/send", nil, 403)
	res := decode[ReportSendResult](t, admin.expect(http.MethodPost, "/api/v1/reports/weekly/send", nil, 200))
	if res.To[0] != "ops@example.com" || res.Period != "Week 51: 14 Dec to 20 Dec 2026" {
		t.Fatalf("send: %+v", res)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/reports/nope/send", nil, 404); errCode(t, body) != "report.not_found" {
		t.Fatalf("unknown: %s", body)
	}
	fr.sendErr = reports.ErrNoMail
	if body := admin.expect(http.MethodPost, "/api/v1/reports/weekly/send", nil, 409); errCode(t, body) != "report.no_mail" {
		t.Fatalf("no mail: %s", body)
	}
	st := decode[ReportsStatus](t, aud.expect(http.MethodGet, "/api/v1/reports/status", nil, 200))
	if len(st.Reports) != 1 || st.Reports[0].Name != "weekly" {
		t.Fatalf("status %+v", st)
	}
}
