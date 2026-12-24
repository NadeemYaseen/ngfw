package appconfig

import (
	"strings"
	"testing"
)

func TestReportValidation(t *testing.T) {
	c := load(t)
	c.System.Notifications.Email = nil
	zone := ""
	if c.Policy != nil && len(c.Policy.Zones) > 0 {
		zone = c.Policy.Zones[0].Name
	}
	c.Telemetry.Reports = []Report{
		{Name: "weekly", Sections: []string{"bandwidth", "clients"}, Clients: []string{"10.0.0.0/24", "192.168.1.5"}, Zones: []string{zone}, Top: 20},
		{Name: "weekly", Title: "two\nlines", Sections: []string{"bogus"}, Clients: []string{"10.0.0.300"}, Zones: []string{"nowhere"},
			Top: 500, Schedule: "hourly", Formats: []string{"xls"}, To: []string{"Bob <bob@example.com>"}},
		{Name: "monthly", Schedule: "monthly"},
		{Name: "off", Schedule: "monthly", Disabled: true},
	}
	ps := Validate(c)
	mustHave(t, ps, "report.duplicate", "/telemetry/reports/1/name")
	mustHave(t, ps, "report.title", "/telemetry/reports/1/title")
	mustHave(t, ps, "report.section", "/telemetry/reports/1/sections/0")
	mustHave(t, ps, "report.client", "/telemetry/reports/1/clients/0")
	mustHave(t, ps, "report.zone", "/telemetry/reports/1/zones/0")
	mustHave(t, ps, "report.top", "/telemetry/reports/1/top")
	mustHave(t, ps, "report.schedule", "/telemetry/reports/1/schedule")
	mustHave(t, ps, "report.format", "/telemetry/reports/1/formats/0")
	mustHave(t, ps, "report.to", "/telemetry/reports/1/to/0")
	mustHave(t, ps, "report.no_mail", "/telemetry/reports/2/schedule")
	for _, p := range ps {
		if strings.HasPrefix(p.Path, "/telemetry/reports/0") || strings.HasPrefix(p.Path, "/telemetry/reports/3") {
			t.Errorf("valid report refused: %+v", p)
		}
	}
}
