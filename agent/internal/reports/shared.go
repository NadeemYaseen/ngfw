package reports

import (
	"context"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	core "github.com/gencore/ngfw/pkg/reports"
)

// The report model, generator and renderers are shared with Central (pkg/reports, ADR-0116);
// this package adds the appliance's scheduler.

type (
	// Querier runs ClickHouse statements for this appliance.
	Querier = core.Querier
	// Report is a generated report.
	Report = core.Report
	// Section is one part of a report.
	Section = core.Section
	// Column is one column of a section's table.
	Column = core.Column
	// Chart is the bandwidth chart.
	Chart = core.Chart
	// Kind of a column's values.
	Kind = core.Kind
	// Period is a report's time span.
	Period = core.Period
	// File is one CSV file.
	File = core.File
)

// Column kinds.
const (
	Text  = core.Text
	Bytes = core.Bytes
	Count = core.Count
)

// Generate builds report r of cfg (the running configuration) for p.
func Generate(ctx context.Context, q Querier, cfg *appconfig.Config, r appconfig.Report, p Period, now time.Time) (*Report, error) {
	return core.Generate(ctx, q, core.Scope{Hostname: cfg.System.Hostname, VPNZones: core.VPNZones(cfg)}, r, p, now)
}

// PeriodOf, Previous, Zip and HumanBytes are the shared helpers.
var (
	PeriodOf   = core.PeriodOf
	Previous   = core.Previous
	Zip        = core.Zip
	HumanBytes = core.HumanBytes
	VPNZones   = core.VPNZones
)
