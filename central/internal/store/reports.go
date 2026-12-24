package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReportTemplateInput is what an operator sets on a fleet report template (ADR-0116).
type ReportTemplateInput struct {
	Name     string   `json:"name" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,32}$"`
	Title    string   `json:"title" jsonschema:"maxLength=100,description=Heading of the report; default the name"`
	Sections []string `json:"sections" jsonschema:"description=appliances\\, bandwidth\\, clients\\, users\\, applications\\, categories\\, sites\\, blocked\\, threats\\, vpn_users; empty = all"`
	Clients  []string `json:"clients" jsonschema:"description=Client addresses or networks (CIDR)"`
	Users    []string `json:"users"`
	Zones    []string `json:"zones"`
	Top      int      `json:"top" jsonschema:"minimum=1,maximum=100,default=10"`
	Formats  []string `json:"formats" jsonschema:"description=pdf and/or csv; default pdf"`
	// GroupID scopes the report to a device group (null: the whole fleet); DeviceIDs narrows it
	// further to listed devices.
	GroupID   *string  `json:"group_id"`
	DeviceIDs []string `json:"device_ids"`
	Schedule  string   `json:"schedule" jsonschema:"enum=,enum=daily,enum=weekly,enum=monthly,description=Empty = on demand only"`
	Timezone  string   `json:"timezone" jsonschema:"description=IANA time zone of the periods; default UTC"`
	// ChannelIDs are alerting email channels; their recipients receive the report.
	ChannelIDs []string `json:"channel_ids"`
	Paused     bool     `json:"paused"`
}

// ReportTemplate is a stored template with its delivery state.
type ReportTemplate struct {
	ID string `json:"id"`
	ReportTemplateInput
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	LastPeriod    string     `json:"last_period" jsonschema:"description=Slug of the last period mailed"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	LastSentAt    *time.Time `json:"last_sent_at"`
	LastError     string     `json:"last_error"`
}

const reportCols = `id::text, name, title, sections, clients, users, zones, top, formats, group_id::text, device_ids::text[],
	schedule, timezone, channel_ids::text[], paused, created_by, created_at, updated_at, last_period, last_attempt_at, last_sent_at, last_error`

func scanReport(r pgx.Row) (ReportTemplate, error) {
	var t ReportTemplate
	err := r.Scan(&t.ID, &t.Name, &t.Title, &t.Sections, &t.Clients, &t.Users, &t.Zones, &t.Top, &t.Formats, &t.GroupID, &t.DeviceIDs,
		&t.Schedule, &t.Timezone, &t.ChannelIDs, &t.Paused, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &t.LastPeriod, &t.LastAttemptAt, &t.LastSentAt, &t.LastError)
	return t, mapErr(err)
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// ListReportTemplates lists the templates by name.
func (s *Store) ListReportTemplates(ctx context.Context) ([]ReportTemplate, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+reportCols+` FROM report_templates ORDER BY name`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []ReportTemplate{}
	for rows.Next() {
		t, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetReportTemplate returns one template.
func (s *Store) GetReportTemplate(ctx context.Context, id string) (ReportTemplate, error) {
	return scanReport(s.pool.QueryRow(ctx, `SELECT `+reportCols+` FROM report_templates WHERE id = $1`, id))
}

// CreateReportTemplate stores a template; lastPeriod is the period before its first delivery.
func (s *Store) CreateReportTemplate(ctx context.Context, in ReportTemplateInput, lastPeriod, by string) (ReportTemplate, error) {
	return scanReport(s.pool.QueryRow(ctx, `INSERT INTO report_templates (name, title, sections, clients, users, zones, top, formats,
		group_id, device_ids, schedule, timezone, channel_ids, paused, created_by, last_period)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::uuid, $10::uuid[], $11, $12, $13::uuid[], $14, $15, $16) RETURNING `+reportCols,
		in.Name, in.Title, orEmpty(in.Sections), orEmpty(in.Clients), orEmpty(in.Users), orEmpty(in.Zones), in.Top, orEmpty(in.Formats),
		in.GroupID, orEmpty(in.DeviceIDs), in.Schedule, in.Timezone, orEmpty(in.ChannelIDs), in.Paused, by, lastPeriod))
}

// UpdateReportTemplate replaces a template's settings. A non-empty lastPeriod restarts its
// schedule (the schedule or the time zone changed); the delivery error is cleared.
func (s *Store) UpdateReportTemplate(ctx context.Context, id string, in ReportTemplateInput, lastPeriod string) (ReportTemplate, error) {
	return scanReport(s.pool.QueryRow(ctx, `UPDATE report_templates SET name = $2, title = $3, sections = $4, clients = $5, users = $6,
		zones = $7, top = $8, formats = $9, group_id = $10::uuid, device_ids = $11::uuid[], schedule = $12, timezone = $13,
		channel_ids = $14::uuid[], paused = $15, updated_at = now(), last_error = '',
		last_period = CASE WHEN $16 = '' THEN last_period ELSE $16 END
		WHERE id = $1 RETURNING `+reportCols,
		id, in.Name, in.Title, orEmpty(in.Sections), orEmpty(in.Clients), orEmpty(in.Users), orEmpty(in.Zones), in.Top, orEmpty(in.Formats),
		in.GroupID, orEmpty(in.DeviceIDs), in.Schedule, in.Timezone, orEmpty(in.ChannelIDs), in.Paused, lastPeriod))
}

// DeleteReportTemplate removes a template.
func (s *Store) DeleteReportTemplate(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM report_templates WHERE id = $1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return mapErr(err)
}

// RecordReportDelivery stores the outcome of a scheduled delivery of period (errMsg "": sent).
// at the scheduler's time. A success advances last_period; a failure keeps it, so the period
// is retried.
func (s *Store) RecordReportDelivery(ctx context.Context, id, period, errMsg string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE report_templates SET last_attempt_at = $4, last_error = $3,
		last_period = CASE WHEN $3 = '' THEN $2 ELSE last_period END,
		last_sent_at = CASE WHEN $3 = '' THEN $4 ELSE last_sent_at END
		WHERE id = $1`, id, period, errMsg, at)
	return mapErr(err)
}
