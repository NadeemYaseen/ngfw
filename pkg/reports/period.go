// Package reports builds traffic reports (ADR-0111) for one appliance or, in Central, for a
// fleet of them (ADR-0116): sections of usage, sites, blocked traffic and threats over a day,
// week or month in a time zone, read from the hourly summaries and rendered as PDF and CSV.
// Scheduling and delivery belong to the callers (the agent's and Central's schedulers).
package reports

import (
	"fmt"
	"time"
)

// Period is the time a report covers: [From, To) in Loc.
type Period struct {
	Kind     string // daily, weekly, monthly
	From, To time.Time
	Loc      *time.Location
}

// PeriodOf returns the period of kind that contains t, in loc. Weeks begin on Monday (ISO 8601).
func PeriodOf(kind string, t time.Time, loc *time.Location) (Period, error) {
	t = t.In(loc)
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	p := Period{Kind: kind, Loc: loc}
	switch kind {
	case "daily":
		p.From, p.To = day, day.AddDate(0, 0, 1)
	case "weekly":
		back := (int(day.Weekday()) + 6) % 7 // days since Monday
		p.From = day.AddDate(0, 0, -back)
		p.To = p.From.AddDate(0, 0, 7)
	case "monthly":
		p.From = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc)
		p.To = p.From.AddDate(0, 1, 0)
	default:
		return Period{}, fmt.Errorf("unknown period %q (daily, weekly or monthly)", kind)
	}
	return p, nil
}

// Previous returns the last complete period of kind before now.
func Previous(kind string, now time.Time, loc *time.Location) (Period, error) {
	cur, err := PeriodOf(kind, now, loc)
	if err != nil {
		return Period{}, err
	}
	return PeriodOf(kind, cur.From.Add(-time.Hour), loc)
}

// Label names the period for titles and file names.
func (p Period) Label() string {
	switch p.Kind {
	case "daily":
		return p.From.Format("Monday 2 January 2006")
	case "weekly":
		last := p.To.AddDate(0, 0, -1)
		_, w := p.From.ISOWeek()
		return fmt.Sprintf("Week %d: %s to %s", w, p.From.Format("2 Jan"), last.Format("2 Jan 2006"))
	default:
		return p.From.Format("January 2006")
	}
}

// Slug is the period for file names (2026-12-23, 2026-W52, 2026-12).
func (p Period) Slug() string {
	switch p.Kind {
	case "daily":
		return p.From.Format("2006-01-02")
	case "weekly":
		y, w := p.From.ISOWeek()
		return fmt.Sprintf("%d-W%02d", y, w)
	default:
		return p.From.Format("2006-01")
	}
}

// buckets are the chart's bars: hours of a day, days of a week or month.
func (p Period) buckets() (labels []string, keys []string) {
	if p.Kind == "daily" {
		for t := p.From; t.Before(p.To); t = t.Add(time.Hour) {
			labels = append(labels, t.Format("15"))
			keys = append(keys, t.UTC().Format("2006-01-02 15")) // UTC: unique across DST changes
		}
		return labels, keys
	}
	for t := p.From; t.Before(p.To); t = t.AddDate(0, 0, 1) {
		if p.Kind == "weekly" {
			labels = append(labels, t.Format("Mon 2"))
		} else {
			labels = append(labels, t.Format("2"))
		}
		keys = append(keys, t.Format("2006-01-02"))
	}
	return labels, keys
}
