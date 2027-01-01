// Package retention keeps the appliance's ClickHouse data sets for the number of days the
// configuration sets (TEL-15, ADR-0110), and reports what each data set holds so the UI can
// show the disk a change needs before it is saved.
//
// A data set the configuration leaves at 0 keeps the TTL it has (from the schema or the
// installer's FLOW_RETENTION_DAYS and friends): the agent never shortens retention, and so
// never deletes data, unless an operator asked for it.
package retention

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Table is one ClickHouse table of a data set and the expression its TTL counts from.
type Table struct {
	Name string
	From string // e.g. toDateTime(ts)
}

// Dataset is a group of tables kept for the same number of days.
type Dataset struct {
	ID     string
	Tables []Table
	days   func(appconfig.Retention) int
	// ipdr data sets are kept at least Retention.IPDRDays (ADR-0183 §6).
	ipdr bool
}

// want is the TTL the configuration asks for, given the one in force; 0: leave it.
func (d Dataset) want(r appconfig.Retention, cur int) int {
	days := d.days(r)
	if d.ipdr && days < r.IPDRDays {
		if days == 0 && cur >= r.IPDRDays {
			return 0 // kept longer already: never shortened unasked
		}
		days = r.IPDRDays
	}
	return days
}

// Datasets are the configurable data sets, in display order.
var Datasets = []Dataset{
	{ID: "flows", Tables: []Table{{"flows", "toDateTime(ts)"}, {"session_ends", "toDateTime(ts)"}}, days: func(r appconfig.Retention) int { return r.FlowsDays }},
	{ID: "sessions", Tables: []Table{{"sessions", "toDateTime(start_ts)"}}, days: func(r appconfig.Retention) int { return r.SessionsDays }, ipdr: true},
	{ID: "web", Tables: []Table{{"dns_events", "toDateTime(ts)"}, {"tls_events", "toDateTime(ts)"}, {"http_events", "toDateTime(ts)"},
		{"dhcp_events", "toDateTime(ts)"}, {"dns_answers", "toDateTime(ts)"}, {"email_events", "toDateTime(ts)"}, {"file_events", "toDateTime(ts)"}, {"dns_blocks", "toDateTime(ts)"},
		{"web_requests", "toDateTime(ts)"}}, days: func(r appconfig.Retention) int { return r.WebDays }},
	{ID: "alerts", Tables: []Table{{"ids_alerts", "toDateTime(ts)"}, {"l2_events", "toDateTime(ts)"}}, days: func(r appconfig.Retention) int { return r.AlertsDays }},
	{ID: "nat", Tables: []Table{{"nat_events", "toDateTime(ts)"}}, days: func(r appconfig.Retention) int { return r.NATDays }, ipdr: true},
	// Who was logged in where, and which ports they had (ADR-0183).
	{ID: "logins", Tables: []Table{{"logins", "toDateTime(last_seen)"}, {"nat_blocks", "toDateTime(updated_at)"}, {"nat_mappings", "toDateTime(updated_at)"}, {"ipdr_gaps", "toDateTime(end_ts)"}},
		days: func(r appconfig.Retention) int { return r.LoginsDays }, ipdr: true},
	{ID: "stats", Tables: []Table{{"client_stats_1m", "ts"}, {"app_stats_1m", "ts"}, {"user_stats_1m", "ts"}, {"country_stats_1m", "ts"},
		{"dhcp_devices", "toDateTime(last_seen)"}}, days: func(r appconfig.Retention) int { return r.StatsDays }},
	{ID: "traffic", Tables: []Table{{"client_traffic_1h", "ts"}}, days: func(r appconfig.Retention) int { return r.TrafficDays }},
	{ID: "summaries", Tables: []Table{{"usage_1h", "ts"}, {"sites_1h", "ts"}, {"rule_hits_1h", "ts"}}, days: func(r appconfig.Retention) int { return r.SummaryDays }},
	{ID: "health", Tables: []Table{{"device_health", "ts"}}, days: func(r appconfig.Retention) int { return r.HealthDays }},
	// The Zeek sensor's logs (IDS-10, ADR-0126).
	{ID: "zeek", Tables: []Table{{"zeek_conn", "toDateTime(ts)"}, {"zeek_dns", "toDateTime(ts)"}, {"zeek_http", "toDateTime(ts)"}, {"zeek_ssl", "toDateTime(ts)"},
		{"zeek_files", "toDateTime(ts)"}, {"zeek_notice", "toDateTime(ts)"}, {"zeek_weird", "toDateTime(ts)"}}, days: func(r appconfig.Retention) int { return r.ZeekDays }},
}

// DatasetStatus is what a data set holds now.
type DatasetStatus struct {
	ID string `json:"id"`
	// ConfiguredDays is the configuration's value (0 = as installed).
	ConfiguredDays int `json:"configured_days"`
	// EffectiveDays is the TTL in force (the shortest of the data set's tables).
	EffectiveDays int        `json:"effective_days"`
	Bytes         uint64     `json:"bytes" jsonschema:"description=Compressed bytes on disk"`
	Rows          uint64     `json:"rows"`
	Oldest        *time.Time `json:"oldest,omitempty"`
	// BytesPerDay is the average for the days held: the basis of the estimate for another
	// retention (bytes_per_day x days).
	BytesPerDay uint64 `json:"bytes_per_day"`
}

// Status is the retention state of the analytics store.
type Status struct {
	Datasets  []DatasetStatus `json:"datasets"`
	DiskFree  uint64          `json:"disk_free" jsonschema:"description=Free bytes on ClickHouse's disk"`
	DiskTotal uint64          `json:"disk_total"`
	// Growth is how much more the data sets take once each holds its full period, at today's
	// rate. DaysToFull is when the disk would be full before that (0: it fits).
	Growth     uint64 `json:"growth"`
	DaysToFull int    `json:"days_to_full"`
	// LastError is the last failure to apply the configured retention ("" = applied).
	LastError string `json:"last_error,omitempty"`
}

// Config locates ClickHouse.
type Config struct {
	URL, Database, Username, Password string
	Client                            *http.Client
}

// Manager applies retention and reports status.
type Manager struct {
	cfg     Config
	mu      sync.Mutex
	lastErr string
}

// New returns a manager.
func New(cfg Config) *Manager {
	if cfg.Database == "" {
		cfg.Database = "gencore"
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 2 * time.Minute}
	}
	return &Manager{cfg: cfg}
}

func (m *Manager) exec(ctx context.Context, sql string) ([]byte, error) {
	q := url.Values{}
	q.Set("database", m.cfg.Database)
	q.Set("output_format_json_quote_64bit_integers", "0")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.cfg.URL, "/")+"/?"+q.Encode(), strings.NewReader(sql))
	if err != nil {
		return nil, err
	}
	if m.cfg.Username != "" {
		req.Header.Set("X-ClickHouse-User", m.cfg.Username)
		req.Header.Set("X-ClickHouse-Key", m.cfg.Password)
	}
	resp, err := m.cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clickhouse %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 400)])))
	}
	return body, nil
}

func (m *Manager) rows(ctx context.Context, sql string, dst any) error {
	b, err := m.exec(ctx, sql+" FORMAT JSON")
	if err != nil {
		return err
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return err
	}
	return json.Unmarshal(env.Data, dst)
}

var reTTLDays = regexp.MustCompile(`TTL .*?toIntervalDay\((\d+)\)`)

// ttls returns each table's TTL in days (0 when it has none or the table is missing).
func (m *Manager) ttls(ctx context.Context) (map[string]int, error) {
	var rows []struct {
		Name   string `json:"name"`
		Engine string `json:"engine_full"`
	}
	if err := m.rows(ctx, "SELECT name, engine_full FROM system.tables WHERE database = currentDatabase()", &rows); err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, r := range rows {
		if mm := reTTLDays.FindStringSubmatch(r.Engine); mm != nil {
			out[r.Name], _ = strconv.Atoi(mm[1])
		}
	}
	return out, nil
}

// Apply sets the TTL of every data set the configuration sets, where it differs. It is
// idempotent and cheap when nothing changed.
func (m *Manager) Apply(ctx context.Context, r appconfig.Retention) error {
	err := m.apply(ctx, r)
	m.mu.Lock()
	m.lastErr = ""
	if err != nil {
		m.lastErr = err.Error()
	}
	m.mu.Unlock()
	return err
}

func (m *Manager) apply(ctx context.Context, r appconfig.Retention) error {
	cur, err := m.ttls(ctx)
	if err != nil {
		return err
	}
	for _, d := range Datasets {
		for _, t := range d.Tables {
			days := d.want(r, cur[t.Name])
			if days <= 0 || cur[t.Name] == days {
				continue
			}
			// Shortening drops the expired parts when the TTL is materialised (by default, as
			// part of the ALTER); lengthening keeps what is still there.
			if _, err := m.exec(ctx, fmt.Sprintf("ALTER TABLE %s MODIFY TTL %s + INTERVAL %d DAY", t.Name, t.From, days)); err != nil {
				return fmt.Errorf("retention of %s (%s): %w", d.ID, t.Name, err)
			}
		}
	}
	return nil
}

// Status reports each data set's retention, size and age, and the disk.
func (m *Manager) Status(ctx context.Context, r appconfig.Retention) (Status, error) {
	cur, err := m.ttls(ctx)
	if err != nil {
		return Status{}, err
	}
	var parts []struct {
		Table string `json:"table"`
		Bytes uint64 `json:"bytes"`
		Rows  uint64 `json:"rows"`
	}
	if err := m.rows(ctx, "SELECT table, sum(bytes_on_disk) AS bytes, sum(rows) AS rows FROM system.parts WHERE database = currentDatabase() AND active GROUP BY table", &parts); err != nil {
		return Status{}, err
	}
	size := map[string][2]uint64{}
	for _, p := range parts {
		size[p.Table] = [2]uint64{p.Bytes, p.Rows}
	}
	st := Status{}
	var disks []struct {
		Free  uint64 `json:"free_space"`
		Total uint64 `json:"total_space"`
	}
	if err := m.rows(ctx, "SELECT free_space, total_space FROM system.disks WHERE name = 'default'", &disks); err == nil && len(disks) == 1 {
		st.DiskFree, st.DiskTotal = disks[0].Free, disks[0].Total
	}
	now := time.Now().UTC()
	for _, d := range Datasets {
		ds := DatasetStatus{ID: d.ID, ConfiguredDays: d.days(r)}
		var oldest time.Time
		for _, t := range d.Tables {
			if days, ok := cur[t.Name]; ok && (ds.EffectiveDays == 0 || days < ds.EffectiveDays) {
				ds.EffectiveDays = days
			}
			s, ok := size[t.Name]
			if !ok {
				continue
			}
			ds.Bytes += s[0]
			ds.Rows += s[1]
			if s[1] == 0 {
				continue
			}
			// The time column is the partition key's argument, so min() reads the partitions'
			// min-max index rather than the data.
			col := strings.TrimSuffix(strings.TrimPrefix(t.From, "toDateTime("), ")")
			var o []struct {
				Oldest string `json:"oldest"`
			}
			if err := m.rows(ctx, fmt.Sprintf("SELECT toString(toDateTime(min(%s)), 'UTC') AS oldest FROM %s", col, t.Name), &o); err == nil && len(o) == 1 {
				if ts, err := time.Parse(time.DateTime, o[0].Oldest); err == nil && ts.Year() > 1971 && (oldest.IsZero() || ts.Before(oldest)) {
					oldest = ts
				}
			}
		}
		if !oldest.IsZero() {
			ds.Oldest = &oldest
			held := max(1.0, now.Sub(oldest).Hours()/24)
			ds.BytesPerDay = uint64(float64(ds.Bytes) / held)
		}
		st.Datasets = append(st.Datasets, ds)
	}
	st.forecast()
	m.mu.Lock()
	st.LastError = m.lastErr
	m.mu.Unlock()
	return st, nil
}

// forecast estimates when the disk is full: each data set grows at its daily rate until it
// holds its period.
func (st *Status) forecast() {
	type set struct{ rate, days float64 }
	var sets []set
	for _, d := range st.Datasets {
		if d.BytesPerDay == 0 || d.EffectiveDays == 0 {
			continue
		}
		left := float64(d.EffectiveDays) - float64(d.Bytes)/float64(d.BytesPerDay)
		if left <= 0 {
			continue
		}
		sets = append(sets, set{float64(d.BytesPerDay), left})
		st.Growth += uint64(left * float64(d.BytesPerDay))
	}
	if st.DiskTotal == 0 || st.Growth <= st.DiskFree {
		return
	}
	free := float64(st.DiskFree)
	for day := 1; day <= appconfig.MaxRetentionDays; day++ {
		for _, s := range sets {
			if float64(day) <= s.days {
				free -= s.rate
			}
		}
		if free <= 0 {
			st.DaysToFull = day
			return
		}
	}
}
