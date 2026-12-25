// Package analytics answers the dashboard and explorer queries of the management API from
// ClickHouse (UI-05). It never accepts SQL from callers: every query is a fixed statement from this
// file with bound parameters ({name:Type} placeholders sent as param_<name>), executed as an HTTP
// GET, which ClickHouse runs in read-only mode. Results are capped in rows and time.
package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrBadWindow is returned for an unsupported time window.
var ErrBadWindow = errors.New("analytics: unsupported window")

// Windows are the supported dashboard windows, mapped to minutes.
var Windows = map[string]int{"15m": 15, "1h": 60, "6h": 360, "24h": 1440, "7d": 10080}

// LongWindows are the periods of one client's history (minutes): its traffic comes from
// client_traffic_1h (two years), its sessions, alerts and destinations from tables kept less
// long (flows 30 days, sessions 90, alerts 180), so those cover what is kept.
var LongWindows = map[string]int{"30d": 43200, "365d": 525600, "all": 1051200}

// flowDays is how long flows are kept (migration 001): the limit of flow-based client details.
const flowDays = 30

// Config configures the client.
type Config struct {
	URL      string
	Database string
	Username string
	Password string
	DeviceID string
	Timeout  time.Duration // per query (default 10s)
	MaxRows  int           // per query (default 10000)
	Client   *http.Client
}

// Client queries ClickHouse.
type Client struct {
	cfg  Config
	base *url.URL
	http *http.Client
}

// New validates the configuration.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("analytics: clickhouse url must be http(s)://host:port, got %q", cfg.URL)
	}
	if cfg.Database == "" {
		cfg.Database = "gencore"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.MaxRows <= 0 {
		cfg.MaxRows = 10000
	}
	h := cfg.Client
	if h == nil {
		h = &http.Client{Timeout: cfg.Timeout + 2*time.Second}
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/"
	u.RawQuery = ""
	return &Client{cfg: cfg, base: u, http: h}, nil
}

// QueryError is a ClickHouse-side failure.
type QueryError struct {
	Status int
	Msg    string
}

func (e *QueryError) Error() string { return fmt.Sprintf("clickhouse %d: %s", e.Status, e.Msg) }

// query runs a catalogue statement with parameters and decodes {"data": [...]} into dst.
func (c *Client) query(ctx context.Context, sql string, params map[string]string, dst any) error {
	q := url.Values{}
	q.Set("query", sql)
	q.Set("database", c.cfg.Database)
	q.Set("default_format", "JSON")
	q.Set("output_format_json_quote_64bit_integers", "0")
	q.Set("max_execution_time", strconv.Itoa(int(c.cfg.Timeout/time.Second)))
	q.Set("max_result_rows", strconv.Itoa(c.cfg.MaxRows))
	q.Set("result_overflow_mode", "break")
	q.Set("param_device", c.cfg.DeviceID)
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	u := *c.base
	u.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if c.cfg.Username != "" {
		req.Header.Set("X-ClickHouse-User", c.cfg.Username)
		req.Header.Set("X-ClickHouse-Key", c.cfg.Password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &QueryError{Status: resp.StatusCode, Msg: strings.TrimSpace(string(body[:min(len(body), 500)]))}
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("analytics: decode response: %w", err)
	}
	if len(env.Data) == 0 {
		env.Data = []byte("[]")
	}
	return json.Unmarshal(env.Data, dst)
}

// Point is [unix ms, value].
type Point [2]float64

// Series is one named time series.
type Series struct {
	Name   string  `json:"name"`
	Points []Point `json:"points"`
}

// TopItem is one ranked entry.
type TopItem struct {
	Label string  `json:"label"`
	Value float64 `json:"value"`
}

// Alert is a recent IDS alert.
type Alert struct {
	TS        int64  `json:"ts"` // unix ms
	Severity  uint8  `json:"severity"`
	Signature string `json:"signature"`
	Category  string `json:"category"`
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	DstPort   uint16 `json:"dst_port"`
	Action    string `json:"action"`
	SID       uint32 `json:"sid"`
}

// Totals are the dashboard counters.
type Totals struct {
	BytesWindow float64 `json:"bytes_window"`
	FlowsWindow float64 `json:"flows_window"`
	// SessionsWindow: correlated sessions (TEL-06) that started in the window, each counted once
	// (the table keeps several versions of a session until they merge).
	SessionsWindow float64 `json:"sessions_window"`
	Alerts24h      float64 `json:"alerts_24h"`
	Blocked24h     float64 `json:"blocked_24h"`
	CurrentBps     float64 `json:"current_bps"`
	ActiveClients  float64 `json:"active_clients"`
}

// Dashboard is everything the dashboard page shows.
type Dashboard struct {
	Window      string    `json:"window"`
	GeneratedAt time.Time `json:"generated_at"`
	Traffic     []Series  `json:"traffic"`
	TopApps     []TopItem `json:"top_apps"`
	TopClients  []TopItem `json:"top_clients"`
	// TopCountries: traffic by the far end's country (ISO 3166 code), migration 016.
	TopCountries []TopItem `json:"top_countries"`
	Alerts       []Alert   `json:"alerts"`
	Totals       Totals    `json:"totals"`
}

// Fixed query catalogue. {device:String} is always bound to this appliance.
const (
	qTraffic = `SELECT toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({bucket:UInt32}))) * 1000 AS t,
       if(in_zone = '', '(unzoned)', in_zone) AS zone,
       sum(bytes) * 8 / {bucket:UInt32} AS bps
FROM app_stats_1m
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
GROUP BY t, zone ORDER BY t, zone`

	qTopApps = `SELECT if(app = '', 'Unknown', app) AS label, toFloat64(sum(bytes)) AS value
FROM app_stats_1m
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
GROUP BY label ORDER BY value DESC LIMIT {limit:UInt16}`

	qTopClients = `SELECT IPv6NumToString(src_addr) AS label, toFloat64(sum(bytes)) AS value
FROM client_stats_1m
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
GROUP BY label ORDER BY value DESC LIMIT {limit:UInt16}`

	qTopCountries = `SELECT country AS label, toFloat64(sum(bytes)) AS value
FROM country_stats_1m
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
GROUP BY label ORDER BY value DESC LIMIT {limit:UInt16}`

	qAlerts = `SELECT toUnixTimestamp64Milli(ts) AS ts, severity, signature, category,
       IPv6NumToString(src_addr) AS src, IPv6NumToString(dst_addr) AS dst, dst_port,
       toString(action) AS action, sid
FROM ids_alerts
WHERE device_id = {device:String} AND ids_alerts.ts >= now() - toIntervalMinute({minutes:UInt32})
ORDER BY ids_alerts.ts DESC LIMIT {limit:UInt16}`

	qTotals = `SELECT
  (SELECT toFloat64(sum(bytes)) FROM app_stats_1m WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})) AS bytes_window,
  (SELECT toFloat64(sum(flows)) FROM app_stats_1m WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})) AS flows_window,
  (SELECT toFloat64(uniqExact(session_id)) FROM sessions WHERE device_id = {device:String} AND start_ts >= now() - toIntervalMinute({minutes:UInt32})) AS sessions_window,
  (SELECT toFloat64(count()) FROM ids_alerts WHERE device_id = {device:String} AND ts >= now() - INTERVAL 1 DAY) AS alerts_24h,
  (SELECT toFloat64(count()) FROM flows WHERE device_id = {device:String} AND ts >= now() - INTERVAL 1 DAY AND verdict IN ('deny', 'reject')) AS blocked_24h,
  (SELECT toFloat64(uniqExact(src_addr)) FROM client_stats_1m WHERE device_id = {device:String} AND ts >= now() - INTERVAL 5 MINUTE) AS active_clients`
)

// bucketFor picks a chart resolution giving at most ~120 points.
func bucketFor(minutes int) int {
	for _, b := range []int{60, 300, 900, 3600, 10800} {
		if minutes*60/b <= 120 {
			return b
		}
	}
	return 21600
}

// Dashboard runs the dashboard queries concurrently.
func (c *Client) Dashboard(ctx context.Context, window string) (*Dashboard, error) {
	minutes, ok := Windows[window]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrBadWindow, window)
	}
	m := strconv.Itoa(minutes)
	bucket := bucketFor(minutes)
	out := &Dashboard{Window: window, GeneratedAt: time.Now().UTC(), Traffic: []Series{}, TopApps: []TopItem{}, TopClients: []TopItem{}, TopCountries: []TopItem{}, Alerts: []Alert{}}

	var traffic []struct {
		T    float64 `json:"t"`
		Zone string  `json:"zone"`
		Bps  float64 `json:"bps"`
	}
	var totals []Totals
	var wg sync.WaitGroup
	errs := make([]error, 6)
	run := func(i int, f func() error) {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = f() }()
	}
	run(0, func() error {
		return c.query(ctx, qTraffic, map[string]string{"minutes": m, "bucket": strconv.Itoa(bucket)}, &traffic)
	})
	run(1, func() error {
		return c.query(ctx, qTopApps, map[string]string{"minutes": m, "limit": "10"}, &out.TopApps)
	})
	run(2, func() error {
		return c.query(ctx, qTopClients, map[string]string{"minutes": m, "limit": "10"}, &out.TopClients)
	})
	run(3, func() error {
		return c.query(ctx, qAlerts, map[string]string{"minutes": "1440", "limit": "20"}, &out.Alerts)
	})
	run(4, func() error { return c.query(ctx, qTotals, map[string]string{"minutes": m}, &totals) })
	run(5, func() error {
		return c.query(ctx, qTopCountries, map[string]string{"minutes": m, "limit": "10"}, &out.TopCountries)
	})
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	byZone := map[string]*Series{}
	var order []string
	var lastT float64
	for _, r := range traffic {
		s, ok := byZone[r.Zone]
		if !ok {
			s = &Series{Name: r.Zone}
			byZone[r.Zone] = s
			order = append(order, r.Zone)
		}
		s.Points = append(s.Points, Point{r.T, r.Bps})
		lastT = max(lastT, r.T)
	}
	sort.Strings(order)
	for _, z := range order {
		out.Traffic = append(out.Traffic, *byZone[z])
		if pts := byZone[z].Points; len(pts) > 0 && pts[len(pts)-1][0] == lastT {
			out.Totals.CurrentBps += pts[len(pts)-1][1]
		}
	}
	if len(totals) == 1 {
		cur := out.Totals.CurrentBps
		out.Totals = totals[0]
		out.Totals.CurrentBps = cur
	}
	for i := range out.TopClients {
		out.TopClients[i].Label = unmap(out.TopClients[i].Label)
	}
	for i := range out.Alerts {
		out.Alerts[i].Src, out.Alerts[i].Dst = unmap(out.Alerts[i].Src), unmap(out.Alerts[i].Dst)
	}
	return out, nil
}

// unmap renders ::ffff:a.b.c.d as a.b.c.d.
func unmap(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// Ping checks ClickHouse reachability (GET /ping).
func (c *Client) Ping(ctx context.Context) error {
	u := *c.base
	u.Path += "ping"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse ping: %s", resp.Status)
	}
	return nil
}

// Query runs a statement with parameters ({device:String} is this appliance) and decodes its
// rows into dst; for packages that build their own queries (reports, ADR-0111).
func (c *Client) Query(ctx context.Context, sql string, params map[string]string, dst any) error {
	return c.query(ctx, sql, params, dst)
}
