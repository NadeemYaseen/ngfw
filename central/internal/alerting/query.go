package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/reports"
)

// Query is a user-defined condition over telemetry (rule kind telemetry_query, ADR-0117):
// a metric over the last WindowMinutes, narrowed by filters, compared with a threshold for
// each appliance, each client or the whole scope. It is turned into parameterised SQL; no
// user text is ever part of the statement.
type Query struct {
	Metric    string  `json:"metric" jsonschema:"enum=bytes,enum=bytes_up,enum=bytes_down,enum=connections,enum=blocked,enum=clients,enum=ids_alerts"`
	Op        string  `json:"op,omitempty" jsonschema:"enum=above,enum=below,description=Default above"`
	Threshold float64 `json:"threshold" jsonschema:"description=Bytes for byte metrics\\, a count otherwise"`
	Per       string  `json:"per,omitempty" jsonschema:"enum=device,enum=client,enum=fleet,description=Default device"`
	App       string  `json:"app,omitempty" jsonschema:"description=nDPI application (YouTube matches TLS.YouTube)"`
	Category  string  `json:"category,omitempty" jsonschema:"description=Application category; for ids_alerts the IDS category"`
	Zone      string  `json:"zone,omitempty" jsonschema:"description=The client's zone"`
	Client    string  `json:"client,omitempty" jsonschema:"description=Client address or network"`
	Port      int     `json:"port,omitempty" jsonschema:"description=Server port"`
	Site      string  `json:"site,omitempty" jsonschema:"description=TLS server name or a domain under it"`
	Severity  int     `json:"severity,omitempty" jsonschema:"description=ids_alerts: severity 1-4 and worse (default 4: all)"`
}

// QueryMetrics are the metrics a query rule can measure.
var QueryMetrics = []string{"bytes", "bytes_up", "bytes_down", "connections", "blocked", "clients", "ids_alerts"}

var (
	reQueryName = regexp.MustCompile(`^[A-Za-z0-9_.+ -]{1,64}$`)
	reSite      = regexp.MustCompile(`^[A-Za-z0-9*]([A-Za-z0-9.-]{0,252})$`)
)

// maxClientSubjects bounds the subjects of a per-client rule.
const maxClientSubjects = 100

func (q *Query) normalise() error {
	if !slices.Contains(QueryMetrics, q.Metric) {
		return fmt.Errorf("params.query.metric must be one of %s", strings.Join(QueryMetrics, ", "))
	}
	if q.Op == "" {
		q.Op = "above"
	}
	if q.Op != "above" && q.Op != "below" {
		return errors.New("params.query.op must be above or below")
	}
	if q.Per == "" {
		q.Per = "device"
	}
	if !slices.Contains([]string{"device", "client", "fleet"}, q.Per) {
		return errors.New("params.query.per must be device, client or fleet")
	}
	if q.Threshold < 0 || q.Threshold > 1e18 {
		return errors.New("params.query.threshold must be 0 or more")
	}
	if q.Per == "client" && (q.Op == "below" || q.Metric == "clients" || q.Metric == "ids_alerts") {
		return errors.New("params.query.per client works with above and a traffic metric")
	}
	for name, v := range map[string]string{"app": q.App, "category": q.Category, "zone": q.Zone} {
		if v != "" && !reQueryName.MatchString(v) {
			return fmt.Errorf("params.query.%s: 1-64 letters, digits, spaces or . _ + -", name)
		}
	}
	if q.Site != "" && (!reSite.MatchString(q.Site) || strings.Contains(q.Site, "..")) {
		return errors.New("params.query.site must be a host or domain name")
	}
	q.Site = strings.TrimPrefix(strings.ToLower(q.Site), "*.")
	if q.Client != "" {
		if _, _, ok := reports.AddrRange(q.Client); !ok {
			return errors.New("params.query.client must be an address or network")
		}
	}
	if q.Port < 0 || q.Port > 65535 {
		return errors.New("params.query.port must be 1-65535")
	}
	if q.Metric == "ids_alerts" {
		if q.App != "" || q.Port != 0 || q.Site != "" {
			return errors.New("params.query: ids_alerts filters by zone, client, category and severity")
		}
		if q.Severity == 0 {
			q.Severity = 4
		}
		if q.Severity < 1 || q.Severity > 4 {
			return errors.New("params.query.severity must be 1-4")
		}
	} else if q.Severity != 0 {
		return errors.New("params.query.severity applies to ids_alerts only")
	}
	return nil
}

// sql builds the statement and its parameters for devices over window minutes.
func (q *Query) sql(devices []string, window int) (string, map[string]string) {
	table, value, client, where, params := q.parts(devices)
	params["w"] = strconv.Itoa(window)
	cond := strings.Join(append([]string{"ts > now64(3) - toIntervalMinute({w:UInt32})"}, where...), " AND ")
	switch q.Per {
	case "fleet":
		return "SELECT '' AS dev, '' AS client, toFloat64(" + value + ") AS v FROM " + table + " WHERE " + cond, params
	case "client":
		params["thr"] = strconv.FormatFloat(q.Threshold, 'f', -1, 64)
		return "SELECT device_id AS dev, toString(" + client + ") AS client, toFloat64(" + value + ") AS v FROM " + table + " WHERE " + cond +
			" GROUP BY dev, client HAVING v > {thr:Float64} ORDER BY v DESC LIMIT " + strconv.Itoa(maxClientSubjects), params
	}
	return "SELECT device_id AS dev, '' AS client, toFloat64(" + value + ") AS v FROM " + table + " WHERE " + cond + " GROUP BY dev", params
}

// parts are the pieces of q's statement without a time condition: the table, the value and
// client expressions, the filters (devices included) and their parameters.
func (q *Query) parts(devices []string) (table, value, client string, where []string, params map[string]string) {
	params = map[string]string{"devs": chArray(devices)}
	where = []string{"has({devs:Array(String)}, device_id)"}
	if q.Metric == "ids_alerts" {
		table, value = "gencore.ids_alerts", "count()"
		where = append(where, "severity <= {sev:UInt8}")
		params["sev"] = strconv.Itoa(q.Severity)
		if q.Zone != "" {
			where = append(where, "(in_zone = {zone:String} OR out_zone = {zone:String})")
			params["zone"] = q.Zone
		}
		if q.Category != "" {
			where = append(where, "category = {cat:String}")
			params["cat"] = q.Category
		}
		if q.Client != "" {
			lo, hi, _ := reports.AddrRange(q.Client)
			where = append(where, "(src_addr BETWEEN toIPv6({lo:String}) AND toIPv6({hi:String}) OR dst_addr BETWEEN toIPv6({lo:String}) AND toIPv6({hi:String}))")
			params["lo"], params["hi"] = lo, hi
		}
	} else {
		table = "gencore.flows"
		client = "if(direction = 'fwd', src_addr, dst_addr)"
		value = map[string]string{
			"bytes":       "sum(bytes)",
			"bytes_up":    "sumIf(bytes, direction = 'fwd')",
			"bytes_down":  "sumIf(bytes, direction = 'rev')",
			"connections": "countIf(direction = 'fwd')",
			"blocked":     "countIf(verdict IN ('deny', 'reject'))",
			"clients":     "uniqExact(" + client + ")",
		}[q.Metric]
		if q.App != "" {
			where = append(where, "(app = {app:String} OR endsWith(app, concat('.', {app:String})))")
			params["app"] = q.App
		}
		if q.Category != "" {
			where = append(where, "app_category = {cat:String}")
			params["cat"] = q.Category
		}
		if q.Zone != "" {
			where = append(where, "if(direction = 'fwd', in_zone, out_zone) = {zone:String}")
			params["zone"] = q.Zone
		}
		if q.Client != "" {
			lo, hi, _ := reports.AddrRange(q.Client)
			where = append(where, client+" BETWEEN toIPv6({lo:String}) AND toIPv6({hi:String})")
			params["lo"], params["hi"] = lo, hi
		}
		if q.Port != 0 {
			where = append(where, "if(direction = 'fwd', dst_port, src_port) = {port:UInt16}")
			params["port"] = strconv.Itoa(q.Port)
		}
		if q.Site != "" {
			where = append(where, "(lower(sni) = {site:String} OR endsWith(lower(sni), concat('.', {site:String})))")
			params["site"] = q.Site
		}
	}
	return table, value, client, where, params
}

// chArray renders strings as a ClickHouse Array(String) parameter.
func chArray(vs []string) string {
	q := make([]string, len(vs))
	for i, v := range vs {
		q[i] = "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
	}
	return "[" + strings.Join(q, ",") + "]"
}

type queryRow struct {
	Dev    string  `json:"dev"`
	Client string  `json:"client"`
	V      float64 `json:"v"`
}

func (e *Engine) chRows(ctx context.Context, sql string, params map[string]string) ([]queryRow, error) {
	raw, err := e.chJSON(ctx, sql, params)
	if err != nil {
		return nil, err
	}
	out := make([]queryRow, 0, len(raw))
	for _, r := range raw {
		var row queryRow
		if err := json.Unmarshal(r, &row); err != nil {
			return nil, fmt.Errorf("clickhouse: %w", err)
		}
		out = append(out, row)
	}
	return out, nil
}

// chJSON runs a read-only statement and returns its rows (64-bit integers unquoted).
func (e *Engine) chJSON(ctx context.Context, sql string, params map[string]string) ([]json.RawMessage, error) {
	v := url.Values{}
	v.Set("output_format_json_quote_64bit_integers", "0")
	v.Set("query", sql)
	v.Set("default_format", "JSON")
	v.Set("readonly", "2")
	v.Set("max_execution_time", "30")
	v.Set("max_result_rows", "10000")
	v.Set("result_overflow_mode", "break")
	for k, p := range params {
		v.Set("param_"+k, p)
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(e.CH.URL, "/")+"/?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if e.CH.Username != "" {
		req.Header.Set("X-ClickHouse-User", e.CH.Username)
		req.Header.Set("X-ClickHouse-Key", e.CH.Password)
	}
	resp, err := e.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clickhouse %s: %s", resp.Status, strings.TrimSpace(string(b[:min(len(b), 500)])))
	}
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("clickhouse: %w", err)
	}
	return out.Data, nil
}

// matchQuery evaluates a telemetry_query rule.
func (e *Engine) matchQuery(ctx context.Context, r store.AlertRule, p Params) ([]store.Subject, error) {
	if e.CH == nil {
		return nil, errors.New("telemetry_query needs the ClickHouse telemetry store")
	}
	q := p.Query
	active, err := e.St.ActiveDevicesIn(ctx, r.GroupID)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	ids := make([]string, 0, len(active))
	for _, d := range active {
		names[d.ID] = d.Name
		ids = append(ids, d.ID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	sort.Strings(ids)
	sql, params := q.sql(ids, p.WindowMinutes)
	rows, err := e.chRows(ctx, sql, params)
	if err != nil {
		return nil, err
	}
	holds := func(v float64) bool {
		if q.Op == "below" {
			return v < q.Threshold
		}
		return v > q.Threshold
	}
	var out []store.Subject
	switch q.Per {
	case "fleet":
		v := 0.0
		if len(rows) > 0 {
			v = rows[0].V
		}
		if holds(v) {
			out = append(out, store.Subject{ID: "fleet", Name: "fleet", Value: v})
		}
	case "client":
		for _, row := range rows {
			if name, ok := names[row.Dev]; ok && holds(row.V) {
				addr := row.Client
				if a, err := netip.ParseAddr(addr); err == nil {
					addr = a.Unmap().String()
				}
				out = append(out, store.Subject{ID: row.Dev + "/" + addr, Name: addr + " on " + name, Value: row.V})
			}
		}
	default:
		got := map[string]float64{}
		for _, row := range rows {
			got[row.Dev] = row.V
		}
		for _, id := range ids { // appliances without records count as 0
			if holds(got[id]) {
				out = append(out, store.Subject{ID: id, Name: names[id], Value: got[id]})
			}
		}
	}
	return out, nil
}

var metricWords = map[string]string{
	"bytes": "traffic", "bytes_up": "upload", "bytes_down": "download", "connections": "connections",
	"blocked": "blocked connections", "clients": "clients", "ids_alerts": "IDS alerts",
}

// describe is the metric with its filters, e.g. "download (app YouTube, zone guest)".
func (q *Query) describe() string {
	var f []string
	add := func(k, v string) {
		if v != "" {
			f = append(f, k+" "+v)
		}
	}
	add("app", q.App)
	add("category", q.Category)
	add("zone", q.Zone)
	add("client", q.Client)
	if q.Port != 0 {
		add("port", strconv.Itoa(q.Port))
	}
	add("site", q.Site)
	if q.Metric == "ids_alerts" && q.Severity < 4 {
		add("severity", fmt.Sprintf("%d or worse", q.Severity))
	}
	s := metricWords[q.Metric]
	if len(f) > 0 {
		s += " (" + strings.Join(f, ", ") + ")"
	}
	return s
}

func (q *Query) amount(v float64) string {
	if strings.HasPrefix(q.Metric, "bytes") {
		return reports.HumanBytes(uint64(v))
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func (q *Query) message(sub store.Subject, window int) string {
	return fmt.Sprintf("%s: %s %s %s %s in %d minutes", sub.Name, q.describe(), q.amount(sub.Value), q.Op, q.amount(q.Threshold), window)
}
