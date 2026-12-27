package analytics

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// WebReportWindows are the periods of the appliance-wide web report (minutes). It reads the
// hourly site summary (sites_1h, kept as long as the summaries: up to two years), so it starts
// at a whole hour.
var WebReportWindows = map[string]int{"24h": 1440, "7d": 10080, "30d": 43200, "90d": 129600, "365d": 525600}

// WebReportSite is one site across all clients (TEL-14).
type WebReportSite struct {
	Site       string   `json:"site" jsonschema:"description=Registrable domain, or the name or address when it has none"`
	Categories []string `json:"categories" jsonschema:"description=URL categories (ADR-0089)"`
	Clients    float64  `json:"clients" jsonschema:"description=Distinct client addresses"`
	Users      float64  `json:"users" jsonschema:"description=Distinct signed-in users (traffic without a user is not counted)"`
	Bytes      float64  `json:"bytes"`
	Flows      float64  `json:"flows" jsonschema:"description=Flow records (both directions)"`
	Blocked    float64  `json:"blocked" jsonschema:"description=Flow records the policy denied or rejected"`
	First      int64    `json:"first" jsonschema:"description=Start of the first hour seen (unix ms)"`
	Last       int64    `json:"last" jsonschema:"description=Start of the last hour seen (unix ms)"`
}

// WebReportCategory is the traffic of one URL category across all clients.
type WebReportCategory struct {
	Category string  `json:"category"`
	Sites    float64 `json:"sites"`
	Clients  float64 `json:"clients"`
	Bytes    float64 `json:"bytes"`
	Blocked  float64 `json:"blocked"`
}

// WebReportClient is one client of a site (the report's site filter).
type WebReportClient struct {
	IP      string  `json:"ip"`
	User    string  `json:"user" jsonschema:"description=The user stamped on the client's traffic most recently, if any"`
	Bytes   float64 `json:"bytes"`
	Flows   float64 `json:"flows"`
	Blocked float64 `json:"blocked"`
	First   int64   `json:"first"`
	Last    int64   `json:"last"`
}

// WebReport is the web activity of all clients over a window: the sites with most traffic, the
// URL categories, and for one site the clients that visited it.
type WebReport struct {
	Window     string              `json:"window"`
	Totals     WebReportTotals     `json:"totals"`
	Sites      []WebReportSite     `json:"sites"`
	Categories []WebReportCategory `json:"categories"`
	// Clients are the clients of the site filter, by traffic (absent without one).
	Clients []WebReportClient `json:"clients,omitempty"`
}

// WebReportTotals sums the report's filtered traffic.
type WebReportTotals struct {
	Sites   float64 `json:"sites"`
	Clients float64 `json:"clients"`
	Bytes   float64 `json:"bytes"`
	Blocked float64 `json:"blocked"`
}

// WebReportFilter narrows the report.
type WebReportFilter struct {
	Window   string // one of WebReportWindows (default 24h)
	Text     string // site substring (case-insensitive)
	Category string // one URL category
	Zone     string // the client's zone
	User     string // the user stamped on the traffic
	Site     string // exact site: also list its clients
	Limit    int    // sites listed (default 100, at most 1000)
}

// Aliases never reuse a column name (ClickHouse resolves a WHERE name to the alias first).
const webReportWhere = `device_id = {device:String} AND ts >= toStartOfHour(now() - toIntervalMinute({minutes:UInt32}))
  AND ({text:String} = '' OR positionCaseInsensitive(site, {text:String}) > 0)
  AND ({category:String} = '' OR has(categories, {category:String}))
  AND ({zone:String} = '' OR zone = {zone:String})
  AND ({user:String} = '' OR user = {user:String})`

const qWebReportSites = `SELECT site AS name, arraySort(groupUniqArrayArray(categories)) AS cats,
  toFloat64(uniqExact(client_addr)) AS n_clients, toFloat64(uniqExactIf(user, user != '')) AS n_users,
  toFloat64(sum(bytes)) AS n_bytes, toFloat64(sum(flows)) AS n_flows, toFloat64(sum(denied)) AS n_blocked,
  toUnixTimestamp(min(ts)) * 1000 AS first_ms, toUnixTimestamp(max(ts)) * 1000 AS last_ms
FROM sites_1h WHERE ` + webReportWhere + ` GROUP BY name ORDER BY n_bytes DESC, name LIMIT {limit:UInt32}`

const qWebReportCategories = `SELECT arrayJoin(categories) AS cat, toFloat64(uniqExact(site)) AS n_sites,
  toFloat64(uniqExact(client_addr)) AS n_clients, toFloat64(sum(bytes)) AS n_bytes, toFloat64(sum(denied)) AS n_blocked
FROM sites_1h WHERE ` + webReportWhere + ` GROUP BY cat ORDER BY n_bytes DESC, cat`

const qWebReportTotals = `SELECT toFloat64(uniqExact(site)) AS n_sites, toFloat64(uniqExact(client_addr)) AS n_clients,
  toFloat64(sum(bytes)) AS n_bytes, toFloat64(sum(denied)) AS n_blocked
FROM sites_1h WHERE ` + webReportWhere

const qWebReportClients = `SELECT IPv6NumToString(client_addr) AS addr, argMax(user, ts) AS last_user,
  toFloat64(sum(bytes)) AS n_bytes, toFloat64(sum(flows)) AS n_flows, toFloat64(sum(denied)) AS n_blocked,
  toUnixTimestamp(min(ts)) * 1000 AS first_ms, toUnixTimestamp(max(ts)) * 1000 AS last_ms
FROM sites_1h WHERE ` + webReportWhere + ` AND site = {site:String}
GROUP BY client_addr ORDER BY n_bytes DESC LIMIT 200`

// WebReport returns the web activity of all clients (TEL-14): sites and categories by traffic,
// and the clients of f.Site.
func (c *Client) WebReport(ctx context.Context, f WebReportFilter) (*WebReport, error) {
	window := f.Window
	if window == "" {
		window = "24h"
	}
	minutes, ok := WebReportWindows[window]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrBadWindow, window)
	}
	if !reWebCategory.MatchString(f.Category) {
		return nil, fmt.Errorf("%w: category %q", ErrBadFilter, f.Category)
	}
	if !reFilterName.MatchString(f.Zone) {
		return nil, fmt.Errorf("%w: zone contains unsupported characters", ErrBadFilter)
	}
	for _, s := range []string{f.Text, f.User, f.Site} {
		if len(s) > 253 || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, fmt.Errorf("%w: text, user or site is too long or has control characters", ErrBadFilter)
		}
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 1000)
	p := map[string]string{
		"minutes": strconv.Itoa(minutes), "limit": strconv.Itoa(limit), "text": f.Text, "category": f.Category,
		"zone": f.Zone, "user": f.User, "site": f.Site,
	}
	type siteRow struct {
		Name     string   `json:"name"`
		Cats     []string `json:"cats"`
		Clients  float64  `json:"n_clients"`
		Users    float64  `json:"n_users"`
		Bytes    float64  `json:"n_bytes"`
		Flows    float64  `json:"n_flows"`
		Blocked  float64  `json:"n_blocked"`
		FirstMS  int64    `json:"first_ms"`
		LastMS   int64    `json:"last_ms"`
		LastUser string   `json:"last_user"`
		Addr     string   `json:"addr"`
		Cat      string   `json:"cat"`
		Sites    float64  `json:"n_sites"`
	}
	w := &WebReport{Window: window, Sites: []WebReportSite{}, Categories: []WebReportCategory{}}
	var rows []siteRow
	if err := c.query(ctx, qWebReportTotals, p, &rows); err != nil {
		return nil, err
	}
	if len(rows) > 0 {
		w.Totals = WebReportTotals{Sites: rows[0].Sites, Clients: rows[0].Clients, Bytes: rows[0].Bytes, Blocked: rows[0].Blocked}
	}
	rows = nil
	if err := c.query(ctx, qWebReportSites, p, &rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.Cats == nil {
			r.Cats = []string{}
		}
		w.Sites = append(w.Sites, WebReportSite{Site: r.Name, Categories: r.Cats, Clients: r.Clients, Users: r.Users,
			Bytes: r.Bytes, Flows: r.Flows, Blocked: r.Blocked, First: r.FirstMS, Last: r.LastMS})
	}
	rows = nil
	if err := c.query(ctx, qWebReportCategories, p, &rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		w.Categories = append(w.Categories, WebReportCategory{Category: r.Cat, Sites: r.Sites, Clients: r.Clients, Bytes: r.Bytes, Blocked: r.Blocked})
	}
	if f.Site != "" {
		rows = nil
		if err := c.query(ctx, qWebReportClients, p, &rows); err != nil {
			return nil, err
		}
		w.Clients = []WebReportClient{}
		for _, r := range rows {
			w.Clients = append(w.Clients, WebReportClient{IP: unmap(r.Addr), User: r.LastUser, Bytes: r.Bytes, Flows: r.Flows,
				Blocked: r.Blocked, First: r.FirstMS, Last: r.LastMS})
		}
	}
	return w, nil
}
