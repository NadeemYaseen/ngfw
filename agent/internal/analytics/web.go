package analytics

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
)

// WebSite is one site a client visited (TEL-14): flows with a site name (TLS/QUIC SNI, HTTP
// host), grouped by registrable domain.
type WebSite struct {
	Site       string   `json:"site" jsonschema:"description=Registrable domain (e.g. example.co.uk)"`
	Hosts      []string `json:"hosts" jsonschema:"description=Up to five names seen under it"`
	Categories []string `json:"categories" jsonschema:"description=URL categories (ADR-0089)"`
	First      int64    `json:"first"` // unix ms
	Last       int64    `json:"last"`  // unix ms
	Bytes      float64  `json:"bytes"`
	Flows      float64  `json:"flows"`
	Blocked    float64  `json:"blocked" jsonschema:"description=Connections the policy blocked"`
}

// WebCategoryTotal is a client's traffic in one URL category.
type WebCategoryTotal struct {
	Category string  `json:"category"`
	Bytes    float64 `json:"bytes"`
	Flows    float64 `json:"flows"`
	Blocked  float64 `json:"blocked"`
}

// WebActivity is a client's web activity over a window (at most the 30 days flows are kept).
type WebActivity struct {
	IP         string             `json:"ip"`
	Window     string             `json:"window"`
	Sites      []WebSite          `json:"sites"`
	Categories []WebCategoryTotal `json:"categories"`
	// DetailWindow is the period covered when shorter than Window (flows are kept 30 days).
	DetailWindow string `json:"detail_window,omitempty"`
}

var reWebCategory = regexp.MustCompile(`^[a-z0-9_-]{0,31}$`)

// webWhere selects the client's flows to named sites, optionally a name substring and a
// category. Blocked connections leave one record from the client (verdict deny).
const webWhere = clientFlowWhere + ` AND sni != ''
  AND ({text:String} = '' OR positionCaseInsensitive(sni, {text:String}) > 0)
  AND ({category:String} = '' OR has(web_categories, {category:String}))`

// siteExpr names a flow's site: the registrable domain of its name, or the name itself when it
// has none (a single label) or is an address. cutToFirstSignificantSubdomain makes "0.10" of
// 10.2.0.10 (an HTTP Host header that is an address; lab 2026-12-25).
const siteExpr = `if(isIPv4String(sni) OR isIPv6String(trim(BOTH '[]' FROM sni)) OR cutToFirstSignificantSubdomain(sni) = '', sni, cutToFirstSignificantSubdomain(sni))`

const qWebSites = `SELECT ` + siteExpr + ` AS site,
  groupUniqArray(5)(sni) AS hosts, arraySort(groupUniqArrayArray(web_categories)) AS categories,
  toUnixTimestamp64Milli(min(ts)) AS first, toUnixTimestamp64Milli(max(ts)) AS last,
  toFloat64(sum(bytes)) AS bytes, toFloat64(countIf(direction = 'fwd')) AS flows,
  toFloat64(countIf(direction = 'fwd' AND verdict = 'deny')) AS blocked
FROM flows WHERE ` + webWhere + ` GROUP BY site ORDER BY last DESC LIMIT {limit:UInt32}`

const qWebCategories = `SELECT category, toFloat64(sum(bytes)) AS bytes, toFloat64(countIf(direction = 'fwd')) AS flows,
  toFloat64(countIf(direction = 'fwd' AND verdict = 'deny')) AS blocked
FROM flows ARRAY JOIN web_categories AS category WHERE ` + webWhere + ` GROUP BY category ORDER BY bytes DESC`

// ClientWeb returns the sites a client visited, newest first, and its traffic per URL category.
// text filters site names (substring), category one URL category.
func (c *Client) ClientWeb(ctx context.Context, ip, window, text, category string, limit int) (*WebActivity, error) {
	if ip == "" {
		return nil, fmt.Errorf("%w: ip is required", ErrBadFilter)
	}
	if !reWebCategory.MatchString(category) {
		return nil, fmt.Errorf("%w: category %q", ErrBadFilter, category)
	}
	if limit <= 0 {
		limit = 200
	}
	p, err := Filter{IP: ip, Window: window, Text: text, Limit: limit, Long: true}.params()
	if err != nil {
		return nil, err
	}
	w := &WebActivity{IP: unmap(p["ip"]), Window: window, Sites: []WebSite{}, Categories: []WebCategoryTotal{}}
	if w.Window == "" {
		w.Window = "24h"
	}
	if minutes, _ := strconv.Atoi(p["minutes"]); minutes > flowDays*1440 {
		p["minutes"] = strconv.Itoa(flowDays * 1440)
		w.DetailWindow = "30d"
	}
	p["category"] = category
	if err := c.query(ctx, qWebSites, p, &w.Sites); err != nil {
		return nil, err
	}
	if err := c.query(ctx, qWebCategories, p, &w.Categories); err != nil {
		return nil, err
	}
	for i := range w.Sites {
		if w.Sites[i].Categories == nil {
			w.Sites[i].Categories = []string{}
		}
	}
	return w, nil
}
