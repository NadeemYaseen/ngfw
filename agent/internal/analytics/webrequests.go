package analytics

import (
	"context"
	"strconv"
)

// WebRequest is one record of the TLS inspection proxy (ADR-0181 §6): a connection passed
// through, refused or decrypted (method empty), or a decrypted request.
type WebRequest struct {
	TS       int64  `json:"ts"` // unix ms
	Client   string `json:"client"`
	Server   string `json:"server"`
	SNI      string `json:"sni"`
	Action   string `json:"action" jsonschema:"enum=decrypt,enum=bypass,enum=block"`
	Reason   string `json:"reason,omitempty"`
	Category string `json:"category,omitempty"`
	Method   string `json:"method,omitempty"`
	URL      string `json:"url,omitempty" jsonschema:"description=The full URL with log_urls\\, else the scheme and host"`
	Status   uint16 `json:"status,omitempty"`
	Bytes    uint64 `json:"bytes,omitempty"`
}

// WebRequestCount is a site, client or action with its numbers.
type WebRequestCount struct {
	Key         string `json:"key"`
	Connections uint64 `json:"connections" jsonschema:"description=Connections (passed through\\, refused or decrypted)"`
	Requests    uint64 `json:"requests" jsonschema:"description=Decrypted requests"`
}

// WebRequests is what TLS inspection did over a window (of one client, when IP is set).
type WebRequests struct {
	Window  string            `json:"window"`
	IP      string            `json:"ip,omitempty"`
	Sites   []WebRequestCount `json:"sites" jsonschema:"description=Server names with the most connections"`
	Clients []WebRequestCount `json:"clients"`
	Actions []WebRequestCount `json:"actions" jsonschema:"description=Connections per action (decrypt\\, bypass\\, block)"`
	Recent  []WebRequest      `json:"recent" jsonschema:"description=Latest records\\, newest first"`
	// DetailWindow is the period covered when shorter than Window (records are kept 30 days).
	DetailWindow string `json:"detail_window,omitempty"`
}

const webRequestsWhere = `FROM web_requests
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  AND ({has_ip:UInt8} = 0 OR web_requests.client = toIPv6({ip:String}))
  AND ({text:String} = '' OR positionCaseInsensitive(sni, {text:String}) > 0 OR positionCaseInsensitive(url, {text:String}) > 0)`

const (
	webCounts      = `countIf(method = '') AS connections, countIf(method != '') AS requests `
	qWebReqSites   = `SELECT sni AS key, ` + webCounts + webRequestsWhere + ` GROUP BY sni ORDER BY connections DESC, requests DESC, key LIMIT 20`
	qWebReqClients = `SELECT IPv6NumToString(web_requests.client) AS key, ` + webCounts + webRequestsWhere + ` GROUP BY web_requests.client ORDER BY connections DESC, key LIMIT 20`
	qWebReqActions = `SELECT action AS key, ` + webCounts + webRequestsWhere + ` GROUP BY action ORDER BY connections DESC, key`
	qWebReqRecent  = `SELECT toUnixTimestamp64Milli(ts) AS ts, IPv6NumToString(web_requests.client) AS client, IPv6NumToString(server) AS server, sni, action, reason, category, method, url, status, bytes ` +
		webRequestsWhere + ` ORDER BY ts DESC LIMIT {limit:UInt32}`
)

// WebRequests summarises the TLS inspection proxy's records; ip limits them to one client,
// text matches the server name or URL (substring).
func (c *Client) WebRequests(ctx context.Context, ip, window, text string, limit int) (*WebRequests, error) {
	p, err := Filter{IP: ip, Window: window, Text: text, Limit: limit, Long: true}.params()
	if err != nil {
		return nil, err
	}
	out := &WebRequests{Window: window, Sites: []WebRequestCount{}, Clients: []WebRequestCount{}, Actions: []WebRequestCount{}, Recent: []WebRequest{}}
	if out.Window == "" {
		out.Window = "24h"
	}
	if ip != "" {
		out.IP = unmap(p["ip"])
	}
	if minutes, _ := strconv.Atoi(p["minutes"]); minutes > flowDays*1440 {
		p["minutes"] = strconv.Itoa(flowDays * 1440)
		out.DetailWindow = "30d"
	}
	for _, q := range []struct {
		sql string
		to  *[]WebRequestCount
	}{{qWebReqSites, &out.Sites}, {qWebReqClients, &out.Clients}, {qWebReqActions, &out.Actions}} {
		if err := c.query(ctx, q.sql, p, q.to); err != nil {
			return nil, err
		}
	}
	if err := c.query(ctx, qWebReqRecent, p, &out.Recent); err != nil {
		return nil, err
	}
	for i := range out.Clients {
		out.Clients[i].Key = unmap(out.Clients[i].Key)
	}
	for i := range out.Recent {
		out.Recent[i].Client = unmap(out.Recent[i].Client)
		out.Recent[i].Server = unmap(out.Recent[i].Server)
	}
	return out, nil
}
