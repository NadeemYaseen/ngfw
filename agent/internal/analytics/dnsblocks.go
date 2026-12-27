package analytics

import (
	"context"
	"strconv"
)

// DNSBlock is one lookup the appliance's resolver blocked (ADR-0153).
type DNSBlock struct {
	TS       int64  `json:"ts"` // unix ms
	Client   string `json:"client"`
	Name     string `json:"name"`
	Type     string `json:"type" jsonschema:"description=Question type (A\\, AAAA\\, ...)"`
	ListKind string `json:"list_kind" jsonschema:"enum=feed,enum=category"`
	List     string `json:"list" jsonschema:"description=The filtering feed or web category that blocked it"`
	Rule     string `json:"rule" jsonschema:"description=The list's entry that matched"`
	Action   string `json:"action" jsonschema:"description=nxdomain\\, nodata\\, drop\\, ..."`
}

// DNSBlockCount is a name, client or list with its number of blocks.
type DNSBlockCount struct {
	Key      string `json:"key"`
	ListKind string `json:"list_kind,omitempty"`
	Blocks   uint64 `json:"blocks"`
	// Clients is how many clients looked the name up (names only).
	Clients uint64 `json:"clients,omitempty"`
}

// DNSBlocks is what the resolver blocked over a window (of one client, when IP is set).
type DNSBlocks struct {
	Window  string          `json:"window"`
	IP      string          `json:"ip,omitempty"`
	Total   uint64          `json:"total"`
	Names   []DNSBlockCount `json:"names" jsonschema:"description=Most blocked names"`
	Clients []DNSBlockCount `json:"clients" jsonschema:"description=Clients with the most blocks"`
	Lists   []DNSBlockCount `json:"lists" jsonschema:"description=Blocks per feed or category"`
	Recent  []DNSBlock      `json:"recent" jsonschema:"description=Latest blocks\\, newest first"`
	// DetailWindow is the period covered when shorter than Window (blocks are kept 30 days).
	DetailWindow string `json:"detail_window,omitempty"`
}

const dnsBlocksWhere = `FROM dns_blocks
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  AND ({has_ip:UInt8} = 0 OR dns_blocks.client = toIPv6({ip:String}))
  AND ({text:String} = '' OR positionCaseInsensitive(qname, {text:String}) > 0)`

const (
	qDNSBlockTotal   = `SELECT count() AS blocks ` + dnsBlocksWhere
	qDNSBlockNames   = `SELECT qname AS key, count() AS blocks, uniqExact(client) AS clients ` + dnsBlocksWhere + ` GROUP BY qname ORDER BY blocks DESC, key LIMIT 20`
	qDNSBlockClients = `SELECT IPv6NumToString(dns_blocks.client) AS key, count() AS blocks ` + dnsBlocksWhere + ` GROUP BY dns_blocks.client ORDER BY blocks DESC, key LIMIT 20`
	qDNSBlockLists   = `SELECT list AS key, list_kind, count() AS blocks ` + dnsBlocksWhere + ` GROUP BY list_kind, list ORDER BY blocks DESC, key LIMIT 50`
	qDNSBlockRecent  = `SELECT toUnixTimestamp64Milli(ts) AS ts, IPv6NumToString(dns_blocks.client) AS client, qname AS name, qtype AS type, list_kind, list, rule, action ` +
		dnsBlocksWhere + ` ORDER BY ts DESC LIMIT {limit:UInt32}`
)

// DNSBlocks summarises what the resolver blocked; ip limits it to one client, text matches the
// name (substring).
func (c *Client) DNSBlocks(ctx context.Context, ip, window, text string, limit int) (*DNSBlocks, error) {
	p, err := Filter{IP: ip, Window: window, Text: text, Limit: limit, Long: true}.params()
	if err != nil {
		return nil, err
	}
	out := &DNSBlocks{Window: window, Names: []DNSBlockCount{}, Clients: []DNSBlockCount{}, Lists: []DNSBlockCount{}, Recent: []DNSBlock{}}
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
	var total []struct {
		Blocks uint64 `json:"blocks"`
	}
	if err := c.query(ctx, qDNSBlockTotal, p, &total); err != nil {
		return nil, err
	}
	if len(total) == 1 {
		out.Total = total[0].Blocks
	}
	for _, q := range []struct {
		sql string
		to  *[]DNSBlockCount
	}{{qDNSBlockNames, &out.Names}, {qDNSBlockClients, &out.Clients}, {qDNSBlockLists, &out.Lists}} {
		if err := c.query(ctx, q.sql, p, q.to); err != nil {
			return nil, err
		}
	}
	if err := c.query(ctx, qDNSBlockRecent, p, &out.Recent); err != nil {
		return nil, err
	}
	for i := range out.Clients {
		out.Clients[i].Key = unmap(out.Clients[i].Key)
	}
	for i := range out.Recent {
		out.Recent[i].Client = unmap(out.Recent[i].Client)
	}
	return out, nil
}
