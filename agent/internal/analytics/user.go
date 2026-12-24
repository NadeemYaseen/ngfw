package analytics

import (
	"context"
	"fmt"
	"strconv"
)

// UserPoint is one timeline bucket of a user's traffic (both directions).
type UserPoint struct {
	TS    int64   `json:"ts"` // unix ms, bucket start
	Bytes float64 `json:"bytes"`
}

// UserAddress is traffic per client address a user's traffic came from.
type UserAddress struct {
	Addr     string  `json:"addr"`
	Bytes    float64 `json:"bytes"`
	Flows    float64 `json:"flows"`
	LastSeen int64   `json:"last_seen"` // unix ms
}

// UserDetail is one user's traffic over all the addresses they used (TEL-07): the per-user
// rollup of the traffic stamped with the user (ADR-0055), kept a year.
type UserDetail struct {
	User      string        `json:"user"`
	Window    string        `json:"window"`
	Bytes     float64       `json:"bytes"`
	Flows     float64       `json:"flows"`
	Timeline  []UserPoint   `json:"timeline"`
	Apps      []ClientApp   `json:"apps"`
	Addresses []UserAddress `json:"addresses" jsonschema:"description=Client addresses the user's traffic came from, by volume (at most 20)"`
	// Monthly is the user's traffic per calendar month (UTC), last 12 months.
	Monthly []UserPoint `json:"monthly"`
}

// The column is qualified: the queries' "ts" alias would shadow it.
const userWhere = `device_id = {device:String} AND user = {user:String} AND user_stats_1m.ts >= now() - toIntervalMinute({minutes:UInt32})`

const qUserTotals = `SELECT toFloat64(sum(bytes)) AS bytes, toFloat64(sum(flows)) AS flows FROM user_stats_1m WHERE ` + userWhere

const qUserTimeline = `SELECT toUnixTimestamp(toStartOfInterval(user_stats_1m.ts, toIntervalSecond({bucket:UInt32}))) * 1000 AS ts,
  toFloat64(sum(bytes)) AS bytes
FROM user_stats_1m WHERE ` + userWhere + ` GROUP BY ts ORDER BY ts`

const qUserApps = `SELECT app, toFloat64(sum(bytes)) AS bytes, toFloat64(sum(flows)) AS flows
FROM user_stats_1m WHERE ` + userWhere + ` AND app != '' GROUP BY app ORDER BY bytes DESC LIMIT 10`

const qUserAddresses = `SELECT IPv6NumToString(client_addr) AS addr, toFloat64(sum(bytes)) AS bytes, toFloat64(sum(flows)) AS flows,
  toUnixTimestamp(max(user_stats_1m.ts)) * 1000 AS last_seen
FROM user_stats_1m WHERE ` + userWhere + ` GROUP BY client_addr ORDER BY bytes DESC LIMIT 20`

const qUserMonthly = `SELECT toUnixTimestamp(toDateTime(toStartOfMonth(user_stats_1m.ts))) * 1000 AS ts, toFloat64(sum(bytes)) AS bytes
FROM user_stats_1m WHERE device_id = {device:String} AND user = {user:String}
  AND user_stats_1m.ts >= toStartOfMonth(now()) - INTERVAL 11 MONTH GROUP BY ts ORDER BY ts`

// UserDetail gathers one user's traffic, applications and addresses in a window (the long
// windows too: the rollup is kept a year).
func (c *Client) UserDetail(ctx context.Context, user, window string) (*UserDetail, error) {
	if user == "" {
		return nil, fmt.Errorf("%w: user is required", ErrBadFilter)
	}
	f := Filter{User: user, Window: window, Long: true}
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	minutes, _ := strconv.Atoi(p["minutes"])
	p["bucket"] = strconv.Itoa(max(60, minutes)) // about 60 points per window
	if window == "" {
		window = "24h"
	}
	d := &UserDetail{User: user, Window: window, Timeline: []UserPoint{}, Apps: []ClientApp{}, Addresses: []UserAddress{}, Monthly: []UserPoint{}}
	var totals []struct{ Bytes, Flows float64 }
	if err := c.query(ctx, qUserTotals, p, &totals); err != nil {
		return nil, err
	}
	if len(totals) > 0 {
		d.Bytes, d.Flows = totals[0].Bytes, totals[0].Flows
	}
	for _, q := range []struct {
		sql string
		dst any
	}{{qUserTimeline, &d.Timeline}, {qUserApps, &d.Apps}, {qUserAddresses, &d.Addresses}, {qUserMonthly, &d.Monthly}} {
		if err := c.query(ctx, q.sql, p, q.dst); err != nil {
			return nil, err
		}
	}
	for i := range d.Addresses {
		d.Addresses[i].Addr = unmap(d.Addresses[i].Addr)
	}
	return d, nil
}
