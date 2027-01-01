package ipdr

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// Feed is one appliance or router and how recent its records are.
type Feed struct {
	DeviceID string `json:"device_id"`
	Device   string `json:"device"`
	// LastNAT and LastLogin are the newest records (unix ms; 0: none in the last 7 days).
	LastNAT   int64  `json:"last_nat"`
	LastLogin int64  `json:"last_login"`
	NAT24h    uint64 `json:"nat_24h"`
	Online    uint64 `json:"online"`
}

// Attention is something a person should look at.
type Attention struct {
	Level string `json:"level" jsonschema:"enum=critical,enum=warning,enum=info"`
	Text  string `json:"text"`
	// Link is the page that deals with it: case/<id>, feeds, capacity.
	Link string `json:"link,omitempty"`
}

// Overview is the portal's first page.
type Overview struct {
	OpenCases     int `json:"open_cases"`
	OverdueCases  int `json:"overdue_cases"`
	Searches30d   int `json:"searches_30d"`
	SearchesPrior int `json:"searches_prior_30d"`
	// Online are the subscribers logged in now; Logins24h and NAT24h count the last 24 hours,
	// the Prior values the 24 hours before.
	Online         uint64           `json:"online"`
	Logins24h      uint64           `json:"logins_24h"`
	LoginsPrior    uint64           `json:"logins_prior_24h"`
	NAT24h         uint64           `json:"nat_24h"`
	NATPrior       uint64           `json:"nat_prior_24h"`
	Timeline       []Point          `json:"timeline" jsonschema:"description=Translations per hour, last 48 hours"`
	LoginTimeline  []Point          `json:"login_timeline"`
	Feeds          []Feed           `json:"feeds"`
	Gaps           []Gap            `json:"gaps"`
	Begins         map[string]int64 `json:"begins" jsonschema:"description=When the records of each table begin"`
	Attention      []Attention      `json:"attention"`
	RecentSearches []Search         `json:"recent_searches"`
}

func (e *Engine) hourly(ctx context.Context, sc Scope, table, ts, where string) ([]Point, uint64, uint64, error) {
	var rows []struct {
		Hour  int64  `json:"hour"`
		Count uint64 `json:"count"`
		Cur   uint64 `json:"cur"`
	}
	now := e.now().UTC()
	start := now.Add(-48 * time.Hour)
	err := e.Q.Query(ctx, `SELECT toUnixTimestamp(toStartOfHour(`+ts+`)) * 1000 AS hour, count() AS count, countIf(`+ts+` >= fromUnixTimestamp64Milli({half:Int64})) AS cur FROM `+table+`
WHERE device_id IN {devices:Array(String)} AND `+ts+` >= fromUnixTimestamp64Milli({from:Int64}) AND `+ts+` <= fromUnixTimestamp64Milli({to:Int64})`+where+` GROUP BY hour ORDER BY hour`,
		map[string]string{"devices": sc.array(), "from": itoa(ms(start)), "half": itoa(ms(now.Add(-24 * time.Hour))), "to": itoa(ms(now))}, &rows)
	if err != nil {
		return nil, 0, 0, err
	}
	var cur, prior uint64
	pts := make([]Point, len(rows))
	for i, r := range rows {
		pts[i] = Point{r.Hour, r.Count}
		cur, prior = cur+r.Cur, prior+r.Count-r.Cur
	}
	// Whole hours only: a part of one looks like a drop.
	return fill(pts, ms(start.Truncate(time.Hour).Add(time.Hour)), ms(now.Truncate(time.Hour)), time.Hour.Milliseconds()), cur, prior, nil
}

// fill gives every interval from the first to before end its point: no records is 0, not a gap.
func fill(pts []Point, first, end, step int64) []Point {
	count := map[int64]uint64{}
	for _, p := range pts {
		count[p.TS] = p.Count
	}
	out := make([]Point, 0, (end-first)/step+1)
	for t := first; t < end; t += step {
		out = append(out, Point{t, count[t]})
	}
	return out
}

// Feeds lists every source of the scope with its newest records.
func (e *Engine) Feeds(ctx context.Context, sc Scope) ([]Feed, error) {
	by := map[string]*Feed{}
	for _, d := range sc.Devices {
		by[d] = &Feed{DeviceID: d, Device: sc.name(d)}
	}
	now := e.now()
	p := map[string]string{"devices": sc.array(), "week": itoa(ms(now.Add(-7 * 24 * time.Hour))), "day": itoa(ms(now.Add(-24 * time.Hour))), "live": itoa(ms(now.Add(-unconfirmedAfter)))}
	var nat []struct {
		D    string `json:"d"`
		Last int64  `json:"last"`
		N    uint64 `json:"n"`
	}
	if err := e.Q.Query(ctx, `SELECT device_id AS d, toUnixTimestamp64Milli(max(ts)) AS last, countIf(event = 'create' AND ts >= fromUnixTimestamp64Milli({day:Int64})) AS n
FROM nat_events WHERE device_id IN {devices:Array(String)} AND ts >= fromUnixTimestamp64Milli({week:Int64}) GROUP BY d`, p, &nat); err != nil {
		return nil, err
	}
	for _, r := range nat {
		if f := by[r.D]; f != nil {
			f.LastNAT, f.NAT24h = r.Last, r.N
		}
	}
	nat = nil
	if err := e.Q.Query(ctx, `SELECT device_id AS d, toUnixTimestamp64Milli(max(last_seen)) AS last, uniqExactIf(if(user = '', mac, user), stop_ts = toDateTime64(0, 3, 'UTC') AND last_seen >= fromUnixTimestamp64Milli({live:Int64}) AND user != '') AS n
FROM logins FINAL WHERE device_id IN {devices:Array(String)} AND last_seen >= fromUnixTimestamp64Milli({week:Int64}) GROUP BY d`, p, &nat); err != nil {
		return nil, err
	}
	for _, r := range nat {
		if f := by[r.D]; f != nil {
			f.LastLogin, f.Online = r.Last, r.N
		}
	}
	out := make([]Feed, 0, len(by))
	for _, f := range by {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	return out, nil
}

// Overview gathers the records' part of the first page.
func (e *Engine) Overview(ctx context.Context, sc Scope) (*Overview, error) {
	o := &Overview{Attention: []Attention{}, RecentSearches: []Search{}, Gaps: []Gap{}, Feeds: []Feed{}, Timeline: []Point{}, LoginTimeline: []Point{}, Begins: map[string]int64{}}
	if len(sc.Devices) == 0 {
		return o, nil
	}
	var err error
	if o.Timeline, o.NAT24h, o.NATPrior, err = e.hourly(ctx, sc, "nat_events", "ts", ` AND event = 'create'`); err != nil {
		return nil, err
	}
	if o.LoginTimeline, o.Logins24h, o.LoginsPrior, err = e.hourly(ctx, sc, "logins FINAL", "start_ts", ` AND user != ''`); err != nil {
		return nil, err
	}
	if o.Feeds, err = e.Feeds(ctx, sc); err != nil {
		return nil, err
	}
	now := e.now()
	for _, f := range o.Feeds {
		o.Online += f.Online
		last := max(f.LastNAT, f.LastLogin)
		if !sc.Former[f.DeviceID] && last != 0 && ms(now)-last > time.Hour.Milliseconds() {
			o.Attention = append(o.Attention, Attention{"warning", fmt.Sprintf("%s has sent no translation or login for %s.", f.Device, longFor(now.Sub(time.UnixMilli(last)))), "feeds"})
		}
	}
	if o.Gaps, err = e.Gaps(ctx, sc, now.Add(-7*24*time.Hour), now, 50); err != nil {
		return nil, err
	}
	if len(o.Gaps) > 0 {
		o.Attention = append(o.Attention, Attention{"warning", "Records may be missing for some periods of the last 7 days.", "feeds"})
	}
	if o.Begins, err = e.Begins(ctx, sc); err != nil {
		return nil, err
	}
	return o, nil
}

// PortUse is how full one public address, or one subscriber's share of ports, was.
type PortUse struct {
	Device string `json:"device"`
	Label  string `json:"label"`
	Proto  string `json:"proto"`
	// Ports were in use in the busiest five minutes, of Of.
	Ports   uint64  `json:"ports"`
	Of      uint64  `json:"of"`
	Percent float64 `json:"percent"`
	At      int64   `json:"at"`
}

// Pool is how many subscribers a mapping holds, or the blocks of a public address in use.
type Pool struct {
	Device  string  `json:"device"`
	Label   string  `json:"label"`
	Kind    string  `json:"kind" jsonschema:"enum=deterministic,enum=blocks"`
	Used    uint64  `json:"used"`
	Of      uint64  `json:"of"`
	Percent float64 `json:"percent"`
	// Ports is how many ports each subscriber has.
	Ports uint64 `json:"ports"`
}

// Capacity is how full the NAT was in the last 24 hours.
type Capacity struct {
	Addresses   []PortUse `json:"addresses"`
	Subscribers []PortUse `json:"subscribers"`
	Pools       []Pool    `json:"pools"`
}

// Levels at which a full NAT needs attention, in per cent.
const (
	capacityWarn     = 75
	capacityCritical = 90
)

const usablePorts = 65536 - 1024

func percent(a, b uint64) float64 {
	if b == 0 {
		return 0
	}
	return float64(a*1000/b) / 10
}

// Capacity measures the last 24 hours.
func (e *Engine) Capacity(ctx context.Context, sc Scope) (*Capacity, error) {
	now := e.now()
	c := &Capacity{Addresses: []PortUse{}, Subscribers: []PortUse{}, Pools: []Pool{}}
	p := map[string]string{"devices": sc.array(), "from": itoa(ms(now.Add(-24 * time.Hour)))}
	type row struct {
		D     string `json:"d"`
		A     string `json:"a"`
		Proto uint8  `json:"proto"`
		Ports uint64 `json:"ports"`
		At    int64  `json:"at"`
	}
	top := func(group, source string) ([]row, error) {
		var rows []row
		err := e.Q.Query(ctx, `SELECT d, IPv6NumToString(addr) AS a, proto, max(n) AS ports, toUnixTimestamp(argMax(b, n)) * 1000 AS at FROM (
  SELECT device_id AS d, `+group+` AS addr, proto, toStartOfFiveMinutes(t) AS b, uniqExact(nat_src_addr, nat_src_port) AS n FROM (`+source+`)
  WHERE proto IN (6, 17) GROUP BY d, addr, proto, b) GROUP BY d, addr, proto ORDER BY ports DESC LIMIT 50`, p, &rows)
		return rows, err
	}
	// Deterministic NAT logs no events; its connections are in the sessions.
	const source = `SELECT toString(device_id) AS device_id, ts AS t, proto, src_addr, nat_src_addr, nat_src_port FROM nat_events
    WHERE device_id IN {devices:Array(String)} AND event = 'create' AND ts >= fromUnixTimestamp64Milli({from:Int64})
  UNION ALL SELECT toString(device_id), start_ts, proto, src_addr, nat_src_addr, nat_src_port FROM sessions FINAL
    WHERE device_id IN {devices:Array(String)} AND start_ts >= fromUnixTimestamp64Milli({from:Int64}) AND nat_src_port != 0 AND nat_src_addr != src_addr AND verdict != 'deny' AND verdict != 'reject'`
	rows, err := top("nat_src_addr", source)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		c.Addresses = append(c.Addresses, PortUse{sc.name(r.D), Show(r.A), ProtoName(r.Proto), r.Ports, usablePorts, percent(r.Ports, usablePorts), r.At})
	}
	maps, err := e.Mappings(ctx, sc, now.Add(-time.Minute), now)
	if err != nil {
		return nil, err
	}
	if rows, err = top("src_addr", source); err != nil {
		return nil, err
	}
	for _, r := range rows {
		of := uint64(usablePorts)
		for _, m := range maps {
			if _, ok := m.Forward(mustAddr(r.A)); ok && m.DeviceID == r.D {
				of = uint64(m.BlockSize)
			}
		}
		c.Subscribers = append(c.Subscribers, PortUse{sc.name(r.D), Show(r.A), ProtoName(r.Proto), r.Ports, of, percent(min(r.Ports, of), of), r.At})
	}
	sort.SliceStable(c.Subscribers, func(i, j int) bool { return c.Subscribers[i].Percent > c.Subscribers[j].Percent })
	for _, m := range maps {
		c.Pools = append(c.Pools, Pool{sc.name(m.DeviceID), m.Name, "deterministic", m.Hosts(), m.Capacity(), percent(m.Hosts(), m.Capacity()), uint64(m.BlockSize)})
	}
	var blocks []struct {
		D    string `json:"d"`
		A    string `json:"a"`
		N    uint64 `json:"n"`
		Size uint64 `json:"size"`
	}
	if err := e.Q.Query(ctx, `SELECT device_id AS d, IPv6NumToString(public) AS a, count() AS n, toUInt64(any(last_port) - any(first_port) + 1) AS size FROM nat_blocks FINAL
WHERE device_id IN {devices:Array(String)} AND kind = 'pba' AND stop_ts = toDateTime64(0, 3, 'UTC') GROUP BY d, public ORDER BY n DESC LIMIT 50`, p, &blocks); err != nil {
		return nil, err
	}
	for _, b := range blocks {
		if b.Size > 0 {
			of := usablePorts / b.Size
			c.Pools = append(c.Pools, Pool{sc.name(b.D), Show(b.A), "blocks", b.N, of, percent(b.N, of), b.Size})
		}
	}
	return c, nil
}

// Attention lists what is close to full.
func (c *Capacity) Attention() []Attention {
	var out []Attention
	add := func(pc float64, format string, v ...any) {
		if pc >= capacityWarn && len(out) < 5 {
			l := "warning"
			if pc >= capacityCritical {
				l = "critical"
			}
			out = append(out, Attention{l, fmt.Sprintf(format, v...), "capacity"})
		}
	}
	for _, a := range c.Addresses {
		add(a.Percent, "Public address %s used %.0f%% of its %s ports in its busiest five minutes.", a.Label, a.Percent, a.Proto)
	}
	for _, a := range c.Subscribers {
		add(a.Percent, "Subscriber address %s used %.0f%% of its %s ports in its busiest five minutes.", a.Label, a.Percent, a.Proto)
	}
	for _, p := range c.Pools {
		if p.Kind == "blocks" {
			add(p.Percent, "%.0f%% of the port blocks of %s are in use.", p.Percent, p.Label)
		}
	}
	return out
}

// longFor says a duration in words.
func longFor(d time.Duration) string {
	n, unit := int(d.Hours()), "hour"
	if n >= 48 {
		n, unit = n/24, "day"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}
