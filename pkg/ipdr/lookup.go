package ipdr

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// Limits of one question.
const (
	defaultWindow = 2 * time.Minute
	maxWindow     = time.Hour
	// natLookback is how long before the moment asked about a translation may have started: a
	// busy connection lives for days. The NAT log is ordered by public address and port, so
	// looking far back is cheap when both are given.
	natLookback       = 30 * 24 * time.Hour
	natLookbackNoPort = 24 * time.Hour
	// startOnlyLookback is the same for routers that log only the start of a connection.
	startOnlyLookback = 6 * time.Hour
	maxCandidates     = 200
	maxLogins         = 500
	maxLoginPeriod    = 800 * 24 * time.Hour
	maxDestPeriod     = 31 * 24 * time.Hour
	maxDestUsers      = 1000
	// loginSlack allows for the time between a login and its first report.
	loginSlack = time.Minute
	// unconfirmedAfter is how long after its last confirmation an open login is doubted: three
	// missed 5-minute updates.
	unconfirmedAfter = 15 * time.Minute
)

// Engine answers questions from the stores of one host.
type Engine struct {
	Q Querier
	// Contact finds the customer behind a subscriber name; nil or a nil result: not known.
	Contact func(ctx context.Context, user string) *Contact
	Now     func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) contact(ctx context.Context, user string) *Contact {
	if e.Contact == nil || user == "" {
		return nil
	}
	return e.Contact(ctx, user)
}

// period is the time a question covers, widened by its window.
type period struct{ at, until, lo, hi time.Time }

func (e *Engine) moment(r Request) (period, error) {
	if r.At <= 0 {
		return period{}, bad("the time is missing")
	}
	w := defaultWindow
	if r.Window > 0 {
		w = min(time.Duration(r.Window)*time.Second, maxWindow)
	}
	p := period{at: time.UnixMilli(r.At).UTC()}
	p.until = p.at
	if r.Until > 0 {
		p.until = time.UnixMilli(r.Until).UTC()
	}
	if p.until.Before(p.at) {
		return p, bad("the end of the period is before its start")
	}
	// Requests name whole seconds: "12:00:05" is every moment of that second.
	if p.until.Nanosecond() == 0 {
		p.until = p.until.Add(time.Second - time.Millisecond)
	}
	if p.until.Sub(p.at) > 24*time.Hour+time.Second {
		return p, bad("the period is longer than 24 hours")
	}
	if p.at.After(e.now().Add(5 * time.Minute)) {
		return p, bad("the time is in the future")
	}
	p.lo, p.hi = p.at.Add(-w), p.until.Add(w)
	return p, nil
}

func (e *Engine) span(r Request, longest time.Duration) (from, to time.Time, err error) {
	now := e.now().UTC()
	to = now
	if r.To > 0 {
		to = time.UnixMilli(r.To).UTC()
	}
	from = to.Add(-24 * time.Hour)
	if r.From > 0 {
		from = time.UnixMilli(r.From).UTC()
	}
	if to.Before(from) {
		return from, to, bad("the end of the period is before its start")
	}
	if to.Sub(from) > longest {
		return from, to, bad("the period is longer than %d days", int(longest/(24*time.Hour)))
	}
	return from, to, nil
}

// Lookup answers one question.
func (e *Engine) Lookup(ctx context.Context, sc Scope, r Request) (*Answer, error) {
	a := &Answer{Request: r, Status: StatusNone, Candidates: []Candidate{}, Notes: []string{}, Searched: []string{}}
	for _, d := range sc.Devices {
		a.Searched = append(a.Searched, sc.name(d))
	}
	sort.Strings(a.Searched)
	if len(sc.Devices) == 0 {
		a.note("There is no appliance or router to search.")
		return a, nil
	}
	var err error
	switch r.Kind {
	case KindPublic:
		err = e.public(ctx, sc, r, a)
	case KindPrivate:
		err = e.private(ctx, sc, r, a)
	case KindUser, KindMAC:
		err = e.identity(ctx, sc, r, a)
	case KindDestination:
		err = e.destination(ctx, sc, r, a)
	default:
		err = bad("kind %q is not public, private, user, mac or destination", r.Kind)
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Answer) note(format string, v ...any) {
	s := fmt.Sprintf(format, v...)
	if !slices.Contains(a.Notes, s) {
		a.Notes = append(a.Notes, s)
	}
}

// ---- public address and port

type natRow struct {
	DeviceID string `json:"device_id"`
	Start    int64  `json:"start"`
	End      int64  `json:"end"`
	Proto    uint8  `json:"proto"`
	Src      string `json:"src"`
	SrcPort  uint16 `json:"src_port"`
	Pub      string `json:"pub"`
	PubPort  uint16 `json:"pub_port"`
	Dst      string `json:"dst"`
	DstPort  uint16 `json:"dst_port"`
	User     string `json:"user"`
	Exporter string `json:"exporter"`
}

// qPublic pairs each create of the public endpoint with the next delete of the same translation.
const qPublic = `
WITH fromUnixTimestamp64Milli({lo:Int64}) AS t_lo, fromUnixTimestamp64Milli({hi:Int64}) AS t_hi,
     fromUnixTimestamp64Milli({back:Int64}) AS t_back
SELECT c.device_id AS device_id, toUnixTimestamp64Milli(c.ts) AS start,
  if(d.ts = toDateTime64(0, 3, 'UTC'), 0, toUnixTimestamp64Milli(d.ts)) AS end,
  c.proto AS proto, IPv6NumToString(c.src_addr) AS src, c.src_port AS src_port,
  IPv6NumToString(c.nat_src_addr) AS pub, c.nat_src_port AS pub_port,
  IPv6NumToString(c.dst_addr) AS dst, c.dst_port AS dst_port, c.user AS user, c.exporter AS exporter
FROM
(
  SELECT device_id, ts, proto, src_addr, src_port, nat_src_addr, nat_src_port, dst_addr, dst_port, user, toString(exporter) AS exporter
  FROM nat_events
  WHERE device_id IN {devices:Array(String)} AND event = 'create' AND ts >= t_back AND ts <= t_hi
    AND nat_src_addr = toIPv6({pub:String}) AND ({port:UInt16} = 0 OR nat_src_port = {port:UInt16})
    AND ({proto:UInt8} = 0 OR proto = {proto:UInt8})
) AS c
ASOF LEFT JOIN
(
  SELECT device_id, ts, proto, src_addr, src_port, nat_src_addr, nat_src_port
  FROM nat_events
  WHERE device_id IN {devices:Array(String)} AND event = 'delete' AND ts >= t_back
    AND nat_src_addr = toIPv6({pub:String}) AND ({port:UInt16} = 0 OR nat_src_port = {port:UInt16})
    AND ({proto:UInt8} = 0 OR proto = {proto:UInt8})
) AS d
ON c.device_id = d.device_id AND c.proto = d.proto AND c.src_addr = d.src_addr AND c.src_port = d.src_port
  AND c.nat_src_addr = d.nat_src_addr AND c.nat_src_port = d.nat_src_port AND d.ts >= c.ts
WHERE d.ts = toDateTime64(0, 3, 'UTC') OR d.ts >= t_lo
ORDER BY start DESC
LIMIT {limit:UInt32}
SETTINGS join_use_nulls = 0`

func (e *Engine) public(ctx context.Context, sc Scope, r Request, a *Answer) error {
	pub, err := ParseAddr(r.Address)
	if err != nil {
		return bad("%v", err)
	}
	if !pub.Is4() {
		// IPv6 is not translated: the address itself is the subscriber's.
		a.note("%s is an IPv6 address: it is not shared, so the login that held it answers the question.", pub)
		return e.private(ctx, sc, r, a)
	}
	proto, err := ProtoNumber(r.Proto)
	if err != nil {
		return bad("%v", err)
	}
	p, err := e.moment(r)
	if err != nil {
		return err
	}
	var dst netip.Addr
	if r.Dst != "" {
		if dst, err = ParseAddr(r.Dst); err != nil {
			return bad("%v", err)
		}
	}
	back := p.lo.Add(-natLookback)
	if r.Port == 0 {
		back = p.lo.Add(-natLookbackNoPort)
		a.note("No port was given. Many subscribers share a public address, so the port is needed to name one.")
	}
	var rows []natRow
	if err := e.Q.Query(ctx, qPublic, map[string]string{"devices": sc.array(), "pub": IP6(pub), "port": itoa(r.Port), "proto": itoa(proto),
		"lo": itoa(ms(p.lo)), "hi": itoa(ms(p.hi)), "back": itoa(ms(back)), "limit": itoa(maxCandidates + 1)}, &rows); err != nil {
		return err
	}
	if len(rows) > maxCandidates {
		rows = rows[:maxCandidates]
		a.note("More than %d records fit; only the newest %d are shown. Give the port and protocol, or a shorter period.", maxCandidates, maxCandidates)
	}
	rows, ended, err := e.endOpen(ctx, sc, rows, p)
	if err != nil {
		return err
	}
	if ended > 0 {
		a.note("Left out: %d earlier translation(s) without a recorded end. The data plane that held them stopped before the time asked about.", ended)
	}
	a.Candidates = natCandidates(rows, sc, p)
	if err := e.blocks(ctx, sc, pub, r.Port, p, a); err != nil {
		return err
	}
	if err := e.mappings(ctx, sc, pub, r.Port, p, a); err != nil {
		return err
	}
	if err := e.destinations(ctx, a, p); err != nil {
		return err
	}
	if err := e.nameCandidates(ctx, sc, p, a); err != nil {
		return err
	}
	checkDestination(a, dst, r.DstPort)
	finish(a)
	return e.coverage(ctx, sc, p, []string{"nat_events", "logins"}, a)
}

// endOpen ends the translations whose end was not recorded and that cannot have lasted: a data
// plane that starts anew holds none of the earlier ones, and an installation that is gone holds
// none after its last record. Those that had ended before the period are left out and counted.
func (e *Engine) endOpen(ctx context.Context, sc Scope, rows []natRow, p period) ([]natRow, int, error) {
	open := func(r natRow) bool { return r.End == 0 && !strings.HasPrefix(r.Exporter, StartOnly) }
	var devices, former []string
	for _, r := range rows {
		if !open(r) || slices.Contains(devices, r.DeviceID) {
			continue
		}
		devices = append(devices, r.DeviceID)
		if sc.Former[r.DeviceID] {
			former = append(former, r.DeviceID)
		}
	}
	if len(devices) == 0 {
		return rows, 0, nil
	}
	type stop struct {
		DeviceID string `json:"device_id"`
		At       int64  `json:"at"`
	}
	var stops []stop // oldest first
	if err := e.Q.Query(ctx, `SELECT device_id, toUnixTimestamp64Milli(end_ts) AS at FROM ipdr_gaps
WHERE device_id IN {devices:Array(String)} AND kind = '`+Restarted+`' ORDER BY end_ts`, map[string]string{"devices": ArrayParam(devices)}, &stops); err != nil {
		return nil, 0, err
	}
	if len(former) > 0 {
		var last []stop
		if err := e.Q.Query(ctx, `SELECT device_id, max(t) AS at FROM
(
  SELECT toString(device_id) AS device_id, toUnixTimestamp64Milli(max(ts)) AS t FROM nat_events WHERE device_id IN {devices:Array(String)} GROUP BY device_id
  UNION ALL
  SELECT toString(device_id) AS device_id, toInt64(toUnixTimestamp(max(ts))) * 1000 + 999 AS t FROM device_health WHERE device_id IN {devices:Array(String)} GROUP BY device_id
) GROUP BY device_id`, map[string]string{"devices": ArrayParam(former)}, &last); err != nil {
			return nil, 0, err
		}
		stops = append(stops, last...)
	}
	out, left := make([]natRow, 0, len(rows)), 0
	for _, r := range rows {
		if open(r) {
			for _, s := range stops {
				if s.DeviceID == r.DeviceID && s.At >= r.Start {
					r.End = s.At
					break
				}
			}
			if r.End != 0 && r.End < ms(p.lo) {
				left++
				continue
			}
		}
		out = append(out, r)
	}
	return out, left, nil
}

// natCandidates turns translations into candidates: those that lasted into the moment asked
// about, and from routers that log only starts the last one before it.
func natCandidates(rows []natRow, sc Scope, p period) []Candidate {
	type key struct {
		dev   string
		proto uint8
		port  uint16
	}
	out := []Candidate{}
	taken := map[key]bool{}   // start-only: the newest start before the moment is found
	newer := map[key]string{} // the inside address of a later translation of the endpoint
	for _, r := range rows {  // newest first
		k := key{r.DeviceID, r.Proto, r.PubPort}
		c := Candidate{DeviceID: r.DeviceID, Device: sc.name(r.DeviceID), Method: "nat_log", User: r.User, Inside: Show(r.Src), InsidePort: r.SrcPort,
			Public: Show(r.Pub), PublicPort: r.PubPort, Proto: r.Proto, Dst: Show(r.Dst), DstPort: r.DstPort, Start: r.Start, End: r.End, Certainty: CertainExact}
		if strings.HasPrefix(r.Exporter, StartOnly) {
			inWindow := r.Start >= ms(p.lo)
			if !inWindow && (taken[k] || r.Start < ms(p.lo)-startOnlyLookback.Milliseconds()) {
				continue
			}
			if r.Start <= ms(p.at) {
				taken[k] = true
			}
			c.End, c.Certainty = 0, CertainLikely
			if inWindow {
				c.Certainty = CertainNear
			}
			c.Flags = append(c.Flags, "The router logs only the start of a connection; when it ended is not known.")
			out = append(out, c)
			continue
		}
		switch {
		case r.Start > ms(p.until) || (r.End != 0 && r.End < ms(p.at)):
			c.Certainty = CertainNear
		case r.End == 0 && newer[k] != "" && newer[k] != r.Src:
			c.Certainty = CertainLikely
			c.Flags = append(c.Flags, "The end of this translation was not recorded, and the port was given to another address later.")
		}
		newer[k] = r.Src
		out = append(out, c)
	}
	return out
}

// ---- port blocks and deterministic mappings

type blockRow struct {
	DeviceID string `json:"device_id"`
	Kind     string `json:"kind"`
	Inside   string `json:"i"`
	Public   string `json:"p"`
	First    uint16 `json:"first_port"`
	Last     uint16 `json:"last_port"`
	User     string `json:"user"`
	Start    int64  `json:"start"`
	Stop     int64  `json:"stop"`
}

const qBlocks = `SELECT device_id, kind, IPv6NumToString(inside) AS i, IPv6NumToString(public) AS p, first_port, last_port, user,
  toUnixTimestamp64Milli(start_ts) AS start, toUnixTimestamp64Milli(stop_ts) AS stop
FROM nat_blocks FINAL
WHERE device_id IN {devices:Array(String)} AND public = toIPv6({pub:String})
  AND ({port:UInt16} = 0 OR (first_port <= {port:UInt16} AND last_port >= {port:UInt16}))
  AND start_ts <= fromUnixTimestamp64Milli({hi:Int64}) AND (stop_ts = toDateTime64(0, 3, 'UTC') OR stop_ts >= fromUnixTimestamp64Milli({lo:Int64}))
ORDER BY start_ts DESC LIMIT {limit:UInt32}`

func (e *Engine) blocks(ctx context.Context, sc Scope, pub netip.Addr, port uint16, p period, a *Answer) error {
	var rows []blockRow
	if err := e.Q.Query(ctx, qBlocks, map[string]string{"devices": sc.array(), "pub": IP6(pub), "port": itoa(port),
		"lo": itoa(ms(p.lo)), "hi": itoa(ms(p.hi)), "limit": itoa(maxCandidates)}, &rows); err != nil {
		return err
	}
	for _, r := range rows {
		c := Candidate{DeviceID: r.DeviceID, Device: sc.name(r.DeviceID), Method: "port_block", User: r.User, Inside: Show(r.Inside), Public: Show(r.Public),
			PublicPort: port, FirstPort: r.First, LastPort: r.Last, Start: r.Start, End: r.Stop, Certainty: CertainExact}
		if r.Kind == "deterministic" {
			c.Method = "deterministic"
		}
		if r.Start > ms(p.until) || (r.Stop != 0 && r.Stop < ms(p.at)) {
			c.Certainty = CertainNear
		}
		a.Candidates = append(a.Candidates, c)
	}
	return nil
}

type mappingRow struct {
	DeviceID  string `json:"device_id"`
	Name      string `json:"name"`
	HostFirst string `json:"host_first"`
	HostLast  string `json:"host_last"`
	Ranges    string `json:"public_ranges"`
	PortFirst uint16 `json:"port_first"`
	PortLast  uint16 `json:"port_last"`
	BlockSize uint16 `json:"block_size"`
	Start     int64  `json:"start"`
	Stop      int64  `json:"stop"`
}

const qMappings = `SELECT device_id, name, IPv6NumToString(host_first) AS host_first, IPv6NumToString(host_last) AS host_last, public_ranges,
  port_first, port_last, block_size, toUnixTimestamp64Milli(start_ts) AS start, toUnixTimestamp64Milli(stop_ts) AS stop
FROM nat_mappings FINAL
WHERE device_id IN {devices:Array(String)}
  AND start_ts <= fromUnixTimestamp64Milli({hi:Int64}) AND (stop_ts = toDateTime64(0, 3, 'UTC') OR stop_ts >= fromUnixTimestamp64Milli({lo:Int64}))
ORDER BY device_id, start_ts`

// Mappings returns the deterministic mappings in force at some time in [lo, hi].
func (e *Engine) Mappings(ctx context.Context, sc Scope, lo, hi time.Time) ([]Mapping, error) {
	var rows []mappingRow
	if err := e.Q.Query(ctx, qMappings, map[string]string{"devices": sc.array(), "lo": itoa(ms(lo)), "hi": itoa(ms(hi))}, &rows); err != nil {
		return nil, err
	}
	out := []Mapping{}
	for _, r := range rows {
		m := Mapping{DeviceID: r.DeviceID, Name: r.Name, PortFirst: r.PortFirst, PortLast: r.PortLast, BlockSize: r.BlockSize, Start: r.Start, Stop: r.Stop}
		var err error
		if m.Public, err = ParseRanges(r.Ranges); err != nil {
			continue
		}
		m.HostFirst, _ = ParseAddr(r.HostFirst)
		m.HostLast, _ = ParseAddr(r.HostLast)
		out = append(out, m)
	}
	return out, nil
}

func (e *Engine) mappings(ctx context.Context, sc Scope, pub netip.Addr, port uint16, p period, a *Answer) error {
	ms1, err := e.Mappings(ctx, sc, p.lo, p.hi)
	if err != nil || port == 0 {
		return err
	}
	for _, m := range ms1 {
		b, ok := m.Reverse(pub, port)
		if !ok {
			continue
		}
		c := Candidate{DeviceID: m.DeviceID, Device: sc.name(m.DeviceID), Method: "deterministic", Inside: b.Host.String(), Public: pub.String(),
			PublicPort: port, FirstPort: b.First, LastPort: b.Last, Start: m.Start, End: m.Stop, Certainty: CertainExact,
			Flags: []string{fmt.Sprintf("Computed from the mapping %q: each subscriber owns a fixed block of ports. That a connection was made is not recorded.", m.Name)}}
		if m.Start > ms(p.until) || (m.Stop != 0 && m.Stop < ms(p.at)) {
			c.Certainty = CertainNear
		}
		a.Candidates = append(a.Candidates, c)
	}
	return nil
}

// ---- destinations of our own translations

type sessionRow struct {
	DeviceID string `json:"device_id"`
	Start    int64  `json:"start"`
	Proto    uint8  `json:"proto"`
	Src      string `json:"src"`
	SrcPort  uint16 `json:"src_port"`
	Dst      string `json:"dst"`
	DstPort  uint16 `json:"dst_port"`
	SNI      string `json:"sni"`
	User     string `json:"user"`
	MAC      string `json:"mac"`
	Host     string `json:"host"`
}

// destinations fills in the server of translations whose log has none (VPP's NAT events): the
// session the same inside endpoint started at that moment.
func (e *Engine) destinations(ctx context.Context, a *Answer, _ period) error {
	params := map[string]string{}
	var conds []string
	for i, c := range a.Candidates {
		if c.Method != "nat_log" || c.Dst != "" || len(conds) >= 50 {
			continue
		}
		n := itoa(i)
		params["d"+n], params["a"+n], params["p"+n], params["r"+n], params["t"+n] = c.DeviceID, IP6(mustAddr(c.Inside)), itoa(c.InsidePort), itoa(c.Proto), itoa(c.Start)
		conds = append(conds, fmt.Sprintf(`(device_id = {d%[1]s:String} AND start_ts BETWEEN fromUnixTimestamp64Milli({t%[1]s:Int64} - 2000) AND fromUnixTimestamp64Milli({t%[1]s:Int64} + 60000)
  AND src_addr = toIPv6({a%[1]s:String}) AND src_port = {p%[1]s:UInt16} AND proto = {r%[1]s:UInt8})`, n))
	}
	if len(conds) == 0 {
		return nil
	}
	var rows []sessionRow
	if err := e.Q.Query(ctx, `SELECT device_id, toUnixTimestamp64Milli(start_ts) AS start, proto, IPv6NumToString(src_addr) AS src, src_port,
  IPv6NumToString(dst_addr) AS dst, dst_port, sni, toString(client_user) AS user, toString(client_mac) AS mac, client_host AS host
FROM sessions FINAL WHERE `+strings.Join(conds, " OR ")+` ORDER BY start_ts LIMIT 500`, params, &rows); err != nil {
		return err
	}
	for i := range a.Candidates {
		c := &a.Candidates[i]
		if c.Method != "nat_log" || c.Dst != "" {
			continue
		}
		for _, s := range rows {
			if s.DeviceID == c.DeviceID && s.Proto == c.Proto && s.SrcPort == c.InsidePort && Show(s.Src) == c.Inside && s.Start >= c.Start-2000 && s.Start <= c.Start+60000 {
				c.Dst, c.DstPort, c.SNI = Show(s.Dst), s.DstPort, s.SNI
				if c.User == "" {
					c.User = s.User
				}
				c.MAC, c.Hostname = s.MAC, s.Host
				break
			}
		}
	}
	return nil
}

func mustAddr(s string) netip.Addr { a, _ := ParseAddr(s); return a }

// checkDestination compares the server the requester named with the records'.
func checkDestination(a *Answer, dst netip.Addr, port uint16) {
	if !dst.IsValid() && port == 0 {
		return
	}
	confirmed, unknown := false, false
	fits := func(c Candidate) bool {
		return (!dst.IsValid() || c.Dst == dst.String()) && (port == 0 || c.DstPort == port)
	}
	for i := range a.Candidates {
		c := &a.Candidates[i]
		switch {
		case c.Dst == "":
			unknown = true
		case fits(*c):
			confirmed = true
			c.Flags = append(c.Flags, "The server in the request matches this record.")
		default:
			c.Flags = append(c.Flags, "This record is for another server than the request names.")
		}
	}
	if confirmed {
		// The others used the same public port for another server.
		n := len(a.Candidates)
		a.Candidates = slices.DeleteFunc(a.Candidates, func(c Candidate) bool { return c.Dst != "" && !fits(c) })
		if d := n - len(a.Candidates); d > 0 {
			a.note("%d record(s) of the same public port for other servers were left out.", d)
		}
		return
	}
	if unknown {
		a.note("The server in the request could not be confirmed: the matching records do not hold one.")
	} else if len(a.Candidates) > 0 {
		a.note("No record of this public port is for the server in the request.")
	}
}

// ---- logins

type loginRow struct {
	DeviceID   string `json:"device_id"`
	LoginID    string `json:"login_id"`
	User       string `json:"user"`
	MAC        string `json:"mac"`
	Addr       string `json:"addr"`
	Prefix6    string `json:"prefix6"`
	PD6        string `json:"pd6"`
	Source     string `json:"source"`
	NAS        string `json:"nas"`
	NASPort    string `json:"nas_port"`
	Profile    string `json:"profile"`
	Hostname   string `json:"hostname"`
	Start      int64  `json:"start"`
	Stop       int64  `json:"stop"`
	LastSeen   int64  `json:"seen"`
	StartExact uint8  `json:"start_exact"`
	StopCause  string `json:"stop_cause"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
}

const loginCols = `device_id, login_id, user, mac, IPv6NumToString(addr) AS addr_s, prefix6, pd6, toString(source) AS source, toString(nas) AS nas, nas_port,
  toString(profile) AS profile, hostname, toUnixTimestamp64Milli(start_ts) AS start, toUnixTimestamp64Milli(stop_ts) AS stop,
  toUnixTimestamp64Milli(last_seen) AS seen, start_exact, stop_cause, bytes_in, bytes_out`

// overlap is the condition that a login lasted into [lo, hi].
const overlap = `start_ts <= fromUnixTimestamp64Milli({hi:Int64}) AND (stop_ts = toDateTime64(0, 3, 'UTC') OR stop_ts >= fromUnixTimestamp64Milli({lo:Int64}))`

func (r loginRow) login(sc Scope) Login {
	return Login{DeviceID: r.DeviceID, Device: sc.name(r.DeviceID), LoginID: r.LoginID, User: r.User, MAC: r.MAC, Address: Show(r.Addr), Prefix6: r.Prefix6, PD6: r.PD6,
		Source: r.Source, NAS: r.NAS, NASPort: r.NASPort, Profile: r.Profile, Hostname: r.Hostname, Start: r.Start, Stop: r.Stop, LastSeen: r.LastSeen,
		StartExact: r.StartExact == 1, StopCause: r.StopCause, BytesIn: r.BytesIn, BytesOut: r.BytesOut}
}

func (e *Engine) logins(ctx context.Context, sc Scope, where string, params map[string]string, limit int) ([]Login, error) {
	params["devices"], params["limit"] = sc.array(), itoa(limit)
	var rows []struct {
		loginRow
		AddrS string `json:"addr_s"`
	}
	if err := e.Q.Query(ctx, `SELECT `+loginCols+` FROM logins FINAL WHERE device_id IN {devices:Array(String)} AND `+where+` ORDER BY start_ts DESC LIMIT {limit:UInt32}`, params, &rows); err != nil {
		return nil, err
	}
	out := make([]Login, len(rows))
	for i, r := range rows {
		r.Addr = r.AddrS
		out[i] = r.login(sc)
	}
	return out, nil
}

// covers reports whether the login lasted at t, and doubt whether it was not confirmed then.
func (l Login) covers(t int64) (ok, doubt bool) {
	slack := loginSlack.Milliseconds()
	if l.Start-slack > t || (l.Stop != 0 && l.Stop+slack < t) {
		return false, false
	}
	return true, l.Stop == 0 && t > l.LastSeen+unconfirmedAfter.Milliseconds()
}

// nameCandidates adds the subscriber from the login that held the inside address when the record
// was made.
func (e *Engine) nameCandidates(ctx context.Context, sc Scope, p period, a *Answer) error {
	var addrs []string
	for _, c := range a.Candidates {
		if ip := mustAddr(c.Inside); ip.IsValid() && !slices.Contains(addrs, IP6(ip)) {
			addrs = append(addrs, IP6(ip))
		}
	}
	if len(addrs) == 0 {
		return nil
	}
	ls, err := e.logins(ctx, sc, overlap+` AND addr IN {addrs:Array(IPv6)}`,
		map[string]string{"addrs": ArrayParam(addrs), "lo": itoa(ms(p.lo.Add(-loginSlack))), "hi": itoa(ms(p.hi.Add(loginSlack)))}, 5000)
	if err != nil {
		return err
	}
	for i := range a.Candidates {
		c := &a.Candidates[i]
		t := min(max(ms(p.at), c.Start), max(ms(p.until), c.Start)) // the moment asked about, inside the record
		var best *Login
		for k := range ls {
			l := &ls[k]
			if l.DeviceID != c.DeviceID || l.Address != c.Inside {
				continue
			}
			ok, doubt := l.covers(t)
			if !ok || (best != nil && best.User != "" && l.User == "") {
				continue // a DHCP lease does not replace a named login
			}
			if best == nil || best.User == "" && l.User != "" || l.Start > best.Start {
				cp := *l
				best = &cp
				if doubt {
					cp.StopCause = "unconfirmed"
				}
			}
		}
		if best == nil {
			c.Contact = e.contact(ctx, c.User)
			continue
		}
		c.Login = best
		if best.StopCause == "unconfirmed" {
			best.StopCause = ""
			c.Flags = append(c.Flags, fmt.Sprintf("The login was last confirmed at %s UTC; its end was not reported.", time.UnixMilli(best.LastSeen).UTC().Format(time.DateTime)))
		}
		switch {
		case c.User == "":
			c.User = best.User
		case best.User != "" && !strings.EqualFold(c.User, best.User):
			c.Flags = append(c.Flags, fmt.Sprintf("The record names %q but the login at that time was %q.", c.User, best.User))
		}
		if c.MAC == "" {
			c.MAC = best.MAC
		}
		if c.Hostname == "" {
			c.Hostname = best.Hostname
		}
		c.Contact = e.contact(ctx, c.User)
	}
	return nil
}

var certaintyRank = map[string]int{CertainExact: 0, CertainNear: 1, CertainLikely: 2}

// subject identifies the subscriber of a candidate.
func (c Candidate) subject() string {
	if c.User != "" {
		return "user/" + strings.ToLower(c.User)
	}
	return c.DeviceID + "/" + c.Inside
}

// finish orders the candidates, best first, and derives the answer's status.
func finish(a *Answer) {
	sort.SliceStable(a.Candidates, func(i, j int) bool {
		return certaintyRank[a.Candidates[i].Certainty] < certaintyRank[a.Candidates[j].Certainty]
	})
	if len(a.Candidates) == 0 {
		a.Status = StatusNone
		return
	}
	best := a.Candidates[0].Certainty
	top, all, named := map[string]bool{}, map[string]bool{}, true
	for _, c := range a.Candidates {
		all[c.subject()] = true
		if c.Certainty == best {
			top[c.subject()] = true
			named = named && c.User != ""
		}
	}
	switch {
	case len(top) > 1:
		a.Status = StatusSeveral
		a.note("%d subscribers fit equally well. The public port was reused around this time; a more exact time, the protocol or the server's address narrows it down.", len(top))
	case best != CertainExact && len(all) > 1:
		// Nobody is known to have held the port at that moment: do not name one of them.
		a.Status = StatusSeveral
		a.note("%d subscribers used the public port around this time; the likeliest is listed first.", len(all))
	case named:
		a.Status = StatusMatch
	default:
		a.Status = StatusAddress
		a.note("The inside address is known, but no login or lease names its user at that time.")
	}
	if a.Status != StatusSeveral && len(all) > 1 {
		a.note("Other subscribers used the same public port shortly before or after; they are listed below the best match.")
	}
	// A router that logs only starts gives a near record whose start is not after the moment.
	c, until := a.Candidates[0], max(a.Request.At, a.Request.Until)+999
	if best == CertainNear && (c.End != 0 || c.Start > until) {
		a.note("No record covers the exact moment; the nearest ones are shown. Check the time and its time zone.")
	}
}

// ---- inside and IPv6 addresses

func (e *Engine) private(ctx context.Context, sc Scope, r Request, a *Answer) error {
	ip, err := ParseAddr(r.Address)
	if err != nil {
		return bad("%v", err)
	}
	p, err := e.moment(r)
	if err != nil {
		return err
	}
	where := overlap + ` AND addr = toIPv6({ip:String})`
	if ip.Is6() {
		where = overlap + ` AND (addr = toIPv6({ip:String}) OR isIPAddressInRange({ip:String}, if(prefix6 = '', '::/128', prefix6)) OR isIPAddressInRange({ip:String}, if(pd6 = '', '::/128', pd6)))`
	}
	param := IP6(ip)
	ls, err := e.logins(ctx, sc, where, map[string]string{"ip": param, "lo": itoa(ms(p.lo)), "hi": itoa(ms(p.hi))}, maxCandidates)
	if err != nil {
		return err
	}
	for i := range ls {
		l := ls[i]
		c := Candidate{DeviceID: l.DeviceID, Device: l.Device, Method: "login", User: l.User, MAC: l.MAC, Hostname: l.Hostname, Inside: ip.String(), Start: l.Start, End: l.Stop, Login: &l,
			Certainty: CertainExact, Contact: e.contact(ctx, l.User)}
		if l.Start > ms(p.until) || (l.Stop != 0 && l.Stop < ms(p.at)) {
			c.Certainty = CertainNear
		} else if _, doubt := l.covers(ms(p.at)); doubt {
			c.Certainty = CertainLikely
			c.Flags = append(c.Flags, fmt.Sprintf("The login was last confirmed at %s UTC; its end was not reported.", time.UnixMilli(l.LastSeen).UTC().Format(time.DateTime)))
		}
		a.Candidates = append(a.Candidates, c)
	}
	// A PPPoE login and the DHCP lease of the same address are one subscriber.
	if slices.ContainsFunc(a.Candidates, func(c Candidate) bool { return c.User != "" }) {
		a.Candidates = slices.DeleteFunc(a.Candidates, func(c Candidate) bool { return c.User == "" })
	}
	finish(a)
	if a.Status == StatusAddress {
		a.Notes = slices.DeleteFunc(a.Notes, func(n string) bool { return strings.HasPrefix(n, "The inside address is known") })
		a.note("The address was leased to a device; no user name is recorded for it.")
	}
	return e.coverage(ctx, sc, p, []string{"logins"}, a)
}

// ---- a subscriber's or device's logins

func (e *Engine) identity(ctx context.Context, sc Scope, r Request, a *Answer) error {
	from, to, err := e.span(r, maxLoginPeriod)
	if err != nil {
		return err
	}
	params := map[string]string{"lo": itoa(ms(from)), "hi": itoa(ms(to))}
	where := overlap
	if r.Kind == KindMAC {
		mac := NormalizeMAC(r.MAC)
		if mac == "" {
			return bad("%q is not a MAC address", r.MAC)
		}
		params["mac"] = mac
		where += ` AND mac = {mac:String}`
	} else {
		u := strings.TrimSpace(r.User)
		if u == "" {
			return bad("the user name is missing")
		}
		params["user"] = strings.ToLower(u)
		where += ` AND lower(user) = {user:String}`
	}
	if a.Logins, err = e.logins(ctx, sc, where, params, maxLogins+1); err != nil {
		return err
	}
	if len(a.Logins) > maxLogins {
		a.Logins = a.Logins[:maxLogins]
		a.note("More than %d logins; only the newest are shown. Choose a shorter period.", maxLogins)
	}
	if len(a.Logins) > 0 {
		a.Status = StatusMatch
	}
	return e.coverage(ctx, sc, period{at: from, until: to, lo: from, hi: to}, []string{"logins"}, a)
}

// ---- coverage

// Begins is when the records of each table begin, per the scope (unix ms; absent: no records).
func (e *Engine) Begins(ctx context.Context, sc Scope) (map[string]int64, error) {
	out := map[string]int64{}
	for table, col := range map[string]string{"nat_events": "ts", "logins": "start_ts"} {
		var rows []struct {
			N     uint64 `json:"n"`
			Begin int64  `json:"begin"`
		}
		if err := e.Q.Query(ctx, `SELECT count() AS n, toUnixTimestamp64Milli(min(`+col+`)) AS begin FROM `+table+` WHERE device_id IN {devices:Array(String)}`,
			map[string]string{"devices": sc.array()}, &rows); err != nil {
			return nil, err
		}
		if len(rows) == 1 && rows[0].N > 0 {
			out[table] = rows[0].Begin
		}
	}
	return out, nil
}

var tableNames = map[string]string{"nat_events": "NAT log", "logins": "login history"}

// Gap is a period in which records may be missing.
type Gap struct {
	DeviceID string `json:"device_id"`
	Device   string `json:"device"`
	Kind     string `json:"kind"`
	Start    int64  `json:"start"`
	End      int64  `json:"end"`
	Lost     uint64 `json:"lost"`
	Detail   string `json:"detail"`
}

// Gaps lists the interruptions overlapping [lo, hi], newest first.
func (e *Engine) Gaps(ctx context.Context, sc Scope, lo, hi time.Time, limit int) ([]Gap, error) {
	out := []Gap{}
	err := e.Q.Query(ctx, `SELECT device_id, toString(kind) AS kind, toUnixTimestamp64Milli(start_ts) AS start, toUnixTimestamp64Milli(end_ts) AS end, lost, detail
FROM ipdr_gaps WHERE device_id IN {devices:Array(String)} AND kind != '`+Restarted+`' AND start_ts <= fromUnixTimestamp64Milli({hi:Int64}) AND end_ts >= fromUnixTimestamp64Milli({lo:Int64})
ORDER BY start_ts DESC LIMIT {limit:UInt32}`, map[string]string{"devices": sc.array(), "lo": itoa(ms(lo)), "hi": itoa(ms(hi)), "limit": itoa(limit)}, &out)
	for i := range out {
		out[i].Device = sc.name(out[i].DeviceID)
	}
	return out, err
}

// coverage notes when the period asked about is before the records begin, or overlaps a gap.
func (e *Engine) coverage(ctx context.Context, sc Scope, p period, tables []string, a *Answer) error {
	begins, err := e.Begins(ctx, sc)
	if err != nil {
		return err
	}
	for _, t := range tables {
		b, ok := begins[t]
		switch {
		case !ok:
			a.note("The %s holds no records.", tableNames[t])
		case ms(p.at) < b:
			a.note("The %s begins at %s UTC, after the start of the time asked about.", tableNames[t], time.UnixMilli(b).UTC().Format(time.DateTime))
		}
	}
	gaps, err := e.Gaps(ctx, sc, p.lo, p.hi, 5)
	if err != nil {
		return err
	}
	for _, g := range gaps {
		a.note("Records of %s may be missing between %s and %s UTC (%s).", g.Device, time.UnixMilli(g.Start).UTC().Format(time.DateTime), time.UnixMilli(g.End).UTC().Format(time.DateTime), g.Detail)
	}
	return nil
}
