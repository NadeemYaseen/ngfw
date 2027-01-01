package ipdr

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Connection is one connection of a subscriber.
type Connection struct {
	DeviceID   string `json:"device_id"`
	Device     string `json:"device"`
	TS         int64  `json:"ts"`
	Proto      uint8  `json:"proto"`
	User       string `json:"user"`
	Inside     string `json:"inside"`
	InsidePort uint16 `json:"inside_port"`
	Public     string `json:"public"`
	PublicPort uint16 `json:"public_port"`
	Dst        string `json:"dst"`
	DstPort    uint16 `json:"dst_port"`
	SNI        string `json:"sni"`
	App        string `json:"app"`
	Country    string `json:"country"`
	ASN        uint32 `json:"asn"`
	Network    string `json:"network" jsonschema:"description=Owner of the destination's network"`
	Bytes      uint64 `json:"bytes"`
}

// ConnFilter selects connections.
type ConnFilter struct {
	User, Address string
	Dst           string
	DstPort       uint16
	From, To      int64
	Before        int64
	Limit         int
}

// connSQL is the connections of both kinds of source: the firewall's sessions and the
// translations of other vendors' routers. %s is the condition on ts, user, src, dst and dport.
// Denied attempts are not connections.
const connSQL = `SELECT * FROM (
SELECT toString(device_id) AS device_id, start_ts AS t, proto, toString(client_user) AS user, src_addr AS src, src_port AS sport, nat_src_addr AS pub, nat_src_port AS pport,
  dst_addr AS dst, dst_port AS dport, sni, toString(app) AS app, replaceAll(toString(dst_country), '\0', '') AS country, dst_asn AS asn, bytes_fwd + bytes_rev AS bytes
FROM sessions FINAL
WHERE device_id IN {devices:Array(String)} AND start_ts >= fromUnixTimestamp64Milli({from:Int64}) AND start_ts < fromUnixTimestamp64Milli({to:Int64}) AND verdict != 'deny' AND verdict != 'reject'
UNION ALL
SELECT toString(device_id), ts, proto, user, src_addr, src_port, nat_src_addr, nat_src_port, dst_addr, dst_port, '', '', '', toUInt32(0), toUInt64(0)
FROM nat_events
WHERE device_id IN {devices:Array(String)} AND event = 'create' AND exporter != 'vpp' AND ts >= fromUnixTimestamp64Milli({from:Int64}) AND ts < fromUnixTimestamp64Milli({to:Int64})
) WHERE `

// who is the condition selecting a subscriber's connections: the name on the record, or the
// addresses their logins held, each for its time.
func who(user, addr string, ls []Login, params map[string]string) string {
	var or []string
	if user != "" {
		params["user"] = strings.ToLower(user)
		or = append(or, `lower(user) = {user:String}`)
		for i, l := range ls {
			if i >= 100 {
				break
			}
			ip := mustAddr(l.Address)
			if !ip.IsValid() || ip.IsUnspecified() {
				continue
			}
			end := l.Stop
			if end == 0 {
				end = l.LastSeen + unconfirmedAfter.Milliseconds()
			}
			n := itoa(i)
			params["la"+n], params["lf"+n], params["lt"+n], params["ld"+n] = IP6(ip), itoa(l.Start-loginSlack.Milliseconds()), itoa(end), l.DeviceID
			or = append(or, fmt.Sprintf(`(user = '' AND device_id = {ld%[1]s:String} AND src = toIPv6({la%[1]s:String}) AND t BETWEEN fromUnixTimestamp64Milli({lf%[1]s:Int64}) AND fromUnixTimestamp64Milli({lt%[1]s:Int64}))`, n))
		}
	}
	if addr != "" {
		params["src"] = IP6(mustAddr(addr))
		or = append(or, `src = toIPv6({src:String})`)
	}
	if len(or) == 0 {
		return "1"
	}
	return "(" + strings.Join(or, " OR ") + ")"
}

// Connections lists connections, newest first.
func (e *Engine) Connections(ctx context.Context, sc Scope, f ConnFilter) ([]Connection, error) {
	from, to, err := e.span(Request{From: f.From, To: f.To}, maxDestPeriod)
	if err != nil {
		return nil, err
	}
	if f.Before > 0 && f.Before < ms(to) {
		to = time.UnixMilli(f.Before)
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	params := map[string]string{"devices": sc.array(), "from": itoa(ms(from)), "to": itoa(ms(to)), "limit": itoa(limit), "dport": itoa(f.DstPort)}
	if f.Address != "" {
		if _, err := ParseAddr(f.Address); err != nil {
			return nil, bad("%v", err)
		}
	}
	var ls []Login
	if f.User != "" {
		if ls, err = e.userLogins(ctx, sc, f.User, from, to, 100); err != nil {
			return nil, err
		}
	}
	cond := who(f.User, f.Address, ls, params) + ` AND ({dport:UInt16} = 0 OR dport = {dport:UInt16})`
	if f.Dst != "" {
		d, err := ParseAddr(f.Dst)
		if err != nil {
			return nil, bad("%v", err)
		}
		params["dst"] = IP6(d)
		cond += ` AND dst = toIPv6({dst:String})`
	}
	var rows []struct {
		Connection
		Src string `json:"src"`
		Pub string `json:"pub"`
		D   string `json:"d"`
	}
	if err := e.Q.Query(ctx, `SELECT device_id, toUnixTimestamp64Milli(t) AS ts, proto, user, IPv6NumToString(src) AS src, sport AS inside_port, IPv6NumToString(pub) AS pub, pport AS public_port,
  IPv6NumToString(dst) AS d, dport AS dst_port, sni, app, country, asn, bytes FROM (`+connSQL+cond+`) ORDER BY ts DESC LIMIT {limit:UInt32}`, params, &rows); err != nil {
		return nil, err
	}
	out := make([]Connection, len(rows))
	for i, r := range rows {
		r.Inside, r.Public, r.Dst, r.Device = Show(r.Src), Show(r.Pub), Show(r.D), sc.name(r.DeviceID)
		out[i] = r.Connection
	}
	return out, nil
}

func (e *Engine) userLogins(ctx context.Context, sc Scope, user string, from, to time.Time, limit int) ([]Login, error) {
	return e.logins(ctx, sc, overlap+` AND lower(user) = {user:String}`, map[string]string{"user": strings.ToLower(strings.TrimSpace(user)), "lo": itoa(ms(from)), "hi": itoa(ms(to))}, limit)
}

// PublicUse is one public address a subscriber's connections left from.
type PublicUse struct {
	Public string `json:"public"`
	Ports  uint64 `json:"ports"`
	Conns  uint64 `json:"connections"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
}

// Share is a ranked entry.
type Share struct {
	Label       string `json:"label"`
	Connections uint64 `json:"connections"`
	Bytes       uint64 `json:"bytes"`
}

// Point is one interval of a timeline.
type Point struct {
	TS    int64  `json:"ts"`
	Count uint64 `json:"count"`
}

// Subscriber is one subscriber's page.
type Subscriber struct {
	User    string   `json:"user"`
	Contact *Contact `json:"contact,omitempty"`
	Online  bool     `json:"online"`
	// Current are the logins that last now.
	Current []Login `json:"current"`
	Logins  []Login `json:"logins"`
	From    int64   `json:"from"`
	To      int64   `json:"to"`

	Connections  uint64      `json:"connections"`
	Timeline     []Point     `json:"timeline"`
	PublicUse    []PublicUse `json:"public_use"`
	Destinations []Share     `json:"destinations"`
	Countries    []Share     `json:"countries"`
	Services     []Share     `json:"services" jsonschema:"description=By server port and protocol"`
	Networks     []uint32    `json:"-"`
	// Notes say what is not shown and why.
	Notes []string `json:"notes"`
}

// SubscriberPage gathers a subscriber's logins and what their connections were.
func (e *Engine) SubscriberPage(ctx context.Context, sc Scope, user string, from, to int64) (*Subscriber, error) {
	user = strings.TrimSpace(user)
	if user == "" {
		return nil, bad("the user name is missing")
	}
	f, t, err := e.span(Request{From: from, To: to}, maxDestPeriod)
	if err != nil {
		return nil, err
	}
	s := &Subscriber{User: user, From: ms(f), To: ms(t), Current: []Login{}, Logins: []Login{}, Timeline: []Point{}, PublicUse: []PublicUse{}, Destinations: []Share{}, Countries: []Share{},
		Services: []Share{}, Notes: []string{}, Contact: e.contact(ctx, user)}
	if s.Logins, err = e.userLogins(ctx, sc, user, f, t, maxLogins); err != nil {
		return nil, err
	}
	now := e.now()
	cur, err := e.userLogins(ctx, sc, user, now.Add(-time.Minute), now, 20)
	if err != nil {
		return nil, err
	}
	for _, l := range cur {
		if ok, doubt := l.covers(ms(now)); ok && !doubt && l.Stop == 0 {
			s.Current, s.Online = append(s.Current, l), true
		}
	}
	params := map[string]string{"devices": sc.array(), "from": itoa(s.From), "to": itoa(s.To)}
	base := connSQL + who(user, "", s.Logins, params)
	bucket := max(60, int((t.Sub(f) / (60 * time.Second))))
	params["bucket"] = itoa(bucket)
	// One query failing (a period too long for the time limit) leaves the rest of the page.
	run := func(what, sql string, dst any) {
		if err := e.Q.Query(ctx, sql, params, dst); err != nil {
			s.Notes = append(s.Notes, what+" could not be loaded in time; choose a shorter period.")
		}
	}
	run("The timeline", `SELECT toUnixTimestamp(toStartOfInterval(toDateTime(t), toIntervalSecond({bucket:UInt32}))) * 1000 AS ts, count() AS count FROM (`+base+`) GROUP BY ts ORDER BY ts`, &s.Timeline)
	for _, p := range s.Timeline {
		s.Connections += p.Count
	}
	if step := int64(bucket) * 1000; len(s.Timeline) > 0 {
		s.Timeline = fill(s.Timeline, s.From/step*step, s.To/step*step, step) // without the last, partial interval
	}
	run("The public addresses", `SELECT IPv6NumToString(pub) AS public, uniqExact(proto, pport) AS ports, count() AS connections, toUnixTimestamp64Milli(min(t)) AS first, toUnixTimestamp64Milli(max(t)) AS last
FROM (`+base+`) WHERE pub != toIPv6('::') GROUP BY pub ORDER BY connections DESC LIMIT 50`, &s.PublicUse)
	for i := range s.PublicUse {
		s.PublicUse[i].Public = Show(s.PublicUse[i].Public)
	}
	run("The destinations", `SELECT if(any(sni) != '', concat(any(sni), ' (', replaceOne(IPv6NumToString(dst), '::ffff:', ''), ')'), replaceOne(IPv6NumToString(dst), '::ffff:', '')) AS label,
  count() AS connections, sum(bytes) AS bytes FROM (`+base+`) GROUP BY dst ORDER BY connections DESC LIMIT 20`, &s.Destinations)
	run("The countries", `SELECT country AS label, count() AS connections, sum(bytes) AS bytes FROM (`+base+`) WHERE country != '' GROUP BY country ORDER BY connections DESC LIMIT 20`, &s.Countries)
	run("The services", `SELECT concat(multiIf(proto = 6, 'TCP', proto = 17, 'UDP', proto = 1, 'ICMP', toString(proto)), if(dport = 0, '', concat(' ', toString(dport)))) AS label,
  count() AS connections, sum(bytes) AS bytes FROM (`+base+`) GROUP BY proto, dport ORDER BY connections DESC LIMIT 20`, &s.Services)
	return s, nil
}

// Found is one subscriber or device a search box entry fits.
type Found struct {
	User     string   `json:"user"`
	MAC      string   `json:"mac"`
	Address  string   `json:"address"`
	Hostname string   `json:"hostname"`
	Device   string   `json:"device"`
	Source   string   `json:"source"`
	Online   bool     `json:"online"`
	LastSeen int64    `json:"last_seen"`
	Logins   uint64   `json:"logins"`
	Contact  *Contact `json:"contact,omitempty"`
}

// Find searches subscribers by name, address or MAC, latest first; "" lists the ones online.
func (e *Engine) Find(ctx context.Context, sc Scope, q string, names []string) ([]Found, error) {
	q = strings.TrimSpace(q)
	params := map[string]string{"devices": sc.array(), "q": strings.ToLower(q), "names": ArrayParam(names)}
	where := `positionCaseInsensitive(user, {q:String}) > 0 OR positionCaseInsensitive(hostname, {q:String}) > 0 OR lower(user) IN {names:Array(String)}`
	if ip, err := ParseAddr(q); err == nil {
		params["ip"] = IP6(ip)
		where = `addr = toIPv6({ip:String})`
		if ip.Is6() {
			where += ` OR isIPAddressInRange({ip:String}, if(prefix6 = '', '::/128', prefix6)) OR isIPAddressInRange({ip:String}, if(pd6 = '', '::/128', pd6))`
		}
	} else if mac := NormalizeMAC(q); mac != "" {
		params["mac"] = mac
		where = `mac = {mac:String}`
	} else if q == "" {
		where = `stop_ts = toDateTime64(0, 3, 'UTC') AND last_seen >= now64(3) - INTERVAL 15 MINUTE`
	}
	var rows []struct {
		DeviceID string `json:"device_id"`
		User     string `json:"user"`
		MAC      string `json:"mac"`
		Addr     string `json:"a"`
		Hostname string `json:"hostname"`
		Source   string `json:"source"`
		Online   uint8  `json:"online"`
		Seen     int64  `json:"seen"`
		N        uint64 `json:"n"`
	}
	if err := e.Q.Query(ctx, `SELECT device_id, user, argMax(m, seen_ts) AS mac, IPv6NumToString(argMax(addr, seen_ts)) AS a, argMax(h, seen_ts) AS hostname, toString(argMax(source, seen_ts)) AS source,
  max(stop_ts = toDateTime64(0, 3, 'UTC') AND seen_ts >= now64(3) - INTERVAL 15 MINUTE) AS online, toUnixTimestamp64Milli(max(seen_ts)) AS seen, count() AS n
FROM (SELECT device_id, user, mac AS m, addr, hostname AS h, source, stop_ts, last_seen AS seen_ts FROM logins FINAL WHERE device_id IN {devices:Array(String)} AND (`+where+`))
GROUP BY device_id, user, if(user = '', m, '') ORDER BY user = '', seen DESC LIMIT 200`, params, &rows); err != nil {
		return nil, err
	}
	out := make([]Found, len(rows))
	for i, r := range rows {
		out[i] = Found{User: r.User, MAC: r.MAC, Address: Show(r.Addr), Hostname: r.Hostname, Device: sc.name(r.DeviceID), Source: r.Source, Online: r.Online == 1, LastSeen: r.Seen, Logins: r.N, Contact: e.contact(ctx, r.User)}
	}
	return out, nil
}

// ---- destination lookup

func (e *Engine) destination(ctx context.Context, sc Scope, r Request, a *Answer) error {
	from, to, err := e.span(r, maxDestPeriod)
	if err != nil {
		return err
	}
	dst, err := ParseAddr(r.Address)
	if err != nil {
		return bad("%v", err)
	}
	proto, err := ProtoNumber(r.Proto)
	if err != nil {
		return bad("%v", err)
	}
	var rows []struct {
		DeviceID string `json:"device_id"`
		User     string `json:"user"`
		Src      string `json:"s"`
		N        uint64 `json:"n"`
		Bytes    uint64 `json:"b"`
		First    int64  `json:"first"`
		Last     int64  `json:"last"`
	}
	if err := e.Q.Query(ctx, `SELECT device_id, user, IPv6NumToString(src) AS s, count() AS n, sum(bytes) AS b, toUnixTimestamp64Milli(min(t)) AS first, toUnixTimestamp64Milli(max(t)) AS last
FROM (`+connSQL+`dst = toIPv6({dst:String}) AND ({dport:UInt16} = 0 OR dport = {dport:UInt16}) AND ({proto:UInt8} = 0 OR proto = {proto:UInt8})) GROUP BY device_id, user, src ORDER BY n DESC LIMIT {limit:UInt32}`,
		map[string]string{"devices": sc.array(), "from": itoa(ms(from)), "to": itoa(ms(to)), "dst": IP6(dst), "dport": itoa(r.Port), "proto": itoa(proto), "limit": itoa(maxDestUsers + 1)}, &rows); err != nil {
		return err
	}
	if len(rows) > maxDestUsers {
		rows = rows[:maxDestUsers]
		a.note("More than %d subscribers; the ones with most connections are shown.", maxDestUsers)
	}
	var addrs []string
	for _, x := range rows {
		if v := IP6(mustAddr(x.Src)); !slices.Contains(addrs, v) {
			addrs = append(addrs, v)
		}
	}
	byAddr := map[string][]Login{}
	if len(addrs) > 0 {
		ls, err := e.logins(ctx, sc, overlap+` AND addr IN arrayMap(x -> toIPv6(x), {addrs:Array(String)})`, map[string]string{"addrs": ArrayParam(addrs), "lo": itoa(ms(from)), "hi": itoa(ms(to))}, 10000)
		if err != nil {
			return err
		}
		for _, l := range ls {
			byAddr[l.DeviceID+"/"+l.Address] = append(byAddr[l.DeviceID+"/"+l.Address], l)
		}
	}
	for _, x := range rows {
		d := DestinationUser{DeviceID: x.DeviceID, Device: sc.name(x.DeviceID), User: x.User, Inside: Show(x.Src), Connections: x.N, Bytes: x.Bytes, First: x.First, Last: x.Last}
		for _, l := range byAddr[d.DeviceID+"/"+d.Inside] {
			a, _ := l.covers(x.First)
			b, _ := l.covers(x.Last)
			if a && b && (d.User == "" || strings.EqualFold(d.User, l.User)) {
				d.MAC = l.MAC
				if l.User != "" {
					d.User = l.User
					break
				}
			}
		}
		d.Contact = e.contact(ctx, d.User)
		a.Destinations = append(a.Destinations, d)
	}
	if len(a.Destinations) > 0 {
		a.Status = StatusMatch
		if slices.ContainsFunc(a.Destinations, func(d DestinationUser) bool { return d.User == "" }) {
			a.note("Some addresses changed hands in this period or have no login; look them up at the first and last time shown.")
		}
	}
	a.note("Connections through deterministic NAT are found only on appliances, which record every connection. Destinations are kept as long as sessions are.")
	return e.coverage(ctx, sc, period{at: from, until: to, lo: from, hi: to}, nil, a)
}
