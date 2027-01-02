package ipdr

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/chquery"
	"github.com/gencore/ngfw/pkg/chschema"
	"github.com/gencore/ngfw/pkg/chtest"
)

// chDB gives the test a fresh gencore database, or skips.
func chDB(t *testing.T) (query *chquery.ClickHouse, exec func(sql string, rows ...any)) {
	base := strings.TrimRight(os.Getenv("GENCORE_CH_URL"), "/")
	if base == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, base)
	exec = func(sql string, rows ...any) {
		t.Helper()
		var b strings.Builder
		for _, r := range rows {
			j, _ := json.Marshal(r)
			b.Write(append(j, '\n'))
		}
		resp, err := http.Post(base+"/?"+url.Values{"query": {sql}, "date_time_input_format": {"best_effort"}}.Encode(), "text/plain", strings.NewReader(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if out, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
			t.Fatalf("%.200s\n-> %s", sql, out)
		}
	}
	cluster := os.Getenv("GENCORE_CH_CLUSTER")
	on := ""
	if cluster != "" {
		on = " ON CLUSTER " + cluster
		exec("DROP DATABASE IF EXISTS " + chschema.LocalDB + on + " SYNC")
	}
	exec("DROP DATABASE IF EXISTS gencore" + on + " SYNC")
	files, _ := filepath.Glob("../../central/migrations/clickhouse/*.sql")
	slices.Sort(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range chschema.Statements(string(b)) {
			out := []string{st}
			if cluster != "" {
				if out, err = chschema.ClusterStatements(st, cluster); err != nil {
					t.Fatal(err)
				}
			}
			for _, s := range out {
				exec(s)
			}
		}
	}
	return &chquery.ClickHouse{URL: base}, exec
}

type natEvent struct {
	TS       string `json:"ts"`
	DeviceID string `json:"device_id"`
	Event    string `json:"event"`
	Proto    uint8  `json:"proto"`
	Src      string `json:"src_addr"`
	SrcPort  uint16 `json:"src_port"`
	Pub      string `json:"nat_src_addr"`
	PubPort  uint16 `json:"nat_src_port"`
	Dst      string `json:"dst_addr"`
	DstPort  uint16 `json:"dst_port"`
	NatDst   string `json:"nat_dst_addr"`
	User     string `json:"user"`
	Exporter string `json:"exporter"`
}

type session struct {
	DeviceID   string `json:"device_id"`
	SessionID  uint64 `json:"session_id"`
	Version    uint32 `json:"version"`
	Start      string `json:"start_ts"`
	End        string `json:"end_ts"`
	Proto      uint8  `json:"proto"`
	Src        string `json:"src_addr"`
	SrcPort    uint16 `json:"src_port"`
	Dst        string `json:"dst_addr"`
	DstPort    uint16 `json:"dst_port"`
	NatSrc     string `json:"nat_src_addr"`
	NatSrcPort uint16 `json:"nat_src_port"`
	NatDst     string `json:"nat_dst_addr"`
	Verdict    string `json:"verdict"`
	User       string `json:"client_user"`
	SNI        string `json:"sni"`
	BytesFwd   uint64 `json:"bytes_fwd"`
}

func TestLookups(t *testing.T) {
	q, exec := chDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	t0 := now.Add(-10 * time.Hour)
	st := func(d time.Duration) string { return Stamp(t0.Add(d)) }
	login := func(dev, id, user, mac, addr string, start, stop, seen time.Duration, open bool) LoginRow {
		r := LoginRow{DeviceID: dev, LoginID: id, User: user, MAC: mac, Addr: "::ffff:" + addr, Source: "pppoe", NAS: "bras", StartTS: st(start), StopTS: st(stop), LastSeen: st(seen), StartExact: 1, UpdatedAt: st(seen)}
		if open {
			r.StopTS = Open
		}
		return r
	}
	v6 := login("fw", "s5", "carol", "02:00:00:00:00:05", "100.64.0.9", 0, 0, 10*time.Hour, true)
	v6.Prefix6, v6.PD6 = "2001:db8:5::/64", "2001:db8:500::/56"
	exec("INSERT INTO gencore.logins FORMAT JSONEachRow",
		login("fw", "s1", "alice", "02:00:00:00:00:01", "100.64.0.5", 0, 0, time.Hour, true), // an older state of the row
		login("fw", "s1", "alice", "02:00:00:00:00:01", "100.64.0.5", 0, 2*time.Hour, 2*time.Hour, false),
		login("fw", "s2", "bob", "02:00:00:00:00:02", "100.64.0.5", 2*time.Hour+time.Minute, 0, 10*time.Hour, true),
		login("fw", "s3", "", "02:00:00:00:00:02", "100.64.0.5", 2*time.Hour+time.Minute, 0, 10*time.Hour, true), // the lease of the same address
		login("fw", "s4", "", "02:00:00:00:00:04", "100.64.0.7", 0, 0, 10*time.Hour, true),
		v6,
		login("other", "x1", "mallory", "02:00:00:00:00:09", "100.64.0.5", 0, 0, 10*time.Hour, true),
		login("mt", "m1", "dave", "02:00:00:00:00:0d", "100.64.9.1", 0, 0, 10*time.Hour, true),
		login("jn", "j1", "erin", "", "100.64.8.1", 0, 3*time.Hour, 3*time.Hour, false))
	nat := func(dev, ev, src string, sp uint16, pub string, pp uint16, d time.Duration) natEvent {
		return natEvent{TS: st(d), DeviceID: dev, Event: ev, Proto: 6, Src: "::ffff:" + src, SrcPort: sp, Pub: "::ffff:" + pub, PubPort: pp, Dst: "::", NatDst: "::", Exporter: "vpp"}
	}
	named := nat("fw", "create", "100.64.0.9", 7000, "203.0.113.1", 7000, 4*time.Hour)
	named.User = "carol"
	mt := func(d time.Duration, src string) natEvent {
		e := nat("mt", "create", src, 9000, "203.0.113.9", 9000, d)
		e.Exporter, e.Dst, e.DstPort = StartOnly+"/mikrotik", "::ffff:198.51.100.80", 443
		return e
	}
	exec("INSERT INTO gencore.nat_events FORMAT JSONEachRow",
		nat("fw", "create", "100.64.0.5", 5000, "203.0.113.1", 40000, time.Hour), nat("fw", "delete", "100.64.0.5", 5000, "203.0.113.1", 40000, time.Hour+10*time.Minute),
		nat("fw", "create", "100.64.0.7", 5001, "203.0.113.1", 40000, time.Hour+10*time.Minute+30*time.Second), nat("fw", "delete", "100.64.0.7", 5001, "203.0.113.1", 40000, time.Hour+20*time.Minute),
		nat("fw", "create", "100.64.0.5", 5002, "203.0.113.1", 40000, 3*time.Hour),
		named, mt(time.Hour, "100.64.9.1"), mt(90*time.Minute, "100.64.9.2"))
	ses := func(id uint64, src, user string, sp uint16, pub string, pp uint16, d time.Duration, verdict string) session {
		return session{"fw", id, 1, st(d), st(d + time.Minute), 6, "::ffff:" + src, sp, "::ffff:198.51.100.10", 443, "::ffff:" + pub, pp, "::", verdict, user, "www.example", 1000}
	}
	exec("INSERT INTO gencore.sessions FORMAT JSONEachRow",
		ses(1, "100.64.0.5", "alice", 5000, "203.0.113.1", 40000, time.Hour+time.Second, "allow"),
		ses(2, "100.64.0.5", "", 5002, "203.0.113.1", 40000, 3*time.Hour, "allow"),
		ses(3, "100.64.0.7", "", 5001, "203.0.113.1", 41000, time.Hour, "deny"),
		ses(4, "100.64.20.3", "", 1500, "203.0.113.64", 3000, 9*time.Hour, "allow"))
	exec("INSERT INTO gencore.nat_blocks FORMAT JSONEachRow",
		BlockRow{DeviceID: "jn", Kind: "pba", Inside: "::ffff:100.64.8.1", Public: "::ffff:203.0.113.30", FirstPort: 2048, LastPort: 2559, StartTS: st(time.Hour), StopTS: Open, UpdatedAt: st(time.Hour)},
		BlockRow{DeviceID: "jn", Kind: "pba", Inside: "::ffff:100.64.8.1", Public: "::ffff:203.0.113.30", FirstPort: 2048, LastPort: 2559, StartTS: st(time.Hour), StopTS: st(2 * time.Hour), UpdatedAt: st(2 * time.Hour)})
	exec("INSERT INTO gencore.nat_mappings FORMAT JSONEachRow",
		MappingRow{"fw", "det", "::ffff:100.64.20.0", "::ffff:100.64.20.255", "203.0.113.64-203.0.113.67", 1024, 65535, 1000, st(0), Open, st(0)})
	exec("INSERT INTO gencore.ipdr_gaps FORMAT JSONEachRow", GapRow{"fw", GapLost, st(time.Hour), st(time.Hour + time.Minute), 12, "12 messages lost"})

	e := &Engine{Q: q, Now: func() time.Time { return now }}
	sc := Scope{Devices: []string{"fw", "mt", "jn"}, Names: map[string]string{"fw": "Firewall 1"}}
	ctx := context.Background()
	at := func(d time.Duration) int64 { return t0.Add(d).UnixMilli() }
	pub := func(a string, p uint16, d time.Duration) Request {
		return Request{Kind: KindPublic, Address: a, Port: p, At: at(d)}
	}
	for name, tc := range map[string]struct {
		req       Request
		status    string
		user      string
		inside    string
		certainty string
		n         int
		note      string
		dst       string
	}{
		"named by the login at that time":    {pub("203.0.113.1", 40000, time.Hour+5*time.Minute), StatusMatch, "alice", "100.64.0.5", CertainExact, 1, "", "198.51.100.10"},
		"open translation, login that lasts": {pub("203.0.113.1", 40000, 9*time.Hour), StatusMatch, "bob", "100.64.0.5", CertainExact, 1, "", "198.51.100.10"},
		"port reused within the window":      {pub("203.0.113.1", 40000, time.Hour+10*time.Minute+15*time.Second), StatusSeveral, "", "", CertainNear, 2, "fit equally well", ""},
		"lease only":                         {pub("203.0.113.1", 40000, time.Hour+15*time.Minute), StatusAddress, "", "100.64.0.7", CertainExact, 1, "no login or lease names", ""},
		"name kept on the event":             {pub("203.0.113.1", 7000, 5*time.Hour), StatusMatch, "carol", "100.64.0.9", CertainExact, 1, "", ""},
		"nothing":                            {pub("203.0.113.1", 50, 5*time.Hour), StatusNone, "", "", "", 0, "", ""},
		"before the records":                 {pub("203.0.113.1", 50, -5*time.Hour), StatusNone, "", "", "", 0, "NAT log begins", ""},
		"gap noted":                          {pub("203.0.113.1", 40000, time.Hour+30*time.Second), StatusMatch, "alice", "100.64.0.5", CertainExact, 1, "may be missing", ""},
		"start-only, the last start":         {pub("203.0.113.9", 9000, 80*time.Minute), StatusMatch, "dave", "100.64.9.1", CertainLikely, 1, "", "198.51.100.80"},
		"start-only, later start":            {pub("203.0.113.9", 9000, 3*time.Hour), StatusAddress, "", "100.64.9.2", CertainLikely, 1, "", ""},
		"port block":                         {pub("203.0.113.30", 2100, 90*time.Minute), StatusMatch, "erin", "100.64.8.1", CertainExact, 1, "", ""},
		"port block given back":              {pub("203.0.113.30", 2100, 150*time.Minute), StatusNone, "", "", "", 0, "", ""},
		"deterministic":                      {pub("203.0.113.64", 4100, 5*time.Hour), StatusAddress, "", "100.64.20.3", CertainExact, 1, "", ""},
		"inside address":                     {Request{Kind: KindPrivate, Address: "100.64.0.5", At: at(time.Hour)}, StatusMatch, "alice", "100.64.0.5", CertainExact, 1, "", ""},
		"inside address, lease hidden":       {Request{Kind: KindPrivate, Address: "100.64.0.5", At: at(5 * time.Hour)}, StatusMatch, "bob", "100.64.0.5", CertainExact, 1, "", ""},
		"IPv6 in the WAN prefix":             {Request{Kind: KindPrivate, Address: "2001:db8:5::77", At: at(time.Hour)}, StatusMatch, "carol", "2001:db8:5::77", CertainExact, 1, "", ""},
		"IPv6 in the delegated prefix":       {Request{Kind: KindPublic, Address: "2001:db8:501::1", At: at(time.Hour)}, StatusNone, "", "", "", 0, "not shared", ""},
		"IPv6 delegated, asked as public":    {Request{Kind: KindPublic, Address: "2001:db8:500:1::1", At: at(time.Hour)}, StatusMatch, "carol", "2001:db8:500:1::1", CertainExact, 1, "not shared", ""},
		"server confirmed": {func() Request {
			r := pub("203.0.113.1", 40000, time.Hour+10*time.Minute+15*time.Second)
			r.Dst, r.DstPort = "198.51.100.10", 443
			return r
		}(), StatusSeveral, "", "", CertainNear, 2, "", ""},
		"server not recorded": {func() Request {
			r := pub("203.0.113.30", 2100, 90*time.Minute)
			r.Dst = "198.51.100.10"
			return r
		}(), StatusMatch, "erin", "", CertainExact, 1, "could not be confirmed", ""},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := e.Lookup(ctx, sc, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			dump, _ := json.MarshalIndent(a, "", " ")
			if a.Status != tc.status || len(a.Candidates) != tc.n {
				t.Fatalf("status %s with %d candidates, want %s with %d\n%s", a.Status, len(a.Candidates), tc.status, tc.n, dump)
			}
			if tc.n > 0 {
				c := a.Candidates[0]
				if c.Certainty != tc.certainty || (tc.status != StatusSeveral && c.User != tc.user) || (tc.inside != "" && c.Inside != tc.inside) || (tc.dst != "" && c.Dst != tc.dst) {
					t.Errorf("%s", dump)
				}
			}
			if !strings.Contains(strings.Join(a.Notes, "\n"), tc.note) {
				t.Errorf("notes %q, want %q", a.Notes, tc.note)
			}
		})
	}
	for _, r := range []Request{{Kind: KindPublic, Address: "x", At: 1}, {Kind: KindPublic, Address: "203.0.113.1"}, {Kind: "y"}, {Kind: KindUser}, {Kind: KindMAC, MAC: "1"},
		pub("203.0.113.1", 1, 20*time.Hour)} {
		if _, err := e.Lookup(ctx, sc, r); err == nil {
			t.Errorf("%+v was accepted", r)
		}
	}

	a, err := e.Lookup(ctx, sc, Request{Kind: KindUser, User: "Alice", From: at(-time.Hour), To: now.UnixMilli()})
	if err != nil || len(a.Logins) != 1 || a.Logins[0].Stop != at(2*time.Hour) || a.Logins[0].Device != "Firewall 1" {
		t.Errorf("logins of alice: %+v %v", a, err)
	}
	a, err = e.Lookup(ctx, sc, Request{Kind: KindMAC, MAC: "0200.0000.0002", From: at(-time.Hour), To: now.UnixMilli()})
	if err != nil || len(a.Logins) != 2 {
		t.Errorf("logins of the MAC: %+v %v", a, err)
	}
	a, err = e.Lookup(ctx, sc, Request{Kind: KindDestination, Address: "198.51.100.10", Port: 443, From: at(0), To: now.UnixMilli()})
	if err != nil || len(a.Destinations) != 3 {
		t.Fatalf("destination: %+v %v", a, err)
	}
	users := map[string]string{}
	for _, d := range a.Destinations {
		users[d.Inside+"/"+d.User] = d.MAC
	}
	if _, ok := users["100.64.0.5/alice"]; !ok || users["100.64.0.5/bob"] == "" {
		t.Errorf("destination users: %v", users)
	}
	a, err = e.Lookup(ctx, sc, Request{Kind: KindDestination, Address: "198.51.100.80", From: at(0), To: now.UnixMilli()})
	if err != nil || len(a.Destinations) != 2 || !slices.ContainsFunc(a.Destinations, func(d DestinationUser) bool { return d.User == "dave" }) {
		t.Errorf("destination behind a router: %+v %v", a, err)
	}

	s, err := e.SubscriberPage(ctx, sc, "bob", at(0), now.UnixMilli())
	if err != nil || !s.Online || len(s.Logins) != 1 || s.Connections != 1 || len(s.PublicUse) != 1 || len(s.Destinations) != 1 || len(s.Notes) != 0 {
		t.Errorf("subscriber: %+v %v", s, err)
	}
	cs, err := e.Connections(ctx, sc, ConnFilter{User: "alice", From: at(0)})
	if err != nil || len(cs) != 1 || cs[0].Public != "203.0.113.1" || cs[0].Dst != "198.51.100.10" {
		t.Errorf("connections: %+v %v", cs, err)
	}
	for _, x := range []struct {
		q string
		n int
	}{{"", 3}, {"AL", 1}, {"100.64.0.5", 2}, {"02-00-00-00-00-04", 1}, {"2001:db8:5::1", 1}, {"zz", 0}} {
		f, err := e.Find(ctx, sc, x.q, nil)
		if err != nil || (x.q != "" && len(f) < x.n) || (x.n == 0 && len(f) != 0) {
			t.Errorf("find %q: %+v %v", x.q, f, err)
		}
	}
	o, err := e.Overview(ctx, sc)
	if err != nil || o.Online != 3 || o.NAT24h != 6 || o.Logins24h != 5 || len(o.Gaps) != 1 || len(o.Feeds) != 3 {
		t.Errorf("overview: %+v %v", o, err)
	}
	cp, err := e.Capacity(ctx, sc)
	if err != nil || len(cp.Addresses) != 3 || len(cp.Pools) != 1 || cp.Pools[0].Of != 4*64 || cp.Pools[0].Used != 256 {
		t.Errorf("capacity: %+v %v", cp, err)
	}
}

// A translation whose end was not recorded does not outlive the data plane that held it.
func TestOpenTranslationsEnd(t *testing.T) {
	q, exec := chDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	t0 := now.Add(-10 * time.Hour)
	st := func(d time.Duration) string { return Stamp(t0.Add(d)) }
	nat := func(dev, src string, d time.Duration) natEvent {
		return natEvent{TS: st(d), DeviceID: dev, Event: "create", Proto: 6, Src: "::ffff:" + src, SrcPort: 5000, Pub: "::ffff:203.0.113.1", PubPort: 45000, Dst: "::", NatDst: "::", Exporter: "vpp"}
	}
	exec("INSERT INTO gencore.nat_events FORMAT JSONEachRow", nat("old", "100.64.0.5", time.Hour), nat("fw", "100.64.0.7", 5*time.Hour), nat("fw", "100.64.0.9", 9*time.Hour))
	exec("INSERT INTO gencore.device_health FORMAT JSONEachRow", map[string]any{"ts": st(2 * time.Hour)[:19], "device_id": "old", "metric": "m", "value": 1})
	exec("INSERT INTO gencore.ipdr_gaps FORMAT JSONEachRow", GapRow{"fw", Restarted, st(6 * time.Hour), st(6*time.Hour + time.Minute), 0, ""}, GapRow{"fw", Restarted, st(8 * time.Hour), st(8 * time.Hour), 0, ""})
	e := &Engine{Q: q, Now: func() time.Time { return now }}
	sc := Scope{Devices: []string{"fw", "old"}, Former: map[string]bool{"old": true}}
	for name, tc := range map[string]struct {
		at     time.Duration
		inside string
		note   string
	}{
		"earlier installation, in its time": {90 * time.Minute, "100.64.0.5", ""},
		"earlier installation, gone":        {3 * time.Hour, "", "1 earlier translation(s)"},
		"before the restart":                {330 * time.Minute, "100.64.0.7", "1 earlier translation(s)"},
		"after the restart":                 {7 * time.Hour, "", "2 earlier translation(s)"},
		"begun after the restarts":          {570 * time.Minute, "100.64.0.9", "2 earlier translation(s)"},
	} {
		a, err := e.Lookup(t.Context(), sc, Request{Kind: KindPublic, Address: "203.0.113.1", Port: 45000, At: t0.Add(tc.at).UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		notes := strings.Join(a.Notes, "\n")
		if tc.inside == "" && len(a.Candidates) != 0 || tc.inside != "" && (len(a.Candidates) != 1 || a.Candidates[0].Inside != tc.inside || a.Candidates[0].Certainty != CertainExact) || !strings.Contains(notes, tc.note) || strings.Contains(notes, "may be missing") {
			t.Errorf("%s: %+v %q", name, a.Candidates, a.Notes)
		}
	}
	if g, err := e.Gaps(t.Context(), sc, t0, now, 10); err != nil || len(g) != 0 {
		t.Errorf("a restart is listed as a gap: %+v %v", g, err)
	}
}
