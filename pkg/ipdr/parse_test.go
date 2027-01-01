package ipdr

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func at(s string) int64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UnixMilli()
}

func TestParse(t *testing.T) {
	loc := time.FixedZone("local", 5*3600)
	pub := func(a string, port uint16, when string) Request {
		return Request{Kind: KindPublic, Address: a, Port: port, At: at(when)}
	}
	with := func(r Request, f func(*Request)) Request { f(&r); return r }
	for name, tc := range map[string]struct {
		in     string
		format string
		want   []Request
		bad    int
		note   string
	}{
		"table with a period and two ports": {"10/05/2026 16:30:00 16:34:00 203.0.113.19 37362, 4000", "table", []Request{
			with(pub("203.0.113.19", 37362, "2026-05-10T16:30:00+05:00"), func(r *Request) { r.Until = at("2026-05-10T16:34:00+05:00") }),
			with(pub("203.0.113.19", 4000, "2026-05-10T16:30:00+05:00"), func(r *Request) { r.Until = at("2026-05-10T16:34:00+05:00") })}, 0, "day/month/year"},
		"table, unambiguous date, past midnight": {"1. 25-12-26 23:58 to 00:03 203.0.113.19:37362", "table", []Request{
			with(pub("203.0.113.19", 37362, "2026-12-25T23:58:00+05:00"), func(r *Request) { r.Until = at("2026-12-26T00:03:00+05:00") })}, 0, ""},
		"table, month first":     {"12/25/2026 10:00:00 203.0.113.19 99", "table", []Request{pub("203.0.113.19", 99, "2026-12-25T10:00:00+05:00")}, 0, "month/day/year"},
		"table, impossible date": {"31/02/2026 10:00:00 203.0.113.19 99", "", nil, 1, ""},
		"tcpdump": {"1783851029.560458 IP 203.0.113.4.37358 > 198.51.100.8.443: Flags [S], seq 1", "tcpdump", []Request{
			with(Request{Kind: KindPublic, Address: "203.0.113.4", Port: 37358, At: 1783851029560}, func(r *Request) { r.Dst, r.DstPort, r.Proto = "198.51.100.8", 443, "tcp" })}, 0, ""},
		"netflow": {"2026-07-12T19:38:25 proto=UDP src=203.0.113.4:40652 dst=198.51.100.8:443", "netflow", []Request{
			with(pub("203.0.113.4", 40652, "2026-07-12T19:38:25Z"), func(r *Request) { r.Dst, r.DstPort, r.Proto = "198.51.100.8", 443, "udp" })}, 0, "read as UTC"},
		"acns": {"<Infringement><Case><ID>NC-77</ID></Case><Source><TimeStamp>2026-07-12T19:38:25Z</TimeStamp><IP_Address>203.0.113.4</IP_Address><Port>51413</Port></Source><Title>A film</Title></Infringement>",
			"acns", []Request{pub("203.0.113.4", 51413, "2026-07-12T19:38:25Z")}, 0, ""},
		"keyvalue, source port and event time win": {"Date: Mon, 13 Jul 2026 08:00:00 +0000\nDestination-Port: 22\nDestination-IP: 198.51.100.8\nSource-IP: 203.0.113.4\nSource-Port: 5060\nEvent-Time: 2026-07-12 19:38:25 +0200",
			"keyvalue", []Request{with(pub("203.0.113.4", 5060, "2026-07-12T17:38:25Z"), func(r *Request) { r.Dst, r.DstPort = "198.51.100.8", 22 })}, 0, ""},
		"keyvalue, mail date with trailing text": {"IP address: 203.0.113.4, port: 80, Date: Sun, 12 Jul 2026 19:38:25 +0000, thank you", "keyvalue", []Request{pub("203.0.113.4", 80, "2026-07-12T19:38:25Z")}, 0, ""},
		"web abuse":                              {"Remote connection: 203.0.113.4:5555\nTime of catch: 2026-07-12 19:38:25", "webabuse", []Request{pub("203.0.113.4", 5555, "2026-07-12T19:38:25Z")}, 0, "read as UTC"},
		"plain lines in both orders, local time": {"203.0.113.4:4000 2026-07-12 19:38:25\n2026-07-12 19:38:26, 203.0.113.5, 4001\n203.0.113.6 4002 12/07/2026 19:38:27", "plain", []Request{
			pub("203.0.113.4", 4000, "2026-07-12T19:38:25+05:00"), pub("203.0.113.5", 4001, "2026-07-12T19:38:26+05:00"), pub("203.0.113.6", 4002, "2026-07-12T19:38:27+05:00")}, 0, ""},
		"IPv6 without a port":    {"2001:db8:1::5 2026-07-12T19:38:25Z", "plain", []Request{{Kind: KindPrivate, Address: "2001:db8:1::5", At: at("2026-07-12T19:38:25Z")}}, 0, ""},
		"repeated lines are one": {"203.0.113.4 4000 2026-07-12 19:38:25\n203.0.113.4 4000 2026-07-12 19:38:25", "plain", []Request{pub("203.0.113.4", 4000, "2026-07-12T19:38:25+05:00")}, 0, ""},
		"port out of range":      {"203.0.113.4 70000 2026-07-12 19:38:25", "", nil, 1, ""},
		"no time":                {"Please identify the user of 203.0.113.4 port 4000.", "", nil, 1, ""},
		"nothing":                {"Dear Sir,\nthank you.", "", nil, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(tc.in, loc)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Items) != len(tc.want) || len(got.Unparsed) != tc.bad {
				t.Fatalf("got %+v", got)
			}
			for i, it := range got.Items {
				if it.Request != tc.want[i] {
					t.Errorf("item %d:\n got %+v\nwant %+v", i, it.Request, tc.want[i])
				}
				if i == 0 && it.Format != tc.format {
					t.Errorf("format %q, want %q", it.Format, tc.format)
				}
				if tc.note != "" && !strings.Contains(strings.Join(it.Notes, " "), tc.note) {
					t.Errorf("notes %q, want %q", it.Notes, tc.note)
				}
			}
		})
	}
	got, _ := Parse("<Infringement><Case><ID>NC-77</ID></Case><IP_Address>203.0.113.4</IP_Address><Port>1</Port><TimeStamp>2026-07-12T19:38:25Z</TimeStamp><Title>A film</Title>", loc)
	if it := got.Items[0]; it.Case != "NC-77" || it.Title != "A film" {
		t.Errorf("acns: %+v", it)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("10/05/2026 16:30:00 16:34:00 203.0.113.19 37362, 4000")
	f.Add("IP address: 203.0.113.4, port: 80, Date: Sun, 12 Jul 2026 19:38:25 +0000, thank you")
	f.Add("<IP_Address>203.0.113.4</IP_Address><Port>1</Port>")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(s, time.UTC)
		if err != nil {
			return
		}
		for _, it := range p.Items {
			if _, err := ParseAddr(it.Request.Address); err != nil || it.Request.At == 0 {
				t.Fatalf("%+v", it)
			}
		}
	})
}

func TestMapping(t *testing.T) {
	rs, err := ParseRanges("203.0.113.0-203.0.113.191,198.51.100.10-198.51.100.11")
	if err != nil {
		t.Fatal(err)
	}
	m := Mapping{HostFirst: mustAddr("100.64.0.0"), HostLast: mustAddr("100.64.255.255"), Public: rs, PortFirst: 1024, PortLast: 65535, BlockSize: 1344}
	b, ok := m.Reverse(mustAddr("203.0.113.5"), 5000)
	if !ok || b.Host.String() != "100.64.0.242" || b.First != 3712 || b.Last != 5055 {
		t.Fatalf("%+v %v", b, ok)
	}
	for _, h := range []string{"100.64.0.0", "100.64.0.242", "100.64.36.1"} { // the last one is in the second range
		f, ok := m.Forward(mustAddr(h))
		if !ok {
			t.Fatal(h)
		}
		r, ok := m.Reverse(f.Public, f.Last)
		if !ok || r != f {
			t.Errorf("%s: %+v, back %+v", h, f, r)
		}
	}
	if b, _ := m.Forward(mustAddr("100.64.36.1")); b.Public.String() != "198.51.100.10" {
		t.Errorf("second range: %+v", b)
	}
	if _, ok := m.Reverse(mustAddr("203.0.113.5"), 80); ok {
		t.Error("port outside the mapping")
	}
	if _, ok := m.Reverse(mustAddr("192.0.2.1"), 5000); ok {
		t.Error("address outside the mapping")
	}
	if PrefixRange(mustPrefix("203.0.113.64/26")).Last.String() != "203.0.113.127" {
		t.Error("prefix range")
	}
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// A hostile text of the a large size must not hold a CPU for long.
func TestParseIsLinear(t *testing.T) {
	for _, unit := range []string{"1.1.1.1 1 x\n", "src=1.1.1.1:1 ", "port: 1 ", "ip: 1.1.1.1 port: 1 date: 1,,,,,,", "1.1.1.1 1 1/1/2026 1:1\n", "<IP_Address>1.1.1.1</IP_Address>", "::1:", "1:00 ", "\n\n ip:1.1.1.1 port:1 date:x,,\n"} {
		start := time.Now()
		if _, err := Parse(strings.Repeat(unit, maxParseText/4/len(unit)), time.UTC); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 10*time.Second { // about 0.1 s without the race detector
			t.Errorf("%q took %s", unit, d)
		} else {
			t.Log(unit, d)
		}
	}
}
