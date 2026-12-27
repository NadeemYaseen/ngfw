package dnsfilter

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The rpz-log lines of Unbound 1.26.3, as captured (ADR-0153).
func TestParse(t *testing.T) {
	b, err := Parse("[551:0] info: rpz: applied [feed:kids] *.bad.example. rpz-nxdomain 10.0.1.20@43459 X.Bad.Example. A IN")
	if err != nil || b.ListKind != "feed" || b.List != "kids" || b.Rule != "*.bad.example" || b.Action != "nxdomain" ||
		b.Client.String() != "10.0.1.20" || b.QName != "x.bad.example" || b.QType != "A" {
		t.Fatalf("%+v %v", b, err)
	}
	b, err = Parse("info: rpz: applied [category:gambling] casino.example. rpz-drop 2001:db8::7@5353 casino.example. AAAA IN")
	if err != nil || b.ListKind != "category" || b.List != "gambling" || b.Action != "drop" || b.Client.String() != "2001:db8::7" || b.QType != "AAAA" {
		t.Fatalf("%+v %v", b, err)
	}
	if _, err = Parse("info: start of service (unbound 1.26.3)."); err != ErrNotBlock {
		t.Fatalf("other line: %v", err)
	}
	for _, bad := range []string{"rpz: applied [feed:kids x.example. rpz-drop", "rpz: applied [feed:k] x. rpz-drop nothere@1 a. A IN", "rpz: applied [feed:k] x."} {
		if _, err := Parse(bad); err == nil || err == ErrNotBlock {
			t.Errorf("%q: %v", bad, err)
		}
	}
	r := RowOf(b, time.UnixMilli(1798336875123), "dev1")
	if r.Client != "2001:db8::7" || r.TS != "2026-12-27 02:01:15.123" || r.DeviceID != "dev1" {
		t.Fatalf("row %+v", r)
	}
	if r = RowOf(Block{Client: mustAddr("10.0.1.20")}, time.Now(), "d"); r.Client != "::ffff:10.0.1.20" {
		t.Fatalf("IPv4 client in IPv6 column: %q", r.Client)
	}
}

// journalctl's JSON entries: the time comes from the journal, other units' and other lines
// are skipped, and journalctl exiting is reported (so Run restarts it).
func TestFollow(t *testing.T) {
	lines := []string{
		`{"MESSAGE":"[1:0] info: rpz: applied [feed:kids] bad.example. rpz-nxdomain 10.0.1.20@1 bad.example. A IN","__REALTIME_TIMESTAMP":"1798336875123456"}`,
		`{"MESSAGE":"[1:0] info: start of service","__REALTIME_TIMESTAMP":"1798336875123457"}`,
		`{"MESSAGE":[114,112,122,58,32,97,112,112,108,105,101,100,32,91,99,97,116,101,103,111,114,121,58,103,93,32,120,46,32,114,112,122,45,100,114,111,112,32,49,48,46,48,46,49,46,50,64,49,32,120,46,32,65,32,73,78],"__REALTIME_TIMESTAMP":"1798336875200000"}`,
		`{"MESSAGE":"rpz: applied [feed:k] x. rpz-drop nothere@1 a. A IN"}`,
		`not json`,
	}
	s := New(Options{Command: []string{"printf", strings.Join(lines, "\n") + "\n"}})
	var got []Block
	var at []time.Time
	err := s.follow(context.Background(), func(b Block, t time.Time) { got = append(got, b); at = append(at, t) })
	if err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("journalctl's end: %v", err)
	}
	if len(got) != 2 || got[0].List != "kids" || got[1].ListKind != "category" || got[1].Client.String() != "10.0.1.2" ||
		at[0].UnixMicro() != 1798336875123456 {
		t.Fatalf("blocks %+v at %v", got, at)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
