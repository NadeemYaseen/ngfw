package ipdr

import (
	"testing"
	"time"
)

func TestMomentIsAWholeSecond(t *testing.T) {
	at := time.Date(2027, 1, 1, 12, 0, 5, 0, time.UTC)
	e := &Engine{Now: func() time.Time { return at.Add(time.Hour) }}
	r := Request{At: ms(at)}
	p, err := e.moment(r)
	if err != nil {
		t.Fatal(err)
	}
	row := func(src string, start, end time.Time) natRow {
		x := natRow{DeviceID: "d", Exporter: "vpp", Src: "::ffff:" + src, Pub: "::ffff:203.0.113.5", PubPort: 1024, Proto: 6, User: src, Start: ms(start)}
		if !end.IsZero() {
			x.End = ms(end)
		}
		return x
	}
	answer := func(rows ...natRow) *Answer {
		a := &Answer{Request: r, Candidates: natCandidates(rows, Scope{}, p)}
		finish(a)
		return a
	}
	// It started 400 ms into the second asked about.
	if a := answer(row("100.64.0.1", at.Add(400*time.Millisecond), at.Add(time.Minute))); a.Status != StatusMatch || a.Candidates[0].Certainty != CertainExact {
		t.Errorf("start within the second: %+v", a)
	}
	// The port changed hands within it: both fit.
	if a := answer(row("100.64.0.1", at.Add(400*time.Millisecond), at.Add(time.Minute)), row("100.64.0.2", at.Add(-time.Minute), at.Add(200*time.Millisecond))); a.Status != StatusSeveral {
		t.Errorf("reused within the second: %+v", a)
	}
	// Nobody held it at the moment and two did around it: neither is named as the one.
	if a := answer(row("100.64.0.1", at.Add(5*time.Second), at.Add(time.Minute)), row("100.64.0.2", at.Add(-time.Minute), at.Add(-5*time.Second))); a.Status != StatusSeveral || len(a.Notes) != 2 {
		t.Errorf("only near records: %+v", a)
	}
}

func TestParseReportsLinesItSkips(t *testing.T) {
	p, err := Parse("Please identify\n2027-01-01 12:00:05 203.0.113.5 1024\nand also 203.0.113.99 99999\nregards, 203.0.113.5", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 1 || len(p.Unparsed) != 1 || p.Unparsed[0].Raw != "and also 203.0.113.99 99999" {
		t.Errorf("%+v", p)
	}
}

func TestFillHasNoGaps(t *testing.T) {
	got := fill([]Point{{20, 7}}, 10, 40, 10)
	if len(got) != 3 || got[0] != (Point{10, 0}) || got[1] != (Point{20, 7}) || got[2] != (Point{30, 0}) {
		t.Errorf("%v", got)
	}
}
