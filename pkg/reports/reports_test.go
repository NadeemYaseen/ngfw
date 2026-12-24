package reports

import (
	"testing"
	"time"
)

func TestPeriods(t *testing.T) {
	kar, _ := time.LoadLocation("Asia/Karachi")
	now := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC) // Thursday 08:00 in Karachi
	cases := []struct {
		kind, from, to, label, slug string
	}{
		{"daily", "2026-12-23T00:00:00+05:00", "2026-12-24T00:00:00+05:00", "Wednesday 23 December 2026", "2026-12-23"},
		{"weekly", "2026-12-14T00:00:00+05:00", "2026-12-21T00:00:00+05:00", "Week 51: 14 Dec to 20 Dec 2026", "2026-W51"},
		{"monthly", "2026-11-01T00:00:00+05:00", "2026-12-01T00:00:00+05:00", "November 2026", "2026-11"},
	}
	for _, c := range cases {
		p, err := Previous(c.kind, now, kar)
		if err != nil {
			t.Fatal(err)
		}
		if p.From.Format(time.RFC3339) != c.from || p.To.Format(time.RFC3339) != c.to || p.Label() != c.label || p.Slug() != c.slug {
			t.Errorf("%s: %s..%s %q %q", c.kind, p.From.Format(time.RFC3339), p.To.Format(time.RFC3339), p.Label(), p.Slug())
		}
	}
	// A day with a DST change has 23 or 25 hourly bars, each with its own key.
	ber, _ := time.LoadLocation("Europe/Berlin")
	p, _ := PeriodOf("daily", time.Date(2026, 10, 25, 12, 0, 0, 0, ber), ber)
	labels, keys := p.buckets()
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k] = true
	}
	if len(labels) != 25 || len(seen) != 25 {
		t.Fatalf("fall-back day: %d bars, %d keys", len(labels), len(seen))
	}
	w, _ := PeriodOf("weekly", time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC), time.UTC) // a Sunday
	if w.From.Format("2006-01-02") != "2026-12-28" || w.Slug() != "2026-W53" {
		t.Fatalf("ISO week across the year: %s %s", w.From, w.Slug())
	}
}

func TestAddrRange(t *testing.T) {
	for in, want := range map[string][2]string{
		"10.1.2.0/23":   {"::ffff:10.1.2.0", "::ffff:10.1.3.255"},
		"192.168.1.5":   {"::ffff:192.168.1.5", "::ffff:192.168.1.5"},
		"2001:db8::/32": {"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
	} {
		lo, hi, ok := addrRange(in)
		if !ok || lo != want[0] || hi != want[1] {
			t.Errorf("%s: %s %s", in, lo, hi)
		}
	}
}

func TestCSVSafety(t *testing.T) {
	s := Section{Columns: []Column{{"Site", Text}, {"Traffic", Bytes}}, Rows: [][]string{{"=HYPERLINK(\"x\")", "100"}, {"ok.com", "5"}}}
	if got := string(s.CSV()); got != "Site,Traffic (bytes)\n\"'=HYPERLINK(\"\"x\"\")\",100\nok.com,5\n" {
		t.Fatalf("%q", got)
	}
	if groupDigits("1234567") != "1,234,567" || groupDigits("123") != "123" {
		t.Fatal(groupDigits("1234567"))
	}
}
