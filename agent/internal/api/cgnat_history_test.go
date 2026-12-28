package api

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestCGNATMappingsDuring(t *testing.T) {
	m := func(in, out string) policy.CGNATMapping {
		return policy.CGNATMapping{Inside: netip.MustParsePrefix(in), Outside: netip.MustParsePrefix(out)}
	}
	a := m("100.64.0.0/24", "198.51.100.0/30")
	b := m("100.64.1.0/24", "198.51.100.4/30")
	c := m("100.64.0.0/24", "198.51.100.8/30") // a's subscribers on a new pool
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return base.Add(time.Duration(h) * time.Hour) }
	ms := func(h int) int64 { return at(h).UnixMilli() }
	entry := func(seq uint64, h int, add bool, mm policy.CGNATMapping) audit.Entry {
		action := "nat.cgnat_mapping_removed"
		if add {
			action = "nat.cgnat_mapping_added"
		}
		return audit.Entry{Seq: seq, Time: at(h), Action: action,
			Detail: audit.JSON(map[string]any{"inside": mm.Inside.String(), "outside": mm.Outside.String()})}
	}
	// The history, oldest first: a and b added at 0 h; b removed at 10 h; a replaced by c at
	// 20 h (a removed, c added); a login in between that is not a mapping change.
	log := []audit.Entry{
		entry(1, 0, true, a), entry(2, 0, true, b),
		{Seq: 3, Time: at(5), Action: "auth.login"},
		entry(4, 10, false, b),
		entry(5, 20, false, a), entry(6, 20, true, c),
	}
	walk := func(entries []audit.Entry) func(func(audit.Entry) bool) error {
		return func(fn func(audit.Entry) bool) error {
			for i := len(entries) - 1; i >= 0; i-- {
				if !fn(entries[i]) {
					return nil
				}
			}
			return nil
		}
	}
	now := at(30)
	type want struct {
		key      string
		from, to int64
	}
	cases := []struct {
		name     string
		from, to int64
		entries  []audit.Entry
		want     []want
		complete bool
	}{
		{"before the replacement", ms(12), ms(13), log, []want{{mappingKey(a), ms(12), ms(13)}}, true},
		{"after it", ms(25), ms(26), log, []want{{mappingKey(c), ms(25), ms(26)}}, true},
		{"across it", ms(19), ms(21), log, []want{{mappingKey(a), ms(19), ms(20)}, {mappingKey(c), ms(20), ms(21)}}, true},
		{"b while it existed", ms(2), ms(3), log, []want{{mappingKey(a), ms(2), ms(3)}, {mappingKey(b), ms(2), ms(3)}}, true},
		{"the log begins inside the window", ms(8), ms(13), log[4:], []want{{mappingKey(a), ms(8), ms(13)}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spans, complete, err := cgnatMappingsDuring([]policy.CGNATMapping{c}, tc.from, tc.to, now, walk(tc.entries))
			if err != nil {
				t.Fatal(err)
			}
			if complete != tc.complete {
				t.Errorf("complete %v, want %v", complete, tc.complete)
			}
			got := map[string][2]int64{}
			for _, s := range spans {
				got[mappingKey(s.m)] = [2]int64{s.from, s.to}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("spans %v, want %v", got, tc.want)
			}
			for _, w := range tc.want {
				if g, ok := got[w.key]; !ok || g != [2]int64{w.from, w.to} {
					t.Errorf("%s: got %v, want [%d %d]", w.key, g, w.from, w.to)
				}
			}
		})
	}
	// The reverse lookup on a's span: a public port names one subscriber.
	if blk, ok := a.Reverse(netip.MustParseAddr("198.51.100.1"), 2000); !ok || !a.Inside.Contains(blk.Subscriber) {
		t.Fatalf("reverse lookup: %v %v", blk, ok)
	}
}
