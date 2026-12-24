package ipfix

import (
	"net/netip"
	"testing"
	"time"
)

// TestOrientTableCompacts: after a burst of flows (a port scan) expires, the table is rebuilt so
// its memory goes back; directions of the flows that stay are kept. On the lab the agent held
// 138 MB in this table after port scans, enough to refuse the IPS ruleset for lack of memory.
func TestOrientTableCompacts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tab := newOrientTable(1_000_000, time.Minute, func() time.Time { return now })
	src, dst := netip.MustParseAddr("10.1.0.10"), netip.MustParseAddr("10.2.0.10")
	keep := &Record{Proto: 6, Src: src, SrcPort: 40000, Dst: dst, DstPort: 443}
	tab.direction(keep)
	for p := 1; p <= 20000; p++ {
		tab.direction(&Record{Proto: 6, Src: dst, SrcPort: 50000, Dst: src, DstPort: uint16(p)})
	}
	if tab.hi != 20001 {
		t.Fatalf("hi %d", tab.hi)
	}
	now = now.Add(45 * time.Second)
	tab.direction(keep) // still active
	now = now.Add(30 * time.Second)
	tab.sweep()
	if len(tab.m) != 1 || tab.hi != 1 {
		t.Fatalf("after sweep: %d entries, hi %d", len(tab.m), tab.hi)
	}
	// The kept flow's reply is still "rev".
	if d := tab.direction(&Record{Proto: 6, Src: dst, SrcPort: 443, Dst: src, DstPort: 40000}); d != "rev" {
		t.Fatalf("direction %s, want rev", d)
	}
	// A small table is never rebuilt.
	small := newOrientTable(1000, time.Minute, func() time.Time { return now })
	for p := 1; p <= 100; p++ {
		small.direction(&Record{Proto: 17, Src: src, SrcPort: uint16(p), Dst: dst, DstPort: 53})
	}
	now = now.Add(2 * time.Minute)
	small.sweep()
	if len(small.m) != 0 || small.hi != 100 {
		t.Fatalf("small: %d entries, hi %d", len(small.m), small.hi)
	}
}
