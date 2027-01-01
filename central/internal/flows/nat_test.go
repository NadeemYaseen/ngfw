package flows

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
)

// natIPFIX is a message with one NAT44 event of RFC 8158; counted adds a flow with traffic.
func natIPFIX(at time.Time, event uint8, counted bool) []byte {
	var sets buf
	fields := [][2]uint16{{323, 8}, {8, 4}, {225, 4}, {12, 4}, {7, 2}, {227, 2}, {11, 2}, {4, 1}, {230, 1}}
	size := 4 + 8 + 3*4 + 3*2 + 2
	if counted {
		fields, size = append(fields, [2]uint16{1, 4}), size+4
	}
	sets.u16(2)
	sets.u16(uint16(4 + 4 + 4*len(fields)))
	sets.u16(300)
	sets.u16(uint16(len(fields)))
	for _, f := range fields {
		sets.u16(f[0])
		sets.u16(f[1])
	}
	sets.u16(300)
	sets.u16(uint16(size))
	sets.u64(uint64(at.Add(-3 * time.Second).UnixMilli()))
	sets.ip("100.64.1.2")
	sets.ip("203.0.113.9")
	sets.ip("198.51.100.7")
	sets.u16(5000)
	sets.u16(6000)
	sets.u16(443)
	sets.u8(6)
	sets.u8(event)
	if counted {
		sets.u32(1500)
	}
	var b buf
	b.u16(10)
	b.u16(uint16(16 + sets.Len()))
	b.u32(uint32(at.Unix()))
	b.u32(9)
	b.u32(7)
	b.Write(sets.Bytes())
	return b.Bytes()
}

func TestNATEvents(t *testing.T) {
	st := &fakeStore{sources: []store.FlowSource{{ID: "r1", Addresses: []string{"192.0.2.1"}, Enabled: true}}}
	c := testCollector(t, st, nil)
	var got []NATMessage
	c.cfg.NAT = func(m NATMessage) { got = append(got, m) }
	from := netip.MustParseAddrPort("192.0.2.1:2055")
	// The router's clock is a day wrong; the event was 3 s old when it was sent.
	rows := c.Handle(natIPFIX(time.Unix(1_700_000_000, 0), 4, false), from, "netflow")
	if len(rows) != 0 || len(got) != 1 || len(got[0].Events) != 1 {
		t.Fatalf("%d flows, %+v", len(rows), got)
	}
	m, e := got[0], got[0].Events[0]
	if m.Source != "r1" || m.Domain != 7 || m.Sequence != 9 || m.Records != 1 {
		t.Errorf("%+v", m)
	}
	if !e.Begins() || e.Ends() || e.Src.String() != "100.64.1.2" || e.NATSrc.String() != "203.0.113.9" || e.SrcPort != 5000 || e.NATSrcPort != 6000 || e.Dst.String() != "198.51.100.7" || e.DstPort != 443 || e.Proto != 6 {
		t.Errorf("%+v", e)
	}
	if age := m.At.Sub(e.At); age != 3*time.Second {
		t.Errorf("the event is %s old", age)
	}
	if rows := c.Handle(natIPFIX(time.Now(), 5, true), from, "netflow"); len(rows) != 1 || len(got) != 2 || !got[1].Events[0].Ends() {
		t.Errorf("a flow with its NAT event: %d flows", len(rows))
	}
}
