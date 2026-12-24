package flows

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
)

type fakeStore struct {
	mu      sync.Mutex
	sources []store.FlowSource
	seen    map[string]store.FlowSourceSeen
}

func (f *fakeStore) FlowSources(context.Context) ([]store.FlowSource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sources, nil
}

func (f *fakeStore) RecordFlowSourcesSeen(_ context.Context, seen map[string]store.FlowSourceSeen) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = map[string]store.FlowSourceSeen{}
	}
	for k, v := range seen {
		f.seen[k] = v
	}
	return nil
}

type fakeWriter struct {
	mu   sync.Mutex
	rows [][]byte
}

func (w *fakeWriter) Insert(_ context.Context, table string, rows []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if table != Table {
		panic(table)
	}
	w.rows = append(w.rows, bytes.Split(bytes.TrimSpace(rows), []byte("\n"))...)
	return nil
}

func (w *fakeWriter) count() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.rows) }

type buf struct{ bytes.Buffer }

func (b *buf) u8(v uint8)   { b.WriteByte(v) }
func (b *buf) u16(v uint16) { _ = binary.Write(b, binary.BigEndian, v) }
func (b *buf) u32(v uint32) { _ = binary.Write(b, binary.BigEndian, v) }
func (b *buf) u64(v uint64) { _ = binary.Write(b, binary.BigEndian, v) }
func (b *buf) ip(s string)  { a := netip.MustParseAddr(s).As4(); b.Write(a[:]) }

// netflowV5 is one v5 packet with one record; sampling 1-in-rate (mode 01, random).
func netflowV5(rate uint16) []byte {
	var b buf
	now := uint32(time.Now().Unix())
	b.u16(5)
	b.u16(1)
	b.u32(100000) // uptime ms
	b.u32(now)
	b.u32(0)
	b.u32(1)
	b.u8(0)
	b.u8(0)
	b.u16(1<<14 | rate)
	b.ip("10.0.0.5")
	b.ip("198.51.100.7")
	b.ip("10.0.0.1")
	b.u16(3) // input ifIndex
	b.u16(7) // output ifIndex
	b.u32(10)
	b.u32(1500)
	b.u32(90000)
	b.u32(99000)
	b.u16(51000)
	b.u16(443)
	b.u8(0)
	b.u8(0x18)
	b.u8(6)
	b.u8(0)
	b.u16(64512)
	b.u16(15169)
	b.u8(24)
	b.u8(24)
	b.u16(0)
	return b.Bytes()
}

// ipfix is one IPFIX packet with a template, an options template announcing samplingInterval
// (IE 34) for the observation domain, the option record and one flow record.
func ipfix(rate uint32) []byte {
	var sets buf
	// Template set: id 256.
	fields := [][2]uint16{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 8}, {2, 8}, {10, 4}, {14, 4}}
	sets.u16(2)
	sets.u16(uint16(4 + 4 + 4*len(fields)))
	sets.u16(256)
	sets.u16(uint16(len(fields)))
	for _, f := range fields {
		sets.u16(f[0])
		sets.u16(f[1])
	}
	// Options template set: id 257, scope observationDomainId (149), samplingInterval (34).
	sets.u16(3)
	sets.u16(4 + 6 + 8)
	sets.u16(257)
	sets.u16(2)
	sets.u16(1)
	sets.u16(149)
	sets.u16(4)
	sets.u16(34)
	sets.u16(4)
	// Option data.
	sets.u16(257)
	sets.u16(4 + 8)
	sets.u32(42)
	sets.u32(rate)
	// Flow data.
	sets.u16(256)
	sets.u16(4 + 4 + 4 + 2 + 2 + 1 + 8 + 8 + 4 + 4)
	sets.ip("192.0.2.10")
	sets.ip("203.0.113.20")
	sets.u16(40000)
	sets.u16(53)
	sets.u8(17)
	sets.u64(200)
	sets.u64(2)
	sets.u32(11)
	sets.u32(12)
	var b buf
	b.u16(10)
	b.u16(uint16(16 + sets.Len()))
	b.u32(uint32(time.Now().Unix()))
	b.u32(1)
	b.u32(42)
	b.Write(sets.Bytes())
	return b.Bytes()
}

// sflowPacket is one sFlow v5 datagram with one flow sample (1-in-rate) carrying a raw
// Ethernet/IPv4/TCP header of a 1000-byte frame.
func sflowPacket(rate uint32) []byte {
	var hdr buf
	hdr.Write([]byte{0, 1, 2, 3, 4, 5, 0, 1, 2, 3, 4, 6, 0x08, 0x00}) // Ethernet, IPv4
	hdr.Write([]byte{0x45, 0, 0x03, 0xd6, 0, 0, 0x40, 0, 64, 6, 0, 0})
	hdr.ip("10.9.0.1")
	hdr.ip("10.9.0.2")
	hdr.u16(33000) // TCP ports
	hdr.u16(22)
	hdr.Write(make([]byte, 16))
	var rec buf // raw packet header record
	rec.u32(1)  // protocol: Ethernet
	rec.u32(1000)
	rec.u32(4)
	rec.u32(uint32(hdr.Len()))
	rec.Write(hdr.Bytes())
	for rec.Len()%4 != 0 {
		rec.u8(0)
	}
	var smp buf // flow sample
	smp.u32(1)
	smp.u32(0<<24 | 5)
	smp.u32(rate)
	smp.u32(rate * 10)
	smp.u32(0)
	smp.u32(5) // input
	smp.u32(9) // output
	smp.u32(1) // records
	smp.u32(1) // raw packet header
	smp.u32(uint32(rec.Len()))
	smp.Write(rec.Bytes())
	var b buf
	b.u32(5)
	b.u32(1)
	b.ip("192.0.2.30")
	b.u32(0)
	b.u32(1)
	b.u32(1000)
	b.u32(1)
	b.u32(1) // flow sample
	b.u32(uint32(smp.Len()))
	b.Write(smp.Bytes())
	return b.Bytes()
}

func testCollector(t *testing.T, st *fakeStore, w Writer) *Collector {
	t.Helper()
	c, err := New(Config{Store: st, Writer: w, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHandle(t *testing.T) {
	st := &fakeStore{sources: []store.FlowSource{
		{ID: "r1", Name: "edge-router", Addresses: []string{"192.0.2.1"}, Enabled: true,
			Interfaces:     map[string]string{"3": "lan0"},
			SNMPInterfaces: map[string]store.SNMPInterface{"3": {Name: "Gi0/3"}, "7": {Name: "Gi0/7"}}},
		{ID: "r2", Name: "core", Addresses: []string{"2001:db8::2", "192.0.2.2"}, Enabled: true, SamplingRate: 1000},
		{ID: "r3", Name: "off", Addresses: []string{"192.0.2.3"}},
	}}
	c := testCollector(t, st, &fakeWriter{})
	from := func(a string) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr(a), 9999) }

	t.Run("netflow v5 sampled 1 in 100, names manual over SNMP", func(t *testing.T) {
		rows := c.Handle(netflowV5(100), from("::ffff:192.0.2.1"), "netflow")
		if len(rows) != 1 {
			t.Fatalf("rows %+v", rows)
		}
		r := rows[0]
		if r.SourceID != "r1" || r.FlowType != "netflow5" || r.SamplingRate != 100 || r.Bytes != 150000 || r.Packets != 1000 {
			t.Fatalf("%+v", r)
		}
		if r.InIfName != "lan0" || r.OutIfName != "Gi0/7" || r.Src != "::ffff:10.0.0.5" || r.DstPort != 443 || r.SrcAS != 64512 || r.DstAS != 15169 || r.IPVersion != 4 || r.NextHop != "::ffff:10.0.0.1" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("ipfix rate from the options record", func(t *testing.T) {
		rows := c.Handle(ipfix(50), from("192.0.2.1"), "netflow")
		if len(rows) != 1 || rows[0].FlowType != "ipfix" || rows[0].SamplingRate != 50 || rows[0].Bytes != 10000 || rows[0].InIf != 11 || rows[0].Proto != 17 {
			t.Fatalf("%+v", rows)
		}
	})
	t.Run("the source's override wins", func(t *testing.T) {
		rows := c.Handle(ipfix(50), from("192.0.2.2"), "netflow")
		if len(rows) != 1 || rows[0].SamplingRate != 1000 || rows[0].Bytes != 200000 || rows[0].SourceID != "r2" {
			t.Fatalf("%+v", rows)
		}
	})
	t.Run("sflow flow sample", func(t *testing.T) {
		rows := c.Handle(sflowPacket(256), from("192.0.2.1"), "sflow")
		if len(rows) != 1 {
			t.Fatalf("rows %+v", rows)
		}
		r := rows[0]
		if r.FlowType != "sflow5" || r.SamplingRate != 256 || r.Bytes != 256000 || r.Packets != 256 || r.InIf != 5 || r.OutIf != 9 || r.Dst != "::ffff:10.9.0.2" || r.DstPort != 22 || r.Proto != 6 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("unknown and disabled exporters are dropped", func(t *testing.T) {
		if rows := c.Handle(netflowV5(1), from("198.51.100.99"), "netflow"); rows != nil {
			t.Fatalf("%+v", rows)
		}
		if rows := c.Handle(netflowV5(1), from("192.0.2.3"), "netflow"); rows != nil {
			t.Fatalf("%+v", rows)
		}
		u := c.Unknown()
		if len(u) != 1 || u[0].Address != "198.51.100.99" || u[0].Packets != 1 || u[0].Kind != "netflow" {
			t.Fatalf("%+v", u)
		}
		// Registering it removes it from the list.
		st.mu.Lock()
		st.sources = append(st.sources, store.FlowSource{ID: "r4", Addresses: []string{"198.51.100.99"}, Enabled: true})
		st.mu.Unlock()
		if err := c.Reload(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(c.Unknown()) != 0 || len(c.Handle(netflowV5(1), from("198.51.100.99"), "netflow")) != 1 {
			t.Fatal("registered exporter still dropped")
		}
	})
	t.Run("garbage", func(t *testing.T) {
		for _, p := range [][]byte{nil, {0}, {0, 9, 1}, {0, 42, 0, 0}, bytes.Repeat([]byte{0xff}, 100)} {
			if rows := c.Handle(p, from("192.0.2.1"), "netflow"); len(rows) != 0 {
				t.Fatalf("%x: %+v", p, rows)
			}
			if rows := c.Handle(p, from("192.0.2.1"), "sflow"); len(rows) != 0 {
				t.Fatalf("%x: %+v", p, rows)
			}
		}
	})
	t.Run("unknown list is bounded", func(t *testing.T) {
		for i := range 70 {
			c.Handle(netflowV5(1), from(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}).String()), "netflow")
		}
		if n := len(c.Unknown()); n != maxUnknown {
			t.Fatalf("%d unknown", n)
		}
	})
}

func TestRunOverUDP(t *testing.T) {
	st := &fakeStore{sources: []store.FlowSource{{ID: "r1", Addresses: []string{"127.0.0.1"}, Enabled: true}}}
	w := &fakeWriter{}
	nf, sf := freeUDP(t), freeUDP(t)
	c, err := New(Config{NetFlowAddr: nf, SFlowAddr: sf, Store: st, Writer: w, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	send := func(addr string, p []byte) {
		conn, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write(p)
	}
	deadline := time.Now().Add(10 * time.Second)
	for w.count() < 2 && time.Now().Before(deadline) {
		send(nf, netflowV5(10))
		send(sf, sflowPacket(10))
		time.Sleep(300 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.count() < 2 {
		t.Fatalf("%d rows stored", w.count())
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if s, ok := st.seen["r1"]; !ok || len(s.FlowTypes) == 0 || s.Sampling != 10 {
		t.Fatalf("seen %+v", st.seen)
	}
}

func freeUDP(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().String()
}
