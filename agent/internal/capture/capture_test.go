package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/eve"
)

// producer writes the shared file as gdpi does (capture.c), for the tests.
type producer struct {
	t    *testing.T
	size uint64
}

func newProducer(t *testing.T, path string, rings int, size uint64, gen uint64) *producer {
	t.Helper()
	stride := hdrSize + size
	mem := make([]byte, hdrSize+uint64(rings)*stride)
	le := binary.LittleEndian
	le.PutUint64(mem[0:], shmMagic)
	le.PutUint32(mem[8:], shmVersion)
	le.PutUint32(mem[12:], uint32(rings))
	le.PutUint64(mem[16:], gen)
	le.PutUint64(mem[24:], size)
	le.PutUint64(mem[32:], stride)
	if err := os.WriteFile(path, mem, 0o600); err != nil {
		t.Fatal(err)
	}
	return &producer{t: t, size: size}
}

// put appends a record to ring i of the file at path (read-modify-write: the tests do not
// run capd concurrently).
func (p *producer) put(path string, ring int, r Record) bool {
	mem, err := os.ReadFile(path)
	if err != nil {
		p.t.Fatal(err)
	}
	le := binary.LittleEndian
	stride := hdrSize + p.size
	base := hdrSize + uint64(ring)*stride
	head, tail := le.Uint64(mem[base:]), le.Uint64(mem[base+64:])
	data := mem[base+hdrSize : base+hdrSize+p.size]
	need := (uint64(recHdrSize+len(r.Data)) + 7) &^ 7
	free := p.size - (head - tail)
	pos := head % p.size
	room := p.size - pos
	ok := true
	if need > room {
		if need+room > free {
			ok = false
		} else {
			le.PutUint32(data[pos:], recPad|uint32(room))
			head += room
			pos = 0
		}
	} else if need > free {
		ok = false
	}
	if !ok {
		le.PutUint64(mem[base+16:], le.Uint64(mem[base+16:])+1)
	} else {
		h := data[pos:]
		le.PutUint32(h[0:], uint32(need))
		le.PutUint32(h[4:], uint32(len(r.Data)))
		le.PutUint32(h[8:], r.Origlen)
		le.PutUint32(h[12:], r.SwIfIndex)
		le.PutUint64(h[16:], r.TsNs)
		le.PutUint64(h[24:], r.SessionID)
		if r.Output {
			h[32] = 1
		}
		h[33], h[34], h[35] = r.Trigger, r.Profile, r.Dir
		copy(h[recHdrSize:], r.Data)
		le.PutUint64(mem[base:], head+need)
		le.PutUint64(mem[base+8:], le.Uint64(mem[base+8:])+1)
	}
	if err := os.WriteFile(path, mem, 0o600); err != nil {
		p.t.Fatal(err)
	}
	return ok
}

func ipv4Packet(src, dst string, sport, dport uint16, payload int) []byte {
	b := make([]byte, 20+8+payload)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8] = 64
	b[9] = 17
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	for i := 28; i < len(b); i++ {
		b[i] = byte(i)
	}
	return b
}

type fixture struct {
	dir, shm string
	p        *producer
	c        *Capd
	now      time.Time
}

func newFixture(t *testing.T, rings int, size uint64) *fixture {
	dir := t.TempDir()
	f := &fixture{dir: filepath.Join(dir, "captures"), shm: filepath.Join(dir, "shm"), now: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	f.p = newProducer(t, f.shm, rings, size, 42)
	f.c = &Capd{Dir: f.dir, ShmPath: f.shm, Now: func() time.Time { return f.now }, statfs: func(string) (int64, error) { return 1 << 40, nil }}
	f.c.defaults()
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteConfig(f.dir, Config{Profiles: map[string]ProfileConfig{"0": {Name: "web"}, "1": {Name: "small", MaxMBPerDay: 1}},
		Interfaces: map[string]string{"1": "wan"}}); err != nil {
		t.Fatal(err)
	}
	f.c.loadConfig()
	f.c.countToday()
	f.c.attach()
	if f.c.rings == nil {
		t.Fatal("not attached")
	}
	return f
}

func TestCapdWritesSessionsAndPcap(t *testing.T) {
	f := newFixture(t, 2, 64<<10)
	ts := uint64(f.now.UnixNano())
	pkt := ipv4Packet("10.0.0.2", "198.51.100.7", 40000, 53, 100)
	reply := ipv4Packet("198.51.100.7", "10.0.0.2", 53, 40000, 300)
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), SwIfIndex: 1, TsNs: ts, SessionID: 7, Trigger: TriggerPolicy, Data: pkt})
	f.p.put(f.shm, 1, Record{Origlen: uint32(len(reply)), SwIfIndex: 2, TsNs: ts + 1000, SessionID: 7, Trigger: TriggerPolicy, Dir: 1, Output: true, Data: reply})
	f.p.put(f.shm, 0, Record{Origlen: 1500, SwIfIndex: 1, TsNs: ts + 2000, SessionID: 1 << 60, Trigger: TriggerAlert, Profile: 0, Data: pkt[:64]})
	if n := f.c.pass(f.now); n != 3 {
		t.Fatalf("pass read %d records, want 3", n)
	}

	// While the segment is open, the store builds its sessions from the index.
	s := NewStore(f.dir)
	got, err := s.Sessions(Filter{})
	if err != nil || len(got) != 2 {
		t.Fatalf("open segment: %v sessions, err %v", got, err)
	}
	f.c.closeSegment()
	got, err = s.Sessions(Filter{})
	if err != nil || len(got) != 2 {
		t.Fatalf("sessions %v, err %v", got, err)
	}
	var s7 CapturedSession
	for _, x := range got {
		if x.SessionID == 7 {
			s7 = x
		}
	}
	if s7.ProfileName != "web" {
		t.Fatalf("session 7 profile name %q, want web (the name when captured)", s7.ProfileName)
	}
	if s7.Packets != 2 || s7.Src != "10.0.0.2:40000" || s7.Dst != "198.51.100.7:53" || s7.Trigger != "policy" || s7.Bytes != uint64(len(pkt)+len(reply)) {
		t.Fatalf("session 7: %+v", s7)
	}
	if got, _ := s.Sessions(Filter{Addr: "198.51.100.7"}); len(got) != 2 {
		t.Fatalf("by address: %d", len(got))
	}
	// One connection, as a Zeek record names it (IDS-10): both addresses either way round.
	for _, c := range []struct {
		f    Filter
		want int
	}{
		{Filter{Addr: "198.51.100.7", Peer: "10.0.0.2", Port: 53, Proto: 17}, 2},
		{Filter{Addr: "10.0.0.2", Peer: "198.51.100.7", Port: 40000}, 2},
		{Filter{Addr: "198.51.100.7", Peer: "10.0.0.3"}, 0},
		{Filter{Addr: "198.51.100.7", Port: 54}, 0},
		{Filter{Proto: 6}, 0},
	} {
		if got, _ := s.Sessions(c.f); len(got) != c.want {
			t.Errorf("%+v: %d sessions, want %d", c.f, len(got), c.want)
		}
	}
	if got, _ := s.Sessions(Filter{SessionID: 1 << 60}); len(got) != 1 || got[0].Trigger != "alert" || got[0].Stored != 64 {
		t.Fatalf("by session: %+v", got)
	}

	var buf bytes.Buffer
	n, err := s.WritePcap(&buf, 7)
	if err != nil || n != 2 {
		t.Fatalf("pcap: %d packets, %v", n, err)
	}
	b := buf.Bytes()
	le := binary.LittleEndian
	if le.Uint32(b) != 0xa1b23c4d || le.Uint32(b[20:]) != linkTypeRaw {
		t.Fatalf("pcap header % x", b[:24])
	}
	if l := le.Uint32(b[24+8:]); l != uint32(len(pkt)) || !bytes.Equal(b[24+16:24+16+len(pkt)], pkt) {
		t.Fatalf("first packet: caplen %d", l)
	}
	second := b[24+16+len(pkt):]
	if le.Uint32(second[4:]) != uint32((ts+1000)%1e9) || !bytes.Equal(second[16:], reply) {
		t.Fatalf("second packet wrong")
	}
	if _, err := s.WritePcap(&buf, 99); err != ErrNoSession {
		t.Fatalf("unknown session: %v", err)
	}

	// The pcapng file names the interfaces.
	seg, _ := segments(f.dir)
	raw, _ := os.ReadFile(seg[0] + ".pcapng")
	if !bytes.Contains(raw, []byte("wan")) || !bytes.Contains(raw, []byte("if2")) || le.Uint32(raw) != 0x0A0D0D0A {
		t.Fatal("pcapng without its interface names")
	}
	// The profile was renamed or its index reused since: rows keep the name it had.
	rows := Rows("dev1", seg[0], mustSummary(t, s, seg[0]), func(i uint8) string { return "renamed" })
	if len(rows) != 2 || rows[0].DeviceID != "dev1" || rows[0].Profile != "web" || len(rows[0].FileID) != 36 || rows[0].FirstTS != "2026-12-05 10:00:00.000000" {
		t.Fatalf("index rows %+v", rows)
	}
}

func mustSummary(t *testing.T, s *Store, base string) *Summary {
	sum, closed, err := s.summary(base)
	if err != nil || !closed {
		t.Fatalf("summary: %v closed %v", err, closed)
	}
	return sum
}

func TestCapdRingWrapAndDrops(t *testing.T) {
	f := newFixture(t, 1, 4096)
	pkt := ipv4Packet("10.0.0.2", "10.0.0.3", 1, 2, 900) // 968-byte records: 4 fit
	written := 0
	for round := 0; round < 5; round++ {
		for i := 0; i < 3; i++ {
			if f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), TsNs: uint64(f.now.UnixNano()) + uint64(written), SessionID: 5, Trigger: TriggerPolicy, Data: pkt}) {
				written++
			}
		}
		f.c.pass(f.now)
	}
	if written != 15 {
		t.Fatalf("producer wrote %d of 15 (the ring is drained between rounds)", written)
	}
	for i := 0; i < 6; i++ { // more than fits: the rest are counted as dropped
		f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), SessionID: 5, Data: pkt})
	}
	f.c.pass(f.now)
	f.c.closeSegment()
	if f.c.st.RingDropped == 0 {
		t.Fatal("dropped records not counted")
	}
	got, _ := NewStore(f.dir).Sessions(Filter{})
	if len(got) != 1 || got[0].Packets < 15 {
		t.Fatalf("sessions %+v", got)
	}
}

func TestCapdDailyLimitAndRetention(t *testing.T) {
	f := newFixture(t, 1, 1<<20)
	pkt := ipv4Packet("10.0.0.2", "10.0.0.3", 1, 2, 1400)
	for i := 0; i < 1000; i++ { // ~1.4 MB for profile 1, whose limit is 1 MB a day
		if !f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), TsNs: uint64(f.now.UnixNano()), SessionID: 9, Profile: 1, Trigger: TriggerPolicy, Data: pkt}) {
			f.c.pass(f.now)
			i--
		}
	}
	f.c.pass(f.now)
	f.c.closeSegment()
	if f.c.st.OverBudget == 0 || f.c.today[1] > 1<<20 {
		t.Fatalf("daily limit not kept: over %d, today %d", f.c.st.OverBudget, f.c.today[1])
	}
	f.c.writeStatus()
	st, err := ReadStatus(f.dir)
	if err != nil || st.TodayMB["small"] != 0 || st.OverBudget == 0 {
		t.Fatalf("status %+v %v", st, err)
	}
	// A restart remembers what was stored today.
	c2 := &Capd{Dir: f.dir, ShmPath: f.shm, Now: f.c.Now}
	c2.defaults()
	c2.loadConfig()
	c2.countToday()
	if c2.today[1] != f.c.today[1] {
		t.Fatalf("restart counts %d, want %d", c2.today[1], f.c.today[1])
	}

	// Retention: eight days later the segment goes.
	f.now = f.now.Add(8 * 24 * time.Hour)
	f.c.housekeeping()
	if seg, _ := segments(f.dir); len(seg) != 0 || f.c.st.Removed != 1 {
		t.Fatalf("segments after retention: %v", seg)
	}
}

func TestCapdDiskShare(t *testing.T) {
	f := newFixture(t, 1, 1<<20)
	pkt := ipv4Packet("10.0.0.2", "10.0.0.3", 1, 2, 1000)
	for s := 0; s < 3; s++ {
		for i := 0; i < 100; i++ {
			f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), TsNs: uint64(f.now.UnixNano()), SessionID: uint64(s + 1), Data: pkt})
		}
		f.c.pass(f.now)
		f.c.closeSegment()
		f.now = f.now.Add(time.Minute)
	}
	// Three ~110 KB segments; a 1.5 MB filesystem at 20% keeps two.
	f.c.statfs = func(string) (int64, error) { return 1500 << 10, nil }
	f.c.housekeeping()
	seg, _ := segments(f.dir)
	if len(seg) != 2 || f.c.st.DiskBytes > f.c.st.DiskLimit {
		t.Fatalf("%d segments, %d of %d bytes", len(seg), f.c.st.DiskBytes, f.c.st.DiskLimit)
	}
	if got, _ := NewStore(f.dir).Sessions(Filter{SessionID: 1}); len(got) != 0 {
		t.Fatal("the oldest segment was kept")
	}
}

func TestCapdRecoversAndReattaches(t *testing.T) {
	f := newFixture(t, 1, 64<<10)
	pkt := ipv4Packet("10.0.0.2", "10.0.0.3", 1, 2, 100)
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), TsNs: uint64(f.now.UnixNano()), SessionID: 3, Data: pkt})
	f.c.pass(f.now)
	f.c.seg.flush()
	base := f.c.seg.base
	f.c.seg = nil // crash: no summary
	c2 := &Capd{Dir: f.dir, ShmPath: f.shm, Now: f.c.Now}
	c2.defaults()
	c2.recover()
	if _, err := os.Stat(base + ".sum.json"); err != nil {
		t.Fatal("open segment not recovered")
	}
	// gdpi remakes the file: capd sees it is stale and re-attaches.
	os.Remove(f.shm)
	newProducer(t, f.shm, 2, 64<<10, 43)
	f.c.attach()
	if f.c.rings.Generation != 43 || f.c.rings.N() != 2 {
		t.Fatalf("not re-attached: generation %d", f.c.rings.Generation)
	}
	os.Remove(f.shm)
	f.c.attach()
	if f.c.rings != nil || f.c.st.Attached {
		t.Fatal("still attached to a removed file")
	}
}

type fakeVPP struct {
	calls int
	found bool
}

func (v *fakeVPP) CaptureFlow(_ context.Context, proto uint8, src, dst netip.Addr, sport, dport uint16) (bool, bool, uint32, uint64, error) {
	v.calls++
	return v.found, v.found, 12, 77, nil
}

func TestTrigger(t *testing.T) {
	v := &fakeVPP{found: true}
	on := true
	tr := NewTrigger(TriggerOptions{VPP: func() VPP { return v }, Enabled: func() bool { return on }})
	ev := &eve.Event{SrcIP: "10.0.0.2", DestIP: "198.51.100.7", SrcPort: 4000, DestPort: 80, Proto: "TCP", Alert: &eve.Alert{SignatureID: 1}}
	tr.OnAlert(ev)
	back := *ev
	back.SrcIP, back.DestIP, back.SrcPort, back.DestPort = ev.DestIP, ev.SrcIP, ev.DestPort, ev.SrcPort
	tr.OnAlert(&back)                                                                                      // the same flow, other direction
	tr.OnAlert(&eve.Event{SrcIP: "2001:db8::1", DestIP: "10.0.0.2", Proto: "TCP", Alert: &eve.Alert{}})    // mixed families
	tr.OnAlert(&eve.Event{SrcIP: "2001:db8::1", DestIP: "2001:db8::2", Proto: "TCP", Alert: &eve.Alert{}}) // IPv6 (ADR-0098)
	on = false
	tr.OnAlert(&eve.Event{SrcIP: "10.0.0.9", DestIP: "10.0.0.8", Proto: "UDP", Alert: &eve.Alert{}})
	if len(tr.queue) != 3 {
		t.Fatalf("queued %d, want 3 (mixed families and disabled skipped)", len(tr.queue))
	}
	for len(tr.queue) > 0 {
		tr.handle(context.Background(), <-tr.queue)
	}
	st := tr.Stats()
	if v.calls != 2 || st.Captured != 2 || st.Duplicates != 1 || st.Window != 24 {
		t.Fatalf("calls %d, stats %+v", v.calls, st)
	}
	if !strings.Contains(TriggerName(TriggerWindow), "alert") {
		t.Fatal("window packets are alert captures")
	}
}
