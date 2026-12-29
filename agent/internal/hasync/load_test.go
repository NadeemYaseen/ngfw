package hasync

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// syntheticSessions makes n connections with a NAT session each, as an active node behind
// source NAT exports them: IPv4 LAN clients to Internet servers.
func syntheticSessions(n int) ([]Session, []NATSession) {
	ss := make([]Session, n)
	nat := make([]NATSession, n)
	for i := range n {
		src := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		dst := netip.AddrFrom4([4]byte{142, 250, byte(i >> 8), byte(i)})
		sp, dp := uint16(32768+i%28000), uint16(443)
		ss[i] = Session{Zone: "lan", Proto: 6, Src: src, Dst: dst, SPort: sp, DPort: dp}
		nat[i] = NATSession{Proto: 6, Inside: netip.AddrPortFrom(src, sp),
			Outside: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, 1}), uint16(1024+i%60000)),
			Remote:  netip.AddrPortFrom(dst, dp), Established: true}
	}
	return ss, nat
}

// The largest message a step can send fits the standby's body limit: a batch of the longest
// entries (IPv6 connections, 32-character zones) sealed, in JSON (AGT-11, ADR-0141).
func TestSessionBatchFitsBodyLimit(t *testing.T) {
	s, err := newSealer("a-pair-key-of-the-test-pair", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	v6 := netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe")
	big := make([]Session, sessionBatch)
	for i := range big {
		big[i] = Session{Zone: strings.Repeat("z", 32), Proto: 17, Src: v6, Dst: v6, SPort: 65535, DPort: 65535}
	}
	msgs := sessionMessages("00000000-0000-0000-0000-000000000000", true, true, big, nil)
	if len(msgs) != 1 {
		t.Fatalf("%d messages for one batch", len(msgs))
	}
	b, err := s.seal(dirSessions, msgs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(b) >= maxBody {
		t.Fatalf("a full batch is %d bytes, over the %d-byte limit", len(b), maxBody)
	}
	t.Logf("largest batch: %d bytes sealed (limit %d)", len(b), maxBody)
}

// Packed messages carry exactly what JSON does (ADR-0180).
func TestPackRoundTrip(t *testing.T) {
	ap := netip.MustParseAddrPort
	ss := []Session{
		{Zone: "lan", Proto: 6, Src: netip.MustParseAddr("10.0.1.5"), Dst: netip.MustParseAddr("198.51.100.7"), SPort: 40000, DPort: 443},
		{Zone: "guest-wifi", Proto: 17, Src: netip.MustParseAddr("2001:db8::5"), Dst: netip.MustParseAddr("2001:db8:1::53"), SPort: 5353, DPort: 53},
		{Zone: "lan", Proto: 17, Src: netip.MustParseAddr("10.0.1.6"), Dst: netip.MustParseAddr("8.8.8.8"), SPort: 1, DPort: 65535},
	}
	nat := []NATSession{
		{Proto: 6, Inside: ap("10.0.1.5:40000"), Outside: ap("203.0.113.1:1025"), Remote: ap("198.51.100.7:443"), Established: true},
		{Proto: 17, Inside: ap("10.0.1.5:5000"), Outside: ap("203.0.113.1:1026"), Remote: ap("198.51.100.7:53"), VRF: 4242},
	}
	b, err := pack(ss, nat)
	if err != nil {
		t.Fatal(err)
	}
	gs, gn, err := unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gs, ss) || !reflect.DeepEqual(gn, nat) {
		t.Fatalf("round trip:\n%+v\n%+v", gs, gn)
	}
	if gs, gn, err := unpack(mustPack(t, nil, nil)); err != nil || len(gs) != 0 || len(gn) != 0 {
		t.Fatalf("empty: %v %v %v", gs, gn, err)
	}
	// What cannot be packed: mixed families, NAT over IPv6.
	if _, err := pack([]Session{{Zone: "lan", Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("2001:db8::1")}}, nil); err == nil {
		t.Fatal("packed a connection of two families")
	}
	if _, err := pack(nil, []NATSession{{Inside: ap("[2001:db8::1]:1"), Outside: ap("10.0.0.1:1"), Remote: ap("10.0.0.2:1")}}); err == nil {
		t.Fatal("packed an IPv6 NAT session")
	}
	// Truncated or padded messages, an unknown version, a zone out of range.
	for k := range len(b) {
		if _, _, err := unpack(b[:k]); err == nil {
			t.Fatalf("accepted %d of %d bytes", k, len(b))
		}
	}
	if _, _, err := unpack(append(append([]byte{}, b...), 0)); err == nil {
		t.Fatal("accepted a trailing byte")
	}
	bad := append([]byte{}, b...)
	bad[0] = 9
	if _, _, err := unpack(bad); err == nil {
		t.Fatal("accepted version 9")
	}
}

func mustPack(t *testing.T, ss []Session, nat []NATSession) []byte {
	t.Helper()
	b, err := pack(ss, nat)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FuzzUnpack: whatever arrives, unpack returns an error or messages that pack back the same.
func FuzzUnpack(f *testing.F) {
	ss, nat := syntheticSessions(3)
	b, _ := pack(ss, nat)
	f.Add(b)
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		gs, gn, err := unpack(b)
		if err != nil {
			return
		}
		again, err := pack(gs, gn)
		if err != nil {
			t.Fatalf("unpacked what does not pack: %v", err)
		}
		gs2, gn2, err := unpack(again)
		if err != nil || !reflect.DeepEqual(gs, gs2) || !reflect.DeepEqual(gn, gn2) {
			t.Fatalf("not stable: %v", err)
		}
	})
}

// BenchmarkSessionFullStep measures a full refresh per connection (with its NAT session), in
// JSON and packed: bytes on the sync link, and the CPU time to build and seal the messages on the
// active node and to open them on the standby. The sync link carries bytes/conn × connections ÷
// SessionFull (30 s) on average, plus the new connections each second (ADR-0180).
//
//	go test -run - -bench SessionFullStep ./agent/internal/hasync/
func BenchmarkSessionFullStep(b *testing.B) {
	for _, packed := range []bool{false, true} {
		name := "json"
		if packed {
			name = "packed"
		}
		b.Run(name, func(b *testing.B) {
			const n = 100000
			ss, nat := syntheticSessions(n)
			s, err := newSealer("a-pair-key-of-the-test-pair", time.Now)
			if err != nil {
				b.Fatal(err)
			}
			var bytes int
			var openTime time.Duration
			b.ResetTimer()
			for range b.N {
				bytes = 0
				var sealed [][]byte
				for _, m := range sessionMessages("00000000-0000-0000-0000-000000000000", true, true, ss, nat) {
					if packed {
						if m.Packed, err = pack(m.Sessions, m.NAT); err != nil {
							b.Fatal(err)
						}
						m.Sessions, m.NAT = nil, nil
					}
					body, err := s.seal(dirSessions, m)
					if err != nil {
						b.Fatal(err)
					}
					bytes += len(body)
					sealed = append(sealed, body)
				}
				b.StopTimer()
				start := time.Now()
				for _, body := range sealed {
					var p sessionPush
					if err := s.open(dirSessions, body, &p); err != nil {
						b.Fatal(err)
					}
					if packed {
						if _, _, err := unpack(p.Packed); err != nil {
							b.Fatal(err)
						}
					}
				}
				openTime += time.Since(start)
				b.StartTimer()
			}
			b.ReportMetric(float64(bytes)/n, "bytes/conn")
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/n, "seal-ns/conn")
			b.ReportMetric(float64(openTime.Nanoseconds())/float64(b.N)/n, "open-ns/conn")
		})
	}
}
