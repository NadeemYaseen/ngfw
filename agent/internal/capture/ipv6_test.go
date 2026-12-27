package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
)

// ipv6Packet is an IPv6 packet with the given extension headers (each 8 bytes, the next-header
// byte filled in) before a TCP header.
func ipv6Packet(src, dst string, sport, dport uint16, payload int, ext ...uint8) []byte {
	b := make([]byte, 40+8*len(ext)+20+payload)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
	b[7] = 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	next, at := &b[6], 40
	for _, x := range ext {
		*next = x
		next = &b[at] // this header's next-header byte
		at += 8       // b[at+1] = 0: 8 bytes long
	}
	*next = 6
	binary.BigEndian.PutUint16(b[at:], sport)
	binary.BigEndian.PutUint16(b[at+2:], dport)
	b[at+12] = 5 << 4
	b[at+13] = 0x02 // SYN
	return b
}

// TestFlowOfIPv6: the tuple of IPv6 packets (CAP-01): addresses, and ports behind extension
// headers; none from a later fragment, nor from truncated headers; direction swapped.
func TestFlowOfIPv6(t *testing.T) {
	c, s := netip.MustParseAddr("fd00:1::10"), netip.MustParseAddr("fd00:2::10")
	for _, ext := range [][]uint8{nil, {ip6HopByHop}, {ip6HopByHop, ip6DestOpts, ip6Routing}, {ip6Fragment}} {
		src, dst, sp, dp, proto := flowOf(ipv6Packet("fd00:1::10", "fd00:2::10", 44302, 8083, 10, ext...), 0)
		if netip.AddrFrom16(src) != c || netip.AddrFrom16(dst) != s || sp != 44302 || dp != 8083 || proto != 6 {
			t.Errorf("ext %v: %v %v %d %d %d", ext, netip.AddrFrom16(src), netip.AddrFrom16(dst), sp, dp, proto)
		}
	}
	// The responder's packet gives the initiator's tuple.
	if src, _, sp, _, _ := flowOf(ipv6Packet("fd00:2::10", "fd00:1::10", 8083, 44302, 0), 1); netip.AddrFrom16(src) != c || sp != 44302 {
		t.Errorf("dir 1: %v %d", netip.AddrFrom16(src), sp)
	}
	// A later fragment has no transport header: addresses and protocol, no ports.
	frag := ipv6Packet("fd00:1::10", "fd00:2::10", 44302, 8083, 10, ip6Fragment)
	binary.BigEndian.PutUint16(frag[42:], 185<<3)
	if src, _, sp, dp, proto := flowOf(frag, 0); netip.AddrFrom16(src) != c || sp != 0 || dp != 0 || proto != 6 {
		t.Errorf("later fragment: %d %d %d", sp, dp, proto)
	}
	// Truncated after an extension header: no ports, no panic.
	p := ipv6Packet("fd00:1::10", "fd00:2::10", 44302, 8083, 0, ip6HopByHop)
	if _, _, sp, _, _ := flowOf(p[:45], 0); sp != 0 {
		t.Errorf("truncated: port %d", sp)
	}
	// IPv4 stays as it was, and a later IPv4 fragment has no ports either.
	v4 := ipv4Packet("10.0.0.2", "198.51.100.7", 40000, 53, 10)
	if src, _, sp, _, _ := flowOf(v4, 0); netip.AddrFrom16(src).Unmap() != netip.MustParseAddr("10.0.0.2") || sp != 40000 {
		t.Errorf("IPv4: %v %d", netip.AddrFrom16(src), sp)
	}
	binary.BigEndian.PutUint16(v4[6:], 100)
	if _, _, sp, _, _ := flowOf(v4, 0); sp != 0 {
		t.Errorf("IPv4 later fragment: port %d", sp)
	}
}

// TestCapdIPv6Session: an IPv6 session is listed with its endpoints and found by its address in
// any spelling, and its pcap holds its packets (the lab found IPv6 sessions as 0.0.0.0).
func TestCapdIPv6Session(t *testing.T) {
	f := newFixture(t, 1, 64<<10)
	ts := uint64(f.now.UnixNano())
	syn := ipv6Packet("fd00:1::10", "fd00:2::10", 44302, 8083, 0)
	reply := ipv6Packet("fd00:2::10", "fd00:1::10", 8083, 44302, 40)
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(syn)), SwIfIndex: 1, TsNs: ts, SessionID: 9, Trigger: TriggerAlert, Data: syn})
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(reply)), SwIfIndex: 2, TsNs: ts + 1000, SessionID: 9, Trigger: TriggerAlert, Dir: 1, Data: reply})
	if n := f.c.pass(f.now); n != 2 {
		t.Fatalf("pass read %d records", n)
	}
	s := NewStore(f.dir)
	for _, open := range []bool{true, false} {
		if !open {
			f.c.closeSegment()
		}
		got, err := s.Sessions(Filter{Addr: "fd00:1:0:0::10"})
		if err != nil || len(got) != 1 {
			t.Fatalf("open %v: by IPv6 address: %+v %v", open, got, err)
		}
		if x := got[0]; x.Src != "[fd00:1::10]:44302" || x.Dst != "[fd00:2::10]:8083" || x.Proto != 6 || x.Packets != 2 {
			t.Fatalf("open %v: session %+v", open, x)
		}
		if got, _ := s.Sessions(Filter{Addr: "fd00:2::10"}); len(got) != 1 {
			t.Fatalf("open %v: by the responder's address: %d", open, len(got))
		}
		if got, _ := s.Sessions(Filter{Addr: "fd00:1::11"}); len(got) != 0 {
			t.Fatalf("open %v: another address matched", open)
		}
	}
	var buf bytes.Buffer
	if n, err := s.WritePcap(&buf, 9); err != nil || n != 2 || !bytes.Contains(buf.Bytes(), syn) {
		t.Fatalf("pcap: %d %v", n, err)
	}
}

// TestReadIndexV1: segments written before IPv6 addresses were indexed (GCIDX01, 48-byte
// entries) are still read.
func TestReadIndexV1(t *testing.T) {
	base := t.TempDir() + "/1"
	le := binary.LittleEndian
	b := []byte(idxMagicV1)
	e := make([]byte, idxEntrySizeV1)
	le.PutUint64(e[0:], 7)  // session
	le.PutUint64(e[8:], 0)  // offset
	le.PutUint32(e[28:], 0) // caplen
	copy(e[32:], []byte{10, 0, 0, 2})
	copy(e[36:], []byte{198, 51, 100, 7})
	le.PutUint16(e[40:], 40000)
	le.PutUint16(e[42:], 53)
	e[44] = 17
	b = append(b, e...)
	if err := os.WriteFile(base+".idx", b, 0o600); err != nil {
		t.Fatal(err)
	}
	var got []idxEntry
	if err := readIndex(base, 1<<20, func(x *idxEntry) { got = append(got, *x) }); err != nil || len(got) != 1 {
		t.Fatalf("%d entries, %v", len(got), err)
	}
	if a, b := got[0].endpoints(); a != "10.0.0.2:40000" || b != "198.51.100.7:53" || got[0].session != 7 {
		t.Fatalf("v1 entry: %s %s %+v", a, b, got[0])
	}
}
