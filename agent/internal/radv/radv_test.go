package radv

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var mac = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}

func TestMarshal(t *testing.T) {
	it := Interface{Dev: "lan0", MTU: 1500, Preference: "high", Interval: 100 * time.Second,
		Prefixes: []Prefix{{Prefix: netip.MustParsePrefix("2001:db8:10::1/64"), Autonomous: true}},
		DNS:      []netip.Addr{netip.MustParseAddr("2001:db8:10::1")},
		Domains:  []string{"corp.example"}}
	b := it.Marshal(mac, false, nil)
	want := "" +
		"8600000040080000" + "0000000000000000" + // RA: hop limit 64, preference high, lifetime 300 s (set below)
		"0101020000000001" + // source link-layer address
		"0501000000005dc0"[:16] + // MTU 1500
		"030440c0" + "00015180" + "00003840" + "00000000" + "20010db8001000000000000000000000" + // prefix
		"19030000" + "0000012c" + "20010db8001000000000000000000001" + // RDNSS, 300 s
		"1f030000" + "0000012c" + "04636f7270076578616d706c65000000" // DNSSL corp.example
	w, _ := hex.DecodeString(want)
	binary.BigEndian.PutUint16(w[6:], 300)
	binary.BigEndian.PutUint32(w[28:], 1500)
	if !bytes.Equal(b, w) {
		t.Fatalf("advert\n got %x\nwant %x", b, w)
	}
	if len(b)%8 != 0 {
		t.Fatalf("length %d", len(b))
	}
	// Managed sets M and O; OtherConfig alone sets O; the preference bits stay.
	m := it
	m.Managed = true
	if f := m.Marshal(mac, false, nil)[5]; f != 0xc8 {
		t.Fatalf("managed flags %#x", f)
	}
	m.Managed, m.OtherConfig = false, true
	if f := m.Marshal(mac, false, nil)[5]; f != 0x48 {
		t.Fatalf("other-config flags %#x", f)
	}

	// Ceasing: router lifetime 0, prefixes deprecated, DNS lifetimes 0; withdrawn prefixes have
	// zero lifetimes.
	gone := Prefix{Prefix: netip.MustParsePrefix("2001:db8:99::/64"), Autonomous: true}
	c := it.Marshal(mac, true, []Prefix{gone})
	if binary.BigEndian.Uint16(c[6:]) != 0 {
		t.Fatal("ceasing advert keeps a router lifetime")
	}
	// prefix options follow the header (16), SLLA (8) and MTU (8).
	if p := c[32:]; binary.BigEndian.Uint32(p[4:]) != uint32(PrefixValid/time.Second) || binary.BigEndian.Uint32(p[8:]) != 0 {
		t.Fatalf("ceasing prefix lifetimes %x", p[:16])
	}
	if p := c[64:]; p[0] != 3 || binary.BigEndian.Uint32(p[4:]) != 0 || binary.BigEndian.Uint32(p[8:]) != 0 || p[16+5] != 0x99 {
		t.Fatalf("withdrawn prefix %x", p[:32])
	}

	// Defaults: medium preference, 1800 s router lifetime (3 × 600 s), router-only prefix.
	d := Interface{Prefixes: []Prefix{{Prefix: netip.MustParsePrefix("2001:db8::/80")}}}.Marshal(nil, false, nil)
	if d[5] != 0 || binary.BigEndian.Uint16(d[6:]) != 1800 || d[16] != 3 || d[18] != 80 || d[19] != 0x80 {
		t.Fatalf("defaults %x", d[:20])
	}
}

type fakeConn struct {
	mu     sync.Mutex
	sent   [][]byte
	rs     chan struct{}
	closed bool
}

func (f *fakeConn) Solicitations() <-chan struct{} { return f.rs }
func (f *fakeConn) MAC() net.HardwareAddr          { return mac }
func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}
func (f *fakeConn) Send(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, b)
	return nil
}
func (f *fakeConn) adverts() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.sent...)
}

func TestServer(t *testing.T) {
	var mu sync.Mutex
	want := []Interface{{Dev: "lan0", Interval: time.Hour, Prefixes: []Prefix{{Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Autonomous: true}}}}
	conns := map[string]*fakeConn{}
	s := New(Options{
		Interfaces: func() []Interface { mu.Lock(); defer mu.Unlock(); return want },
		Open: func(dev string) (Conn, error) {
			c := &fakeConn{rs: make(chan struct{}, 1)}
			mu.Lock()
			conns[dev] = c
			mu.Unlock()
			return c, nil
		},
		MinDelay: 300 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	s.Sync(ctx)
	c := conns["lan0"]
	waitFor("the first advert", func() bool { return len(c.adverts()) == 1 })

	// A solicitation is answered within the random delay, but not before MinDelay since the last.
	start := time.Now()
	c.rs <- struct{}{}
	waitFor("the answer", func() bool { return len(c.adverts()) == 2 })
	if el := time.Since(start); el > time.Second {
		t.Fatalf("answered after %s", el)
	}
	// Several solicitations at once give one answer.
	c.rs <- struct{}{}
	time.Sleep(20 * time.Millisecond)
	c.rs <- struct{}{}
	waitFor("the second answer", func() bool { return len(c.adverts()) == 3 })
	time.Sleep(700 * time.Millisecond)
	if n := len(c.adverts()); n != 3 {
		t.Fatalf("%d adverts after a burst of solicitations", n)
	}

	// A new prefix restarts the loop: the old one is withdrawn in the next adverts.
	mu.Lock()
	want = []Interface{{Dev: "lan0", Interval: time.Hour, Prefixes: []Prefix{{Prefix: netip.MustParsePrefix("2001:db8:2::/64"), Autonomous: true}}}}
	mu.Unlock()
	s.Sync(ctx)
	waitFor("the advert after a change", func() bool { return len(c.adverts()) == 4 })
	a := c.adverts()[3]
	if !bytes.Contains(a, netip.MustParseAddr("2001:db8:1::").AsSlice()) || !bytes.Contains(a, netip.MustParseAddr("2001:db8:2::").AsSlice()) {
		t.Fatalf("advert after a change %x", a)
	}

	// Removing the interface ceases: final adverts with router lifetime 0, socket closed.
	mu.Lock()
	want = nil
	mu.Unlock()
	s.Sync(ctx)
	ads := c.adverts()
	if len(ads) != 4+finalAdverts || binary.BigEndian.Uint16(ads[len(ads)-1][6:]) != 0 || !c.closed {
		t.Fatalf("%d adverts, closed %t", len(ads), c.closed)
	}
	if len(s.Sent()) != 0 {
		t.Fatal("loop left running")
	}
}

func TestIntervals(t *testing.T) {
	it := Interface{Interval: 4 * time.Second}
	if it.minInterval() != 3*time.Second || it.routerLifetime() != 12*time.Second {
		t.Fatal(it.minInterval(), it.routerLifetime())
	}
	it.Interval = 1800 * time.Second
	if it.minInterval() != 594*time.Second || it.routerLifetime() != 5400*time.Second {
		t.Fatal(it.minInterval(), it.routerLifetime())
	}
}
