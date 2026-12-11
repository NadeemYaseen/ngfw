package macmap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type src struct {
	b   []Binding
	err error
}

func (s *src) get(context.Context) ([]Binding, error) { return slices.Clone(s.b), s.err }

func bind(mac, ip string) Binding { return Binding{MAC: mac, Addr: netip.MustParseAddr(ip)} }

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

const (
	laptop = "02:00:00:00:00:01"
	phone  = "02:00:00:00:00:02"
)

func TestFollowsDevice(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	neigh, leases := &src{}, &src{}
	tr := New(Options{Neighbors: neigh.get, Leases: leases.get, Now: func() time.Time { return now }})
	step := func(d time.Duration) { now = now.Add(d) }
	watch := []string{"02-00-00-00-00-01"} // any spelling of the MAC

	// The lease alone binds the quiet laptop.
	leases.b = []Binding{{MAC: laptop, Addr: netip.MustParseAddr("192.168.1.10"), Until: now.Add(time.Hour)}}
	if !tr.Refresh(context.Background(), watch) || !slices.Equal(tr.Lookup(laptop), addrs("192.168.1.10")) {
		t.Fatalf("lease: %v", tr.Lookup(laptop))
	}
	// On the wire with a new IPv4 address and a global IPv6 one (link-local ignored).
	neigh.b = []Binding{bind("02:00:00:00:00:01", "192.168.1.20"), bind(laptop, "2001:db8::20"), bind(laptop, "fe80::1")}
	step(2 * time.Second)
	if !tr.Refresh(context.Background(), watch) || !slices.Equal(tr.Lookup("02:00:00:00:00:01"), addrs("192.168.1.10", "192.168.1.20", "2001:db8::20")) {
		t.Fatalf("neighbors: %v", tr.Lookup(laptop))
	}
	// The phone takes the laptop's old address: it moves at once.
	neigh.b = append(neigh.b, bind(phone, "192.168.1.10"))
	step(2 * time.Second)
	if !tr.Refresh(context.Background(), watch) || !slices.Equal(tr.Lookup(laptop), addrs("192.168.1.20", "2001:db8::20")) ||
		!slices.Equal(tr.Lookup(phone), addrs("192.168.1.10")) {
		t.Fatalf("moved: laptop %v phone %v", tr.Lookup(laptop), tr.Lookup(phone))
	}
	// Nothing new: no change reported.
	step(2 * time.Second)
	if tr.Refresh(context.Background(), watch) {
		t.Fatal("change reported without one")
	}
	// The data plane restarts: its old answer stands, nothing is reported.
	neigh.err = errors.New("vpp down")
	step(5 * time.Minute)
	if tr.Refresh(context.Background(), watch) || len(tr.Lookup(laptop)) != 2 {
		t.Fatalf("vpp down: %v", tr.Lookup(laptop))
	}
	// Back, and the laptop left: its addresses stay for Keep, then go.
	neigh.err, neigh.b = nil, []Binding{bind(phone, "192.168.1.10")}
	step(time.Minute)
	if tr.Refresh(context.Background(), watch) {
		t.Fatal("addresses dropped before Keep")
	}
	step(2 * time.Minute)
	if !tr.Refresh(context.Background(), watch) || tr.Lookup(laptop) != nil {
		t.Fatalf("left: %v", tr.Lookup(laptop))
	}
}

func TestLeaseRules(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	neigh, leases := &src{}, &src{}
	tr := New(Options{Neighbors: neigh.get, Leases: leases.get, Keep: time.Second, Now: func() time.Time { return now }})
	// The wire wins over a lease: a device squatting on a leased address owns it.
	leases.b = []Binding{{MAC: laptop, Addr: netip.MustParseAddr("10.0.0.5"), Until: now.Add(time.Hour)},
		{MAC: phone, Addr: netip.MustParseAddr("10.0.0.6"), Until: now.Add(-time.Second)}}
	neigh.b = []Binding{bind(phone, "10.0.0.5")}
	tr.Refresh(context.Background(), nil)
	if tr.Lookup(laptop) != nil || !slices.Equal(tr.Lookup(phone), addrs("10.0.0.5")) {
		t.Fatalf("squat: laptop %v phone %v", tr.Lookup(laptop), tr.Lookup(phone))
	}
	// Expired leases bind nothing; bad MACs (multicast, zero) are ignored.
	neigh.b = []Binding{bind("01:00:5e:00:00:01", "10.0.0.7"), bind("00:00:00:00:00:00", "10.0.0.8")}
	now = now.Add(20 * time.Second)
	tr.Refresh(context.Background(), nil)
	if tr.Lookup(phone) != nil || tr.Lookup("01:00:5e:00:00:01") != nil {
		t.Fatalf("expired or bad: %v", tr.Lookup(phone))
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:DD:EE:FF": "aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-f0": "aa:bb:cc:dd:ee:f0", "aabb.ccdd.eeff": "aa:bb:cc:dd:ee:ff",
		"01:00:5e:00:00:01": "", "ff:ff:ff:ff:ff:ff": "", "00:00:00:00:00:00": "", "aa:bb:cc": "", "x": "",
		"00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01": "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
