package logins

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/ipdr"
)

type rig struct {
	*Tracker
	t    *testing.T
	now  time.Time
	rows []ipdr.LoginRow
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	r.Tracker = New(Options{Push: func(x ipdr.LoginRow) { r.rows = append(r.rows, x) }, Now: func() time.Time { return r.now }})
	return r
}

func (r *rig) take() []ipdr.LoginRow { v := r.rows; r.rows = nil; return v }

func (r *rig) want(n int) []ipdr.LoginRow {
	r.t.Helper()
	v := r.take()
	if len(v) != n {
		r.t.Fatalf("%d rows, want %d: %+v", len(v), n, v)
	}
	return v
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestRADIUSLogins(t *testing.T) {
	r := newRig(t)
	r.Restore(nil)
	l := Login{Session: "a1", User: "alice", MAC: "0200.0000.0001", Addr: ip("100.64.0.1"), Start: r.now}
	r.Confirm("d", "radius", "n", l, r.now)
	if v := r.want(1); v[0].StopTS != ipdr.Open || v[0].MAC != "02:00:00:00:00:01" || v[0].StartExact != 1 {
		t.Fatalf("%+v", v)
	}
	// An interim with only counters is not written before the refresh time; a new prefix is.
	l.Start = time.Time{}
	l.In = 10
	r.now = r.now.Add(time.Minute)
	r.Confirm("d", "radius", "n", l, r.now)
	r.want(0)
	l.PD6 = "2001:db8:1::/56"
	r.Confirm("d", "radius", "n", l, r.now)
	if v := r.want(1); v[0].PD6 == "" || v[0].BytesIn != 10 || v[0].StartTS != "2027-01-01 00:00:00.000" {
		t.Fatalf("%+v", v)
	}
	if u := r.UserAt("d", ip("100.64.0.1"), r.now); u != "alice" {
		t.Errorf("user %q", u)
	}
	if u := r.UserAt("d", ip("100.64.0.1"), r.now.Add(-time.Hour)); u != "" {
		t.Errorf("user before the login %q", u)
	}
	// Another user at the address: alice's stop was lost.
	r.now = r.now.Add(time.Minute)
	r.Confirm("d", "radius", "n", Login{Session: "b1", User: "bob", Addr: ip("100.64.0.1"), Start: r.now}, r.now)
	if v := r.want(2); v[0].User != "alice" || v[0].StopTS != "2027-01-01 00:02:00.000" || v[0].StopCause != "address reused" || v[1].User != "bob" {
		t.Fatalf("%+v", v)
	}
	r.End("d", "radius", "n", Login{Session: "b1", User: "bob", Addr: ip("100.64.0.1"), Out: 7}, r.now.Add(time.Minute), "User-Request")
	if v := r.want(1); v[0].StopTS != "2027-01-01 00:03:00.000" || v[0].BytesOut != 7 || v[0].StopCause != "User-Request" {
		t.Fatalf("%+v", v)
	}
	// A stop without a start still tells the whole login.
	r.End("d", "radius", "n", Login{Session: "c1", User: "carol", Addr: ip("100.64.0.3"), Start: r.now.Add(-time.Hour)}, r.now, "")
	if v := r.want(1); v[0].StartTS != "2026-12-31 23:02:00.000" || v[0].StartExact != 0 {
		t.Fatalf("%+v", v)
	}
	// A session id used again by a router that restarted.
	r.Confirm("d", "radius", "n", Login{Session: "1", User: "dan", Addr: ip("100.64.0.4"), Start: r.now}, r.now)
	r.Confirm("d", "radius", "n", Login{Session: "1", User: "eve", Addr: ip("100.64.0.5"), Start: r.now}, r.now)
	if v := r.want(3); v[1].User != "dan" || v[1].StopTS == ipdr.Open || v[2].User != "eve" {
		t.Fatalf("%+v", v)
	}
	r.EndAll("d", "radius", "n", r.now, "NAS restarted")
	r.want(1)
	if n, _ := r.Open(); n != 0 {
		t.Errorf("%d open", n)
	}
	r.Confirm("d", "radius", "n", Login{User: "x"}, r.now) // no address
	r.want(0)
}

func TestSnapshots(t *testing.T) {
	r := newRig(t)
	r.Restore(nil)
	a, b := Login{User: "alice", Addr: ip("10.0.0.1")}, Login{MAC: "02:00:00:00:00:02", Addr: ip("10.0.0.2"), Hostname: "tv"}
	r.Sync("d", "openvpn", "", []Login{a}, r.now)
	if v := r.want(1); v[0].StartExact != 0 { // it may have begun long ago
		t.Fatalf("%+v", v)
	}
	r.now = r.now.Add(10 * time.Second)
	r.Sync("d", "openvpn", "", []Login{a, b}, r.now)
	if v := r.want(1); v[0].StartExact != 1 || v[0].User != "" || v[0].Hostname != "tv" {
		t.Fatalf("%+v", v)
	}
	r.Sync("d", "dhcp", "", nil, r.now) // another source's list does not end them
	r.now = r.now.Add(10 * time.Second)
	r.Sync("d", "openvpn", "", []Login{b}, r.now)
	if v := r.want(1); v[0].User != "alice" || v[0].StopTS != "2027-01-01 00:00:20.000" {
		t.Fatalf("%+v", v)
	}
	r.now = r.now.Add(6 * time.Minute)
	r.Sync("d", "openvpn", "", []Login{b}, r.now)
	if v := r.want(1); v[0].LastSeen != "2027-01-01 00:06:20.000" || v[0].StopTS != ipdr.Open {
		t.Fatalf("%+v", v)
	}
	// Long after the last report.
	r.now = r.now.Add(36 * 24 * time.Hour)
	r.Maintain()
	if v := r.want(1); v[0].StopTS != "2027-01-01 00:06:20.000" {
		t.Fatalf("%+v", v)
	}
}

func TestRestart(t *testing.T) {
	r := newRig(t)
	before := r.now.Add(-time.Hour)
	row := func(id, user, addr string) OpenRow {
		return OpenRow{DeviceID: "d", LoginID: id, User: user, Addr: "::ffff:" + addr, Source: "pppoe", Start: before.UnixMilli(), Seen: r.now.Add(-5 * time.Minute).UnixMilli(), StartExact: 1}
	}
	// The source reports before the database answers.
	r.Sync("d", "pppoe", "", []Login{{Session: "s1", User: "alice", Addr: ip("10.0.0.1")}, {Session: "s3", User: "carol", Addr: ip("10.0.0.3")}}, r.now)
	r.want(0)
	r.Restore([]OpenRow{row("s1", "alice", "10.0.0.1"), row("s2", "bob", "10.0.0.2"), row("s3", "dave", "10.0.0.9")})
	v := r.want(3)
	got := map[string]ipdr.LoginRow{}
	for _, x := range v {
		got[x.User] = x
	}
	if got["alice"].StartTS != "2026-12-31 23:00:00.000" || got["alice"].StartExact != 1 {
		t.Errorf("alice's login did not go on: %+v", got["alice"])
	}
	if got["dave"].StopTS != "2026-12-31 23:55:00.000" || got["carol"].StopTS != ipdr.Open {
		t.Errorf("%+v", got)
	}
	// bob left while the agent was down: his login ends when he was last seen.
	r.now = r.now.Add(10 * time.Second)
	r.Sync("d", "pppoe", "", []Login{{Session: "s1", User: "alice", Addr: ip("10.0.0.1")}, {Session: "s3", User: "carol", Addr: ip("10.0.0.3")}}, r.now)
	if v := r.want(1); v[0].User != "bob" || v[0].StopTS != "2026-12-31 23:55:00.000" {
		t.Errorf("%+v", v)
	}
}

func TestLimit(t *testing.T) {
	r := newRig(t)
	r.o.Max = 1
	r.Restore(nil)
	r.Confirm("d", "radius", "", Login{User: "a", Addr: ip("10.0.0.1")}, r.now)
	r.Confirm("d", "radius", "", Login{User: "b", Addr: ip("10.0.0.2")}, r.now)
	if n, refused := r.Open(); n != 1 || refused != 1 {
		t.Errorf("%d open, %d refused", n, refused)
	}
}
