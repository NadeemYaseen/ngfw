package radius

import (
	"bytes"
	"crypto/md5" //nolint:gosec // RFC 2866
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

const (
	codeAccountingRequest  = 4
	codeAccountingResponse = 5

	attrUserName        = 1
	attrFramedIPAddress = 8
	attrFilterID        = 11
	attrClass           = 25
	attrAcctStatusType  = 40
	attrAcctSessionID   = 44

	statusStart   = 1
	statusStop    = 2
	statusInterim = 3
	statusOn      = 7
)

// request builds an Accounting-Request as a RADIUS client does (RFC 2866 §3).
func request(t *testing.T, id byte, secret string, attrs ...[]byte) []byte {
	t.Helper()
	body := bytes.Join(attrs, nil)
	pkt := make([]byte, 20, 20+len(body))
	pkt[0], pkt[1] = codeAccountingRequest, id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(20+len(body)))
	pkt = append(pkt, body...)
	h := md5.New() //nolint:gosec
	h.Write(pkt[:4])
	h.Write(make([]byte, 16))
	h.Write(body)
	h.Write([]byte(secret))
	copy(pkt[4:20], h.Sum(nil))
	return pkt
}

func attr(typ byte, v []byte) []byte { return append([]byte{typ, byte(2 + len(v))}, v...) }
func str(typ byte, s string) []byte  { return attr(typ, []byte(s)) }
func u32(typ byte, n uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, n)
	return attr(typ, b)
}
func ip4(typ byte, a string) []byte { x := netip.MustParseAddr(a).As4(); return attr(typ, x[:]) }

func TestAccounting(t *testing.T) {
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	tab := NewTable(time.Hour, func() time.Time { return now })
	clients := []Client{{Prefix: netip.MustParsePrefix("10.1.0.0/24"), Secret: []byte("s3cret")}}
	wlc := netip.MustParseAddr("10.1.0.5")

	start := request(t, 7, "s3cret", u32(attrAcctStatusType, statusStart), str(attrUserName, "alice"),
		ip4(attrFramedIPAddress, "10.1.0.101"), str(attrClass, "staff"), str(attrFilterID, "finance"), str(attrAcctSessionID, "a1"))
	resp, err := tab.Handle(start, wlc, clients)
	if err != nil {
		t.Fatal(err)
	}
	// The response authenticator is what the client checks (RFC 2866 §3).
	h := md5.New() //nolint:gosec
	h.Write([]byte{codeAccountingResponse, 7, 0, 20})
	h.Write(start[4:20])
	h.Write([]byte("s3cret"))
	if resp[0] != codeAccountingResponse || resp[1] != 7 || !bytes.Equal(resp[4:20], h.Sum(nil)) {
		t.Fatalf("response %x", resp)
	}
	v1 := tab.Version()
	ls := tab.Logins()
	if len(ls) != 1 || ls[0].User != "alice" || ls[0].Source != "10.1.0.5" || len(ls[0].Groups) != 2 || ls[0].Groups[0] != "finance" {
		t.Fatalf("logins %+v", ls)
	}
	for _, names := range [][]string{{"alice"}, {"ALICE"}, {"staff"}, {"Finance", "nobody"}} {
		if got := tab.Addresses(names); len(got) != 1 || got[0].String() != "10.1.0.101" {
			t.Errorf("Addresses(%v) = %v", names, got)
		}
	}
	if len(tab.Addresses([]string{"bob", "guests"})) != 0 {
		t.Error("unrelated names matched")
	}
	// An interim update renews without a change of version.
	now = now.Add(50 * time.Minute)
	interim := request(t, 8, "s3cret", u32(attrAcctStatusType, statusInterim), str(attrUserName, "alice"),
		ip4(attrFramedIPAddress, "10.1.0.101"), str(attrClass, "staff"), str(attrFilterID, "finance"))
	if _, err := tab.Handle(interim, wlc, clients); err != nil || tab.Version() != v1 {
		t.Fatalf("interim: %v, version %d -> %d", err, v1, tab.Version())
	}
	now = now.Add(50 * time.Minute) // 100 min after start, 50 after the interim: still logged in
	if len(tab.Logins()) != 1 {
		t.Fatal("expired although renewed")
	}
	// Wrong secret, unknown client, malformed: dropped, table unchanged.
	if _, err := tab.Handle(request(t, 9, "wrong", u32(attrAcctStatusType, statusStop), ip4(attrFramedIPAddress, "10.1.0.101")), wlc, clients); !errors.Is(err, ErrAuthenticator) {
		t.Fatalf("wrong secret: %v", err)
	}
	if _, err := tab.Handle(start, netip.MustParseAddr("192.0.2.9"), clients); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("unknown client: %v", err)
	}
	bad := append([]byte(nil), start...)
	bad[21] = 200 // attribute length beyond the packet
	if _, err := tab.Handle(bad, wlc, clients); err == nil {
		t.Fatal("malformed accepted")
	}
	if len(tab.Logins()) != 1 {
		t.Fatal("a rejected request changed the table")
	}
	// Stop removes the login.
	stop := request(t, 10, "s3cret", u32(attrAcctStatusType, statusStop), str(attrUserName, "alice"), ip4(attrFramedIPAddress, "10.1.0.101"))
	if _, err := tab.Handle(stop, wlc, clients); err != nil || len(tab.Logins()) != 0 || tab.Version() == v1 {
		t.Fatalf("stop: %v %+v", err, tab.Logins())
	}
	// Accounting-On from a restarted controller clears its logins; expiry clears the rest.
	_, _ = tab.Handle(start, wlc, clients)
	if _, err := tab.Handle(request(t, 11, "s3cret", u32(attrAcctStatusType, statusOn)), wlc, clients); err != nil || len(tab.Logins()) != 0 {
		t.Fatalf("accounting-on: %v %+v", err, tab.Logins())
	}
	_, _ = tab.Handle(start, wlc, clients)
	now = now.Add(61 * time.Minute)
	if len(tab.Logins()) != 0 {
		t.Fatal("login without renewal did not expire")
	}
}

func TestUserAt(t *testing.T) {
	now := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	tab := NewTable(time.Hour, func() time.Time { return now })
	ip := netip.MustParseAddr("10.20.0.5")
	tab.set(Login{IP: ip, User: "alice", Source: "wlc", Since: now, Expires: now.Add(time.Hour)})
	if u := tab.UserAt(ip, now.Add(-30*time.Second)); u != "alice" {
		t.Fatalf("flow just before the Start: %q", u)
	}
	if u := tab.UserAt(ip, now.Add(-10*time.Minute)); u != "" {
		t.Fatalf("flow long before the login: %q", u)
	}
	// Logout, then bob takes the address.
	now = now.Add(20 * time.Minute)
	tab.remove(ip, "alice")
	loggedOut := now
	now = now.Add(time.Minute)
	tab.set(Login{IP: ip, User: "bob", Source: "wlc", Since: now, Expires: now.Add(time.Hour)})
	now = now.Add(time.Minute)
	if u := tab.UserAt(ip, loggedOut.Add(-5*time.Minute)); u != "alice" {
		t.Fatalf("flow of alice's time collected after the logout: %q", u)
	}
	if u := tab.UserAt(ip, now); u != "bob" {
		t.Fatalf("current flow: %q", u)
	}
	// Forgotten after EndedMemory.
	now = loggedOut.Add(EndedMemory + time.Minute)
	if u := tab.UserAt(ip, loggedOut.Add(-5*time.Minute)); u != "" {
		t.Fatalf("ended login remembered too long: %q", u)
	}
	if u := tab.UserAt(netip.MustParseAddr("::ffff:10.20.0.5"), now); u != "bob" {
		t.Fatalf("mapped address: %q", u)
	}
}

// FuzzHandle feeds Accounting-Requests from a known client. The harness signs each input with
// the client's secret, so the attribute parser and the table see it, as from a client that holds
// the secret (SEC-08: the listener faces the data networks).
func FuzzHandle(f *testing.F) {
	f.Add([]byte{40, 6, 0, 0, 0, 1, 1, 7, 'a', 'l', 'i', 'c', 'e', 8, 6, 10, 1, 0, 101})
	f.Add([]byte{40, 6, 0, 0, 0, 2, 8, 6, 10, 1, 0, 101})
	f.Add([]byte{40, 6, 0, 0, 0, 7})
	f.Add([]byte{1, 1})
	f.Add([]byte{1, 255, 'x'})
	clients := []Client{{Prefix: netip.MustParsePrefix("10.1.0.0/24"), Secret: []byte("s3cret")}}
	src := netip.MustParseAddr("10.1.0.5")
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 4000 {
			return
		}
		tab := NewTable(time.Hour, nil)
		pkt := make([]byte, 20, 20+len(body))
		pkt[0], pkt[1] = codeAccountingRequest, 1
		binary.BigEndian.PutUint16(pkt[2:4], uint16(20+len(body)))
		pkt = append(pkt, body...)
		h := md5.New() //nolint:gosec
		h.Write(pkt[:4])
		h.Write(make([]byte, 16))
		h.Write(body)
		h.Write([]byte("s3cret"))
		copy(pkt[4:20], h.Sum(nil))
		resp, err := tab.Handle(pkt, src, clients)
		if err == nil && (len(resp) != 20 || resp[0] != codeAccountingResponse) {
			t.Fatalf("response %x", resp)
		}
		for _, l := range tab.Logins() {
			if l.User == "" || !l.IP.IsValid() || strings.ContainsFunc(l.User, unicode.IsControl) {
				t.Fatalf("login %+v", l)
			}
		}
		// The same bytes, unsigned or truncated, are never accepted.
		if _, err := tab.Handle(append([]byte{codeAccountingRequest, 1, 0, 20}, make([]byte, 16)...), src, clients); err == nil && len(body) > 0 {
			t.Fatal("unsigned request accepted")
		}
	})
}

// TestTableBounded: Starts beyond MaxLogins are answered but not recorded; ended logins of
// addresses that do not return are forgotten.
func TestTableBounded(t *testing.T) {
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	tab := NewTable(time.Hour, func() time.Time { return now })
	for i := range MaxLogins + 10 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		tab.set(Login{IP: ip, User: "u", Expires: now.Add(time.Hour)})
	}
	if n := len(tab.Logins()); n != MaxLogins || tab.Refused() != 10 {
		t.Fatalf("%d logins, %d refused", n, tab.Refused())
	}
	now = now.Add(time.Hour) // all expire
	if n := len(tab.Logins()); n != 0 {
		t.Fatalf("%d logins after expiry", n)
	}
	now = now.Add(EndedMemory)
	tab.Logins()
	tab.mu.Lock()
	n := len(tab.ended)
	tab.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d ended lists kept", n)
	}
}

func TestSyncSource(t *testing.T) {
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	tab := NewTable(time.Hour, func() time.Time { return now })
	a, b := netip.MustParseAddr("10.97.0.2"), netip.MustParseAddr("10.97.0.3")
	wlc := netip.MustParseAddr("10.20.0.5")
	tab.set(Login{IP: wlc, User: "carol", Source: "wlc", Since: now, Expires: now.Add(time.Hour)})
	tab.SyncSource("ipsec", map[netip.Addr]string{a: "alice\x1b[31m", b: "bob"})
	if tab.UserAt(a, now) != "alice[31m" || tab.UserAt(b, now) != "bob" {
		t.Fatalf("logins: %+v", tab.Logins())
	}
	// Later: bob is gone, alice stays (renewed past the first timeout); other sources untouched.
	now = now.Add(50 * time.Minute)
	tab.SyncSource("ipsec", map[netip.Addr]string{a: "alice\x1b[31m"})
	if u := tab.UserAt(b, now.Add(-5*time.Minute)); u != "bob" {
		t.Fatalf("bob's login is not remembered for its time: %q", u)
	}
	now = now.Add(20 * time.Minute)
	if tab.UserAt(a, now) != "alice[31m" || tab.UserAt(wlc, now.Add(-30*time.Minute)) != "carol" {
		t.Fatalf("after sync: %+v", tab.Logins())
	}
	if u := tab.UserAt(b, now); u != "" {
		t.Fatalf("bob still logged in: %q", u)
	}
}

// Logins of the agent's own sources carry the user's directory groups (ADR-0091).
func TestSyncSourceDirectoryGroups(t *testing.T) {
	tab := NewTable(time.Hour, nil)
	tab.SetDirectory(func(user string) []string {
		if user == "alice" {
			return []string{"staff"}
		}
		return nil
	})
	a, b := netip.MustParseAddr("10.97.0.2"), netip.MustParseAddr("10.97.0.3")
	tab.SyncSource("ipsec", map[netip.Addr]string{a: "alice", b: "bob"})
	for _, l := range tab.Logins() {
		if (l.User == "alice") != (len(l.Groups) == 1 && l.Groups[0] == "staff") {
			t.Fatalf("login %+v", l)
		}
	}
}

// A login has its own groups and the directory's; groups the directory learns later reach the
// logins through Regroup (ADR-0152).
func TestRegroup(t *testing.T) {
	tab := NewTable(time.Hour, nil)
	var mu sync.Mutex
	dir := map[string][]string{}
	tab.SetDirectory(func(user string) []string { mu.Lock(); defer mu.Unlock(); return dir[strings.ToLower(user)] })
	a, b := netip.MustParseAddr("10.97.0.2"), netip.MustParseAddr("10.97.0.3")
	tab.set(Login{IP: a, User: "Alice", Groups: []string{"wifi"}, Source: "10.1.0.5", Expires: time.Now().Add(time.Hour)})
	tab.SyncSource("ipsec", map[netip.Addr]string{b: "bob"})
	v := tab.Version()
	tab.Regroup()
	if tab.Version() != v {
		t.Fatal("nothing changed, yet the version moved")
	}
	mu.Lock()
	dir["alice"], dir["bob"] = []string{"Finance", "WIFI"}, []string{"staff"}
	mu.Unlock()
	tab.Regroup()
	got := map[string][]string{}
	for _, l := range tab.Logins() {
		got[l.User] = l.Groups
	}
	if !slices.Equal(got["Alice"], []string{"Finance", "wifi"}) || !slices.Equal(got["bob"], []string{"staff"}) || tab.Version() == v {
		t.Fatalf("after regroup: %v", got)
	}
	if addrs := tab.Addresses([]string{"finance"}); len(addrs) != 1 || addrs[0] != a {
		t.Fatalf("group finance: %v", addrs)
	}
	if u := tab.Users(); !slices.Equal(u, []string{"Alice", "bob"}) {
		t.Fatalf("users: %v", u)
	}
}
