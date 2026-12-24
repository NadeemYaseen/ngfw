package pppoesrv

import (
	"context"
	"crypto/md5" //nolint:gosec // RFC 2866
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// quotaHarness is a service whose killed pppds end, with counters and a clock the test moves.
type quotaHarness struct {
	t        *testing.T
	s        *Service
	cfg      *appconfig.Config
	now      time.Time
	dead     map[int]bool
	counters map[uint16]Counters
	notes    []string
	proc     []string
}

func newQuota(t *testing.T, mutate func(*appconfig.Config)) *quotaHarness {
	h := &quotaHarness{t: t, cfg: testConfig(), now: testNow, dead: map[int]bool{}, counters: map[uint16]Counters{}}
	mutate(h.cfg)
	dir := t.TempDir()
	h.s = New(Options{Config: func() *appconfig.Config { return h.cfg }, Secret: passwords, Dir: filepath.Join(dir, "run"), StateDir: filepath.Join(dir, "state"),
		Alive:    func(pid int) bool { return !h.dead[pid] },
		Kill:     func(pid int) error { h.dead[pid] = true; return nil },
		Now:      func() time.Time { return h.now },
		Counters: func() map[uint16]Counters { return h.counters },
		Notify:   func(l string) { h.notes = append(h.notes, l) }})
	if err := os.MkdirAll(h.s.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.setProbe()
	return h
}

func (h *quotaHarness) setProbe() {
	h.s.Probe = fakeProbe{ifindex: map[string]int{"gc-pppoes": 7}, proc: "Id       Address              Device\n" + strings.Join(h.proc, "")}
}

// dial logs user in by PAP and brings their session up as ppp<n> with PPPoE session id.
func (h *quotaHarness) dial(user, pw string, n int, id uint16) *packet {
	h.t.Helper()
	p := pap(h.s, user, pw)
	if p.code != codeAccessAccept {
		return p
	}
	mac := "02:00:00:00:00:0" + string(rune('0'+n))
	// /proc/net/pppoe prints the network-order ID as a host-order number.
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], id)
	h.proc = append(h.proc, fmt.Sprintf("%08X %s gc-pppoes\n", binary.NativeEndian.Uint16(b[:]), mac))
	h.setProbe()
	writeSession(h.t, h.s, "ppp"+string(rune('0'+n)), user, mac, addrOf(h.t, p).String(), 100+n, h.now.Unix())
	return p
}

func (h *quotaHarness) tick(d time.Duration) {
	h.now = h.now.Add(d)
	h.s.Refresh()
}

func dnsOf(p *packet) netip.Addr {
	v, ok := p.get(vendorMicrosoft, msPrimaryDNSServer)
	if !ok || len(v) != 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(v))
}

func TestQuotaMovesToSlowerProfile(t *testing.T) {
	h := newQuota(t, func(c *appconfig.Config) {
		c.Network.PPPoEServer.Profiles[0].Quota = &appconfig.PPPoEQuota{DailyMB: 2}
		c.Network.PPPoEServer.Profiles[0].OverQuotaProfile = "biz"
	})
	h.dial("alice", "Alice-1", 1, 1)
	h.tick(time.Second)
	if x := h.s.Sessions()["ppp1"]; x.Profile != "home" {
		t.Fatalf("session %+v", x)
	}
	h.counters[1] = Counters{In: 500_000, Out: 1_600_000}
	h.tick(2 * time.Second)
	x := h.s.Sessions()["ppp1"]
	if x.Profile != "biz" || x.Notice != "" || len(h.dead) != 0 {
		t.Fatalf("over quota: %+v, killed %v", x, h.dead)
	}
	if len(h.notes) != 1 || !strings.Contains(h.notes[0], `moved to profile "biz"`) {
		t.Fatalf("notifications %v", h.notes)
	}
	// The next day the user is back on their profile, in the same session.
	h.tick(24 * time.Hour)
	if x := h.s.Sessions()["ppp1"]; x.Profile != "home" || len(h.dead) != 0 {
		t.Fatalf("next day: %+v", x)
	}
	r := h.s.UsageReport()
	if len(r) == 0 || r[0].User != "alice" || r[0].DayBytes != 0 || r[0].MonthBytes != 2_100_000 || !r[0].Online {
		t.Fatalf("usage %+v", r)
	}
	// Usage is kept across a restart.
	again := New(Options{Config: func() *appconfig.Config { return h.cfg }, StateDir: h.s.StateDir, Now: func() time.Time { return h.now }})
	if u := again.usage["alice"]; u == nil || u.MonthBytes != 2_100_000 {
		t.Fatalf("loaded usage %+v", u)
	}
}

func TestQuotaNoticeMode(t *testing.T) {
	h := newQuota(t, func(c *appconfig.Config) {
		c.Network.PPPoEServer.NoticeAddress = "100.64.255.2"
		c.Network.PPPoEServer.Profiles[0].Quota = &appconfig.PPPoEQuota{MonthlyMB: 1, DailyMinutes: 600}
	})
	p := h.dial("alice", "Alice-1", 1, 1)
	if st, _ := p.get(0, attrSessionTimeout); binary.BigEndian.Uint32(st) != 600*60 {
		t.Fatalf("session timeout %x", st)
	}
	h.tick(time.Second)
	h.counters[1] = Counters{In: 400_000, Out: 700_000}
	h.tick(2 * time.Second) // usage reaches the quota
	h.tick(2 * time.Second) // and the session ends
	if !h.dead[101] || len(h.s.Sessions()) != 0 {
		t.Fatalf("over quota without a slower profile: killed %v sessions %v", h.dead, h.s.Sessions())
	}
	// The redial is in notice mode: DNS is the notice address, the session is marked.
	p = h.dial("alice", "Alice-1", 2, 2)
	if p.code != codeAccessAccept || dnsOf(p) != netip.MustParseAddr("100.64.255.2") {
		t.Fatalf("notice login: code %d dns %s", p.code, dnsOf(p))
	}
	h.tick(time.Second)
	if x := h.s.Sessions()["ppp2"]; x.Notice != NoticeQuotaMonthly {
		t.Fatalf("notice session %+v", x)
	}
	if len(h.notes) != 1 || !strings.Contains(h.notes[0], "monthly quota is used up; in notice mode") {
		t.Fatalf("notifications %v", h.notes)
	}
	// Notice traffic does not count; a new month ends the notice session for a redial.
	h.counters[2] = Counters{In: 9_000_000}
	h.tick(time.Second)
	h.now = time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	h.s.Refresh()
	if !h.dead[102] {
		t.Fatalf("new month: notice session kept; killed %v", h.dead)
	}
	h.s.Refresh()

	// The records: start and stop of both sessions, with causes.
	rs, err := h.s.Records(testNow.Add(-time.Hour), h.now.Add(time.Hour), "ALICE")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, r := range rs {
		kinds = append(kinds, r.Type+":"+r.Cause)
	}
	if strings.Join(kinds, " ") != "start: stop:quota start: stop:notice-change" {
		t.Fatalf("records %v", kinds)
	}
	if rs[1].InBytes != 400_000 || rs[1].OutBytes != 700_000 || rs[1].Seconds != 5 {
		t.Fatalf("stop record %+v", rs[1])
	}
	if csv := string(CSV(rs)); !strings.HasPrefix(csv, "type,time,session_id,user") || strings.Count(csv, "\n") != 5 {
		t.Fatalf("csv:\n%s", csv)
	}
}

func TestExpiredUserNoticeOrRefused(t *testing.T) {
	h := newQuota(t, func(c *appconfig.Config) {})
	h.now = testNow.Add(2 * time.Hour) // dave expired at 13:00
	if p := pap(h.s, "dave", "Dave-1"); p.code != codeAccessReject {
		t.Fatalf("expired without notice: code %d", p.code)
	}
	h.cfg.Network.PPPoEServer.NoticeAddress = "100.64.255.2"
	p := pap(h.s, "dave", "Dave-1")
	if p.code != codeAccessAccept || dnsOf(p) != netip.MustParseAddr("100.64.255.2") {
		t.Fatalf("expired with notice: code %d dns %s", p.code, dnsOf(p))
	}
	if _, ok := p.get(0, attrSessionTimeout); ok {
		t.Fatal("a notice session has a timeout")
	}
}

func TestDNSAnswer(t *testing.T) {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	a := dnsAnswer(q, netip.MustParseAddr("100.64.255.2"))
	if len(a) != len(q)+16 || a[0] != 0x12 || a[2] != 0x85 || a[3] != 0x00 || binary.BigEndian.Uint16(a[6:8]) != 1 ||
		netip.AddrFrom4([4]byte(a[len(a)-4:])) != netip.MustParseAddr("100.64.255.2") {
		t.Fatalf("A answer %x", a)
	}
	q[len(q)-3] = 28 // AAAA
	if a := dnsAnswer(q, netip.MustParseAddr("100.64.255.2")); binary.BigEndian.Uint16(a[6:8]) != 0 || len(a) != len(q) {
		t.Fatalf("AAAA answer %x", a)
	}
	if dnsAnswer(q[:14], netip.MustParseAddr("100.64.255.2")) != nil {
		t.Fatal("a truncated query is answered")
	}
}

func TestExternalAccounting(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	secret := []byte("acct-secret")
	got := make(chan *packet, 4)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// A copy: the parsed packet's attributes point into it, and the next read reuses buf.
			b := append([]byte(nil), buf[:n]...)
			// The request authenticator: MD5 over the packet with a zero authenticator, then the secret.
			chk := append([]byte(nil), b...)
			clear(chk[4:20])
			h := md5.New() //nolint:gosec // RFC 2866
			h.Write(chk)
			h.Write(secret)
			if string(h.Sum(nil)) != string(b[4:20]) {
				continue
			}
			p, _ := parse(b)
			got <- p
			_, _ = c.WriteToUDP((&packet{code: codeAccountingResponse}).reply(p, secret), from)
		}
	}()
	h := newQuota(t, func(cfg *appconfig.Config) {
		cfg.Network.PPPoEServer.AccountingServers = []appconfig.AccountingServer{{Address: "127.0.0.1", Port: c.LocalAddr().(*net.UDPAddr).Port, Secret: "secret://acct"}}
	})
	h.s.Secret = func(ref string) (string, error) {
		if ref == "secret://acct" {
			return string(secret), nil
		}
		return passwords(ref)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.s.SendAccounting(ctx)
	h.dial("alice", "Alice-1", 1, 1)
	h.tick(time.Second)
	h.counters[1] = Counters{In: 5 << 32, Out: 7}
	h.tick(time.Second)
	if err := h.s.Disconnect("ppp1"); err != nil {
		t.Fatal(err)
	}
	h.tick(time.Second)
	for i, want := range []uint32{1, 2} {
		select {
		case p := <-got:
			st, _ := p.get(0, attrAcctStatusType)
			if binary.BigEndian.Uint32(st) != want {
				t.Fatalf("request %d: status %x", i, st)
			}
			if want == 2 {
				gw, _ := p.get(0, attrAcctInputGigawords)
				cause, _ := p.get(0, attrAcctTerminateCause)
				if binary.BigEndian.Uint32(gw) != 5 || binary.BigEndian.Uint32(cause) != 6 {
					t.Fatalf("stop: gigawords %x cause %x", gw, cause)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d not received", i)
		}
	}
}
