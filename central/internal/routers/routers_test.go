package routers

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/natsyslog"
)

func TestFrame(t *testing.T) {
	long := strings.Repeat("y", maxLine+500)
	b := bufio.NewReaderSize(strings.NewReader("5 <1>ab12 monkeys\n7 <1>a\nbc<2>plain\r\n"+long+"\nlast"), 4096)
	for _, want := range []string{"<1>ab", "12 monkeys", "<1>a\nbc", "<2>plain", long[:maxLine], "last"} {
		if got, _ := frame(b); got != want {
			t.Fatalf("%.40q, want %.40q", got, want)
		}
	}
	if _, err := frame(b); err == nil {
		t.Error("no end")
	}
}

func TestBlocks(t *testing.T) {
	var rows []ipdr.BlockRow
	var db []openBlock
	b := &blocks{open: map[blockKey]*block{}, push: func(r ipdr.BlockRow) { rows = append(rows, r) },
		find: func(context.Context, []string, []string) ([]openBlock, error) {
			if db == nil {
				return nil, errors.New("down")
			}
			return db, nil
		}}
	t0 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	ev := func(k natsyslog.Kind, inside string, sec int) {
		b.event("r", natsyslog.Event{Kind: k, Inside: netip.MustParseAddr(inside), Public: netip.MustParseAddr("203.0.113.9"), First: 1024, Last: 1151}, "", t0.Add(time.Duration(sec)*time.Second))
	}
	expect := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, r := range rows {
			got = append(got, strings.TrimPrefix(r.Inside, "::ffff:")+" "+r.StartTS[11:19]+" "+r.StopTS[11:19])
		}
		if strings.Join(got, "; ") != strings.Join(want, "; ") {
			t.Errorf("%s:\n got %v\nwant %v", what, got, want)
		}
		rows = nil
	}
	ev(natsyslog.BlockStart, "100.64.0.1", 0)
	ev(natsyslog.BlockLasts, "100.64.0.1", 10)
	ev(natsyslog.BlockEnd, "100.64.0.1", 20)
	expect("normal", "100.64.0.1 10:00:00 00:00:00", "100.64.0.1 10:00:00 10:00:20")
	ev(natsyslog.BlockStart, "100.64.0.1", 30)
	ev(natsyslog.BlockStart, "100.64.0.2", 40)
	expect("the end was lost", "100.64.0.1 10:00:30 00:00:00", "100.64.0.1 10:00:30 10:00:40", "100.64.0.2 10:00:40 00:00:00")
	ev(natsyslog.BlockEnd, "100.64.0.2", 50)
	rows = nil
	ev(natsyslog.BlockEnd, "100.64.0.3", 60)
	ev(natsyslog.BlockStart, "100.64.0.3", 61)
	expect("the end came first", "100.64.0.3 10:01:01 10:01:01")
	// Another replica saw the start.
	ev(natsyslog.BlockEnd, "100.64.0.4", 70)
	if err := b.settle(context.Background(), t0.Add(90*time.Second)); err == nil {
		t.Error("no error while the database is down")
	}
	db = []openBlock{{DeviceID: "r", Inside: "::ffff:100.64.0.4", Public: "::ffff:203.0.113.9", First: 1024, Last: 1151, Start: t0.Add(65 * time.Second).UnixMilli()}}
	if err := b.settle(context.Background(), t0.Add(100*time.Second)); err != nil {
		t.Error(err)
	}
	expect("another replica", "100.64.0.4 10:01:05 10:01:10")
}

func TestMappings(t *testing.T) {
	var rows []ipdr.MappingRow
	m := &mappings{open: map[[2]string][]ipdr.Mapping{}, push: func(r ipdr.MappingRow) { rows = append(rows, r) }}
	t0 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	e := func(first, last string, size uint16) natsyslog.MapEvent {
		pub, _ := ipdr.ParseRanges("203.0.113.0-203.0.113.9")
		return natsyslog.MapEvent{Pool: "P", HostFirst: netip.MustParseAddr(first), HostLast: netip.MustParseAddr(last), Public: pub, PortFirst: 1024, PortLast: 65535, BlockSize: size}
	}
	m.event("r", e("100.64.0.0", "100.64.0.255", 1008), t0)
	m.event("r", e("100.64.1.0", "100.64.1.255", 1008), t0)                   // another part of the pool
	m.event("r", e("100.64.0.0", "100.64.0.255", 1008), t0.Add(24*time.Hour)) // confirmed
	m.event("r", e("100.64.0.0", "100.64.0.255", 504), t0.Add(48*time.Hour))  // changed
	if len(rows) != 5 || rows[2].StartTS != rows[0].StartTS || rows[2].StopTS != ipdr.Open || rows[3].StopTS != "2027-01-03 10:00:00.000" || rows[4].BlockSize != 504 || len(m.open[[2]string{"r", "P"}]) != 2 {
		t.Errorf("%+v", rows)
	}
}

type failing struct {
	fail bool
	n    int
}

func (f *failing) Insert(_ context.Context, _ string, rows []byte) error {
	if f.fail {
		return errors.New("down")
	}
	f.n += strings.Count(string(rows), "\n")
	return nil
}

func TestBufferKeeps(t *testing.T) {
	w := &failing{fail: true}
	b := newBuffer(w, discard())
	for range 25000 {
		b.push("nat_events", natRow{})
	}
	if b.flush(context.Background()) {
		t.Error("a failure was not noticed")
	}
	w.fail = false
	if !b.flush(context.Background()) || w.n != 25000 {
		t.Errorf("%d rows arrived", w.n)
	}
}

func TestSnippets(t *testing.T) {
	to := Target{Address: netip.MustParseAddr("192.0.2.10"), Syslog: 5514, NetFlow: 2055, RADIUS: 1813}
	all := ""
	for _, maker := range []string{"mikrotik", "juniper", ""} {
		for _, s := range Snippets(`r1"; /system reset`, "192.0.2.1", maker, `x" group=full`, true, true, true, to) {
			all += s.Text
		}
	}
	for _, bad := range []string{"reset", "group=full", "<nil>", "%!"} {
		if strings.Contains(all, bad) {
			t.Errorf("%q is in the configuration", bad)
		}
	}
	for _, want := range []string{"remote=192.0.2.10 remote-port=5514", "host port 5514", "port=2055", "port = 1813", PasswordPlaceholder, SecretPlaceholder} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if got := Snippets("r", "192.0.2.1", "mikrotik", "", false, false, false, Target{Address: to.Address}); len(got) != 0 {
		t.Errorf("nothing is received, yet: %v", got)
	}
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestDrops(t *testing.T) {
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadBuffer(1)
	read, err := udpDrops(c)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := read(); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	to, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.LocalAddr().(*net.UDPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = to.Close() }()
	for range 200 {
		_, _ = to.Write(make([]byte, 1000))
	}
	if n, err := read(); n == 0 || err != nil {
		t.Errorf("%d drops, %v", n, err)
	}

	var count uint64
	t0 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	d := &dropWatch{read: func() (uint64, error) { return count, nil }, at: t0}
	at := func(sec int, n uint64) uint64 {
		count = n
		from, to, lost := d.check(t0.Add(time.Duration(sec) * time.Second))
		if lost > 0 && (!from.Equal(t0.Add(15*time.Second)) || !to.Equal(t0.Add(60*time.Second))) {
			t.Errorf("%s to %s", from, to)
		}
		return lost
	}
	if a, b, c, e, f := at(15, 0), at(30, 5), at(45, 9), at(60, 9), at(75, 9); a+b+c != 0 || e != 9 || f != 0 {
		t.Error(a, b, c, e, f)
	}
}
