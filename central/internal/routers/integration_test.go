package routers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // RADIUS
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/flows"
	"github.com/gencore/ngfw/central/internal/ingest"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chquery"
	"github.com/gencore/ngfw/pkg/chtest"
	"github.com/gencore/ngfw/pkg/ipdr"
)

// accounting is an Accounting-Request.
func accounting(secret string, status uint32, user, session, addr, nas string, at time.Time) []byte {
	var a bytes.Buffer
	attr := func(t byte, v []byte) { a.Write([]byte{t, byte(len(v) + 2)}); a.Write(v) }
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	ip := func(s string) []byte { x := netip.MustParseAddr(s).As4(); return x[:] }
	attr(40, u32(status))
	attr(1, []byte(user))
	attr(44, []byte(session))
	attr(8, ip(addr))
	attr(4, ip(nas))
	attr(31, []byte("02:00:5e:10:00:01"))
	attr(55, u32(uint32(at.Unix())))
	p := append([]byte{4, 7, 0, 0}, make([]byte, 16)...)
	p = append(p, a.Bytes()...)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	sum := md5.Sum(append(append([]byte{}, p...), secret...)) //nolint:gosec // RADIUS
	copy(p[4:], sum[:])
	return p
}

// routerOS answers API sessions with fixed rows.
func routerOS(t *testing.T, rows map[string][]string) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				say := func(words ...string) {
					var b []byte
					for _, w := range words {
						b = append(append(b, byte(len(w))), w...)
					}
					_, _ = c.Write(append(b, 0))
				}
				first := ""
				for {
					n, err := r.ReadByte()
					if err != nil {
						return
					}
					if n == 0 {
						for _, x := range rows[first] {
							say(append([]string{"!re"}, strings.Split(x, "|")...)...)
						}
						say("!done")
						first = ""
						continue
					}
					b := make([]byte, n)
					_, _ = io.ReadFull(r, b)
					if first == "" {
						first = string(b)
					}
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func TestCollectIntegration(t *testing.T) {
	base := strings.TrimRight(os.Getenv("GENCORE_CH_URL"), "/")
	if base == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	st := store.New(pgtest.Migrated(t))
	chtest.Lock(t, base)
	ctx, cancel := context.WithCancel(tenancy.Default(context.Background()))
	defer cancel()
	cfg := chmigrate.Config{URL: base}
	if err := chmigrate.Exec(ctx, cfg, "DROP DATABASE IF EXISTS gencore SYNC"); err != nil {
		t.Fatal(err)
	}
	if _, err := chmigrate.Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	gw, err := ingest.New(ingest.Config{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	api := routerOS(t, map[string][]string{
		"/ppp/active/print":               {"=name=carol|=address=100.64.2.9|=uptime=1h2m3s|=caller-id=02:00:5E:10:00:09|=session-id=0x81000001|=service=pppoe"},
		"/ipv6/dhcp-server/binding/print": {"=address=2001:db8:9::/56|=server=<pppoe-carol>|=status=bound"},
		"/ip/dhcp-server/lease/print":     {"=address=192.168.5.5|=mac-address=02:00:5E:10:00:05|=host-name=cam|=status=bound"},
	})
	ids := map[string]string{}
	add := func(name, addr string, set store.RouterSettings) {
		t.Helper()
		f, err := st.PutFlowSource(ctx, "", store.FlowSourceInput{Name: name, Addresses: []netip.Addr{netip.MustParseAddr(addr)}, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if set.NATRouter != "" {
			set.NATRouter = ids[set.NATRouter]
		}
		if err := st.SetRouterSettings(ctx, f.ID, set); err != nil {
			t.Fatal(err)
		}
		ids[name] = f.ID
	}
	add("mx1", "192.0.2.1", store.RouterSettings{Syslog: "juniper"})
	add("bng1", "192.0.2.2", store.RouterSettings{NATRouter: "mx1"}) // its users are translated by mx1
	add("radius", "192.0.2.3", store.RouterSettings{RADIUS: true, RADIUSSealed: "s3cret"})
	add("mt1", "127.0.0.1", store.RouterSettings{Syslog: "mikrotik", API: &store.RouterAPI{Port: int(api.Port()), User: "ipdr", PasswordSealed: "pw"}})
	add("asr", "192.0.2.5", store.RouterSettings{})

	q := &chquery.ClickHouse{URL: base}
	s := New(Config{SyslogAddr: "127.0.0.1:0", Store: st, Writer: gw, Query: q, Open: func(_, _, v string) (string, error) { return v, nil }})
	s.cfg.SyslogAddr = ""
	if err := s.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	t0 := time.Now().UTC()
	mx, rad := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.3")
	if s.Accounting(accounting("wrong", 1, "alice", "S1", "100.64.1.2", "192.0.2.2", t0), rad) != nil {
		t.Error("a request with another secret was answered")
	}
	if s.Accounting(accounting("s3cret", 1, "alice", "S1", "100.64.1.2", "192.0.2.2", t0), rad) == nil {
		t.Error("accounting was not answered")
	}
	if s.Accounting(accounting("s3cret", 1, "x", "S1", "100.64.1.2", "192.0.2.2", t0), mx) != nil {
		t.Error("accounting from a router not set for it was answered")
	}
	ses := "100.64.1.2/5000->198.51.100.7/443 0x0 junos-https 203.0.113.9/6000->198.51.100.7/443 0x0 source rule R N/A N/A 6 p in out 117"
	s.Syslog([]byte("<14>RT_FLOW_SESSION_CREATE: session created "+ses+"\n<14>RT_SRC_NAT_PBA_ALLOC: Subscriber 100.64.1.2 used/maximum [1/4] blocks, allocates port block [2048-2175] from 203.0.113.20 in source pool P"), mx)
	s.Syslog([]byte("RT_NAT: RT_SRC_NAT_DETERM_INTERIM: Service-set <S> with detnat source pool <D> host ip range [[100.64.1.0-100.64.1.63]] pool ip range=[[203.0.113.64-203.0.113.64]] port range=[[1024-65535],[0-0]] block size [1008] interim log cycle= [86400]"), mx)
	s.Syslog([]byte("RT_SRC_NAT_PBA_ALLOC: in a new form"), mx)
	s.Syslog([]byte("x"), netip.MustParseAddr("192.0.2.99"))
	// TCP: framed by length and by lines.
	a, b := net.Pipe()
	go s.stream(ctx, b, netip.MustParseAddr("127.0.0.1"))
	line := "<134>forward: in:<pppoe-bob> out:wan, connection-state:new,snat proto TCP (SYN), 100.64.2.2:5:x"
	good := strings.Replace(line, "100.64.2.2:5:x", "100.64.2.2:5000->198.51.100.7:443, NAT (100.64.2.2:5000->203.0.113.30:5000)->198.51.100.7:443, len 60", 1)
	_, _ = fmt.Fprintf(a, "%d %s%s\n", len(good), good, strings.ReplaceAll(good, "5000", "5001"))
	_ = a.Close()
	// NAT events of a flow message, with the destination.
	s.FlowNAT(flows.NATMessage{Source: ids["asr"], Records: 2, At: t0, Events: []flows.NATEvent{
		{Event: 4, At: t0.Add(-2 * time.Second), Proto: 17, Src: netip.MustParseAddr("10.1.1.1"), SrcPort: 53000, NATSrc: netip.MustParseAddr("203.0.113.40"), NATSrcPort: 1030, Dst: netip.MustParseAddr("198.51.100.53"), DstPort: 53},
		{Event: 16, At: t0, Src: netip.MustParseAddr("10.1.1.2"), NATSrc: netip.MustParseAddr("203.0.113.41"), PortFirst: 4096, PortLast: 4607},
	}})

	// Give it time to write, then ask as the portal does.
	e := &ipdr.Engine{Q: q}
	sc := ipdr.Scope{Names: map[string]string{}}
	for n, id := range ids {
		sc.Devices, sc.Names[id] = append(sc.Devices, id), n
	}
	ask := func(kind, addr string, port uint16) string {
		r, err := e.Lookup(ctx, sc, ipdr.Request{Kind: kind, Address: addr, Port: port, At: time.Now().UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Candidates) != 1 {
			return fmt.Sprintf("%d candidates", len(r.Candidates))
		}
		c := r.Candidates[0]
		return fmt.Sprintf("%s %s %q %s %s", c.Device, c.Inside, c.User, c.Method, c.Certainty)
	}
	want := map[string]string{
		"203.0.113.9 6000":  `mx1 100.64.1.2 "alice" nat_log exact`,
		"203.0.113.20 2100": `mx1 100.64.1.2 "alice" port_block exact`,
		"203.0.113.64 3100": `mx1 100.64.1.2 "alice" deterministic exact`,
		"203.0.113.30 5000": `mt1 100.64.2.2 "bob" nat_log near`,
		"203.0.113.30 5001": `mt1 100.64.2.2 "bob" nat_log near`,
		"203.0.113.40 1030": `asr 10.1.1.1 "" nat_log exact`,
		"203.0.113.41 4100": `asr 10.1.1.2 "" port_block exact`,
	}
	deadline := time.Now().Add(25 * time.Second)
	for k, w := range want {
		var addr string
		var port uint16
		_, _ = fmt.Sscan(k, &addr, &port)
		for got := ""; got != w; time.Sleep(300 * time.Millisecond) {
			if got = ask("public", addr, port); got != w && time.Now().After(deadline) {
				t.Errorf("%s: %s, want %s", k, got, w)
				break
			}
		}
	}
	// The API's user with the delegated prefix.
	for {
		r, err := e.Lookup(ctx, sc, ipdr.Request{Kind: "private", Address: "2001:db8:9::77", At: time.Now().UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Candidates) == 1 && r.Candidates[0].User == "carol" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("carol: %+v", r.Candidates)
		}
		time.Sleep(300 * time.Millisecond)
	}
	// The block is returned.
	s.Syslog([]byte("RT_SRC_NAT_PBA_RELEASE: Subscriber 100.64.1.2 used/maximum [0/4] blocks, releases port block [2048-2175] from 203.0.113.20 in source pool P"), mx)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var open []openBlock
	if err := q.Query(context.Background(), findBlocksSQL, map[string]string{"ids": ipdr.ArrayParam([]string{ids["mx1"]}), "publics": ipdr.ArrayParam([]string{"203.0.113.20"})}, &open); err != nil || len(open) != 0 {
		t.Errorf("open blocks: %v %v", open, err)
	}
	// What the page about routers shows.
	rs, err := st.Routers(tenancy.Default(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		x := r.Status
		switch r.Name {
		case "mx1":
			if x.Records != 4 || x.Unreadable != 1 || !strings.Contains(x.LastUnread, "new form") || x.LastNAT == nil {
				t.Errorf("mx1: %+v", x)
			}
		case "mt1":
			if x.Sessions != 1 || x.Leases != 1 || x.PollError != "" || x.PolledAt == nil || x.Records != 2 {
				t.Errorf("mt1: %+v", x)
			}
		case "bng1", "radius":
			if x.LastLogin == nil {
				t.Errorf("%s: no login seen", r.Name)
			}
		}
	}
	if u := s.Unknown(); len(u) != 2 {
		t.Errorf("unknown: %+v", u)
	}
	// A removed router's records stay searchable.
	if err := st.DeleteFlowSource(tenancy.Default(context.Background()), ids["asr"]); err != nil {
		t.Fatal(err)
	}
	names, former, err := st.IPDRSources(tenancy.Default(context.Background()))
	if err != nil || names[ids["asr"]] != "asr (removed)" || !former[ids["asr"]] {
		t.Errorf("removed: %v %v %v", names, former, err)
	}
}
