package openvpn

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// fakeServer is OpenVPN's side of the management socket.
type fakeServer struct {
	t      *testing.T
	conn   net.Conn
	mu     sync.Mutex
	got    []string
	status atomic.Value // string: the status 3 answer
	cmds   chan string
}

func newFake(t *testing.T) (*fakeServer, net.Conn) {
	a, b := net.Pipe()
	f := &fakeServer{t: t, conn: a, cmds: make(chan string, 64)}
	f.status.Store("TITLE\tOpenVPN 2.6.14\nEND\n")
	go func() {
		_, _ = a.Write([]byte(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n"))
		sc := bufio.NewScanner(a)
		for sc.Scan() {
			cmd := sc.Text()
			f.mu.Lock()
			f.got = append(f.got, cmd)
			f.mu.Unlock()
			if cmd == "status 3" {
				_, _ = a.Write([]byte(f.status.Load().(string)))
			} else {
				_, _ = a.Write([]byte("SUCCESS: done\r\n"))
				f.cmds <- cmd
			}
		}
	}()
	return f, b
}

// send writes one notification in one write, as OpenVPN does: written line by line, the
// status answer the server goroutine writes could land inside it.
func (f *fakeServer) send(lines ...string) {
	if _, err := f.conn.Write([]byte(strings.Join(lines, "\r\n") + "\r\n")); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeServer) next() string {
	select {
	case c := <-f.cmds:
		return c
	case <-time.After(5 * time.Second):
		f.t.Fatal("no command from the agent")
		return ""
	}
}

func testConfig() *appconfig.Config {
	c := &appconfig.Config{}
	c.System.Hostname = "fw1"
	c.Identity = &appconfig.Identity{
		Groups: []appconfig.NetworkGroup{{Name: "staff"}},
		Users: []appconfig.NetworkUser{
			{Name: "alice", Password: "secret://alice", Groups: []string{"staff"}},
			{Name: "bob", Password: "secret://bob", Groups: []string{"staff"}, Services: []string{appconfig.ServicePPPoE}},
		},
	}
	c.VPN.OpenVPN = &appconfig.OpenVPNServer{Interface: "ovpn0", ServerName: "vpn.example.com", Pool: "10.8.0.0/24", DirectoryGroups: []string{"staff"}}
	return c
}

func TestService(t *testing.T) {
	var cfg atomic.Pointer[appconfig.Config]
	cfg.Store(testConfig())
	secrets := map[string]string{"secret://alice": "wonderland", "secret://bob": "builder"}
	f, client := newFake(t)
	var audits []string
	var amu sync.Mutex
	published := make(chan []Client, 16)
	s := NewService(Options{
		Config: func() *appconfig.Config { return cfg.Load() },
		Check:  &authn.Checker{Secret: func(ref string) (string, error) { return secrets[ref], nil }},
		Audit: func(action, user, from string, ok bool, detail string) {
			amu.Lock()
			audits = append(audits, action+" "+user+" "+from+" "+map[bool]string{true: "ok", false: "fail"}[ok])
			amu.Unlock()
		},
		OnClients: func(c []Client) { published <- c },
		Dial:      func(context.Context, string) (*Mgmt, error) { return newMgmt(client), nil },
		Poll:      time.Hour,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	connect := func(cid, kid int, user, pw, state string) {
		f.send(">CLIENT:CONNECT,"+itoa(cid)+","+itoa(kid), ">CLIENT:ENV,username="+user, ">CLIENT:ENV,password="+pw,
			">CLIENT:ENV,untrusted_ip=198.51.100.7", ">CLIENT:ENV,session_state="+state, ">CLIENT:ENV,END")
	}
	// The right password: admitted.
	connect(0, 1, "alice", "wonderland", "Initial")
	if c := f.next(); c != "client-auth-nt 0 1" {
		t.Fatalf("alice: %q", c)
	}
	// A wrong one, and a user without the vpn service: refused.
	connect(1, 1, "alice", "guess", "Initial")
	if c := f.next(); !strings.HasPrefix(c, "client-deny 1 1 ") {
		t.Fatalf("wrong password: %q", c)
	}
	connect(2, 1, "bob", "builder", "Initial")
	if c := f.next(); !strings.HasPrefix(c, "client-deny 2 1 ") {
		t.Fatalf("bob (pppoe only): %q", c)
	}
	// A renegotiation with a valid token: still admitted, no password needed.
	f.send(">CLIENT:REAUTH,0,2", ">CLIENT:ENV,username=alice", ">CLIENT:ENV,session_state=Authenticated", ">CLIENT:ENV,END")
	if c := f.next(); c != "client-auth-nt 0 2" {
		t.Fatalf("reauth: %q", c)
	}
	// The status: alice is connected at 10.8.0.2.
	f.status.Store("TITLE\tOpenVPN 2.6.14\nHEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\n" +
		"CLIENT_LIST\talice\t198.51.100.7:51000\t10.8.0.2\t\t100\t200\t2026-12-24 10:00:00\t1798106400\talice\t0\t0\tAES-256-GCM\nEND\n")
	f.send(">CLIENT:ESTABLISHED,0", ">CLIENT:ENV,username=alice", ">CLIENT:ENV,END")
	var got []Client
	for deadline := time.After(5 * time.Second); len(got) == 0; {
		select {
		case got = <-published:
		case <-deadline:
			t.Fatal("no clients published")
		}
	}
	if got[0].User != "alice" || got[0].Virtual != netip.MustParseAddr("10.8.0.2") || got[0].Real.Port() != 51000 || got[0].CID != 0 || got[0].Cipher != "AES-256-GCM" {
		t.Fatalf("clients %+v", got)
	}
	// alice is disabled: the next status read disconnects her, and a renegotiation is refused.
	c := testConfig()
	c.Identity.Users[0].Disabled = true
	cfg.Store(c)
	s.poke()
	if cmd := f.next(); cmd != "client-kill 0" {
		t.Fatalf("disabled user: %q", cmd)
	}
	f.send(">CLIENT:REAUTH,0,3", ">CLIENT:ENV,username=alice", ">CLIENT:ENV,session_state=Authenticated", ">CLIENT:ENV,END")
	// The fake server still lists alice, so a status read in between kills her again (right:
	// she is disabled and still connected); the deny must follow.
	cmd := f.next()
	for i := 0; cmd == "client-kill 0" && i < 5; i++ {
		cmd = f.next()
	}
	if !strings.HasPrefix(cmd, "client-deny 0 3 ") {
		t.Fatalf("reauth of a disabled user: %q", cmd)
	}
	// Failures are limited per address.
	cfg.Store(testConfig())
	for i := 0; i < authn.FailuresPerAddress; i++ {
		connect(10+i, 1, "carol"+itoa(i), "x", "Initial")
		f.next()
	}
	connect(20, 1, "alice", "wonderland", "Initial")
	if cmd := f.next(); cmd != `client-deny 20 1 "rate limited"` {
		t.Fatalf("after %d failures: %q", authn.FailuresPerAddress, cmd)
	}
	amu.Lock()
	defer amu.Unlock()
	if !contains(audits, "openvpn.login alice 198.51.100.7 ok") || !contains(audits, "openvpn.disconnect alice 198.51.100.7 ok") || !contains(audits, "openvpn.login alice 198.51.100.7 fail") {
		t.Fatalf("audit %v", audits)
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestParseReal(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.7:51000":            "198.51.100.7:51000",
		"udp4:198.51.100.7:51000":       "198.51.100.7:51000",
		"tcp6-server:[2001:db8::1]:443": "[2001:db8::1]:443",
		"2001:db8::1:1194":              "[2001:db8::1]:1194",
		"::ffff:198.51.100.7:5":         "198.51.100.7:5",
	} {
		if got := parseReal(in); got.String() != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestKeysAndProfile(t *testing.T) {
	k, err := newStaticKey()
	if err != nil || !validStaticKey(k) {
		t.Fatalf("static key: %v", err)
	}
	if lines := strings.Split(k, "\n"); validStaticKey(strings.Join(append(lines[:5:5], lines[6:]...), "\n")) {
		t.Fatal("a key with a line missing is valid")
	}
	o := testConfig().VPN.OpenVPN
	p, err := Profile(o, &render.OpenVPNKeys{CA: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", TLSCrypt: k})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"remote vpn.example.com 1194\n", "proto udp\n", "auth-user-pass\n", "remote-cert-tls server\n", "verify-x509-name vpn.example.com name\n", "<tls-crypt>\n#\n# 2048 bit"} {
		if !strings.Contains(string(p), want) {
			t.Errorf("profile lacks %q", want)
		}
	}
	o.ServerName = "vpn.example.com\nscript-security 3"
	if _, err := Profile(o, &render.OpenVPNKeys{}); err == nil {
		t.Fatal("a server name with a newline was written")
	}
}

// FuzzManagement feeds arbitrary lines to the notification parser: it must not panic, and an
// event it returns is well formed.
func FuzzManagement(f *testing.F) {
	f.Add(">CLIENT:CONNECT,0,1\n>CLIENT:ENV,username=a\n>CLIENT:ENV,password=b\n>CLIENT:ENV,END\nSUCCESS: x\n")
	f.Add(">CLIENT:ESTABLISHED,3\n>CLIENT:ENV,END\n>CLIENT:ADDRESS,3,10.8.0.2,1\n>INFO:x\n")
	f.Add(">CLIENT:ENV,END\n>CLIENT:CONNECT,a,b\n")
	f.Fuzz(func(t *testing.T, in string) {
		p := &parser{}
		for _, l := range strings.Split(in, "\n") {
			ev, _, err := p.line(l)
			if err != nil {
				return
			}
			if ev != nil && ev.Env == nil {
				t.Fatal("event without env")
			}
			if ev != nil && len(ev.Env) > maxEnv {
				t.Fatal("env not bounded")
			}
		}
	})
}
