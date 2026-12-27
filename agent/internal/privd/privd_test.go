package privd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/ipsec"
	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type exitErr int

func (e exitErr) Error() string { return "exit status" }
func (e exitErr) ExitCode() int { return int(e) }

type fakeServices struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error
}

func (f *fakeServices) do(verb, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, verb+" "+unit)
	return f.fail[unit]
}
func (f *fakeServices) ReloadOrRestart(_ context.Context, u string) error { return f.do("reload", u) }
func (f *fakeServices) Restart(_ context.Context, u string) error         { return f.do("restart", u) }
func (f *fakeServices) Start(_ context.Context, u string) error           { return f.do("start", u) }
func (f *fakeServices) Stop(_ context.Context, u string) error            { return f.do("stop", u) }

var engines = []render.Engine{render.FRR{}, render.Kea{}, render.OpenVPN{}, render.StrongSwan{}}

func example(t *testing.T) *appconfig.Config {
	t.Helper()
	b, err := os.ReadFile("../../../pkg/appconfig/testdata/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var c appconfig.Config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

// start serves a privd on a temporary socket and root for peer uid.
func start(t *testing.T, uid int, nss ...string) (*Client, string, *fakeServices) {
	t.Helper()
	root := t.TempDir()
	svc := &fakeServices{fail: map[string]error{}}
	srv := &Server{Policy: PolicyFor(engines).WithNetns(nss...), Files: render.LocalFiles{Root: root}, Services: svc, UID: uid, Logger: slog.New(slog.DiscardHandler)}
	return serve(t, srv), root, svc
}

// serve runs srv on a fresh socket until the test ends.
func serve(t *testing.T, srv *Server) *Client {
	t.Helper()
	// Socket paths are limited to 108 bytes; t.TempDir() can be longer.
	dir, err := os.MkdirTemp("", "privd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &Client{Path: sock}
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestFiles(t *testing.T) {
	c, root, _ := start(t, os.Getuid())
	if _, err := c.Read("/etc/frr/frr.conf"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("absent file: %v", err)
	}
	if err := c.Write([]render.File{{Path: "/etc/frr/frr.conf", Content: []byte("hostname x\n"), Mode: 0o640}}); err != nil {
		t.Fatal(err)
	}
	b, err := c.Read("/etc/frr/frr.conf")
	if err != nil || string(b) != "hostname x\n" {
		t.Fatalf("read back %q %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "etc/frr/frr.conf")); fi == nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("written file: %v", fi)
	}
	if err := c.Own([]render.File{{Path: "/etc/frr/frr.conf", Group: "frr"}}); err != nil {
		t.Fatalf("own with the declared group: %v", err)
	}
	if err := c.Write([]render.File{{Path: "/etc/gencore/openvpn/server.conf", Content: []byte("x")}}); err != nil {
		t.Fatalf("a file in a declared directory: %v", err)
	}
	if err := c.Remove("/etc/frr/frr.conf"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/frr/frr.conf")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("not removed")
	}
}

func TestRefusals(t *testing.T) {
	c, root, _ := start(t, os.Getuid())
	for name, f := range map[string]render.File{
		"undeclared path":      {Path: "/etc/shadow", Content: []byte("x")},
		"traversal":            {Path: "/etc/gencore/openvpn/../../shadow", Content: []byte("x")},
		"below a declared dir": {Path: "/etc/gencore/openvpn/a/b", Content: []byte("x")},
		"relative":             {Path: "etc/frr/frr.conf", Content: []byte("x")},
		"undeclared group":     {Path: "/etc/frr/frr.conf", Content: []byte("x"), Group: "root"},
		"executable mode":      {Path: "/etc/frr/frr.conf", Content: []byte("x"), Mode: 0o755},
		"setuid mode":          {Path: "/etc/frr/frr.conf", Content: []byte("x"), Mode: 0o4644},
	} {
		if err := c.Write([]render.File{f}); code(err) != "denied" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.Read("/etc/passwd"); code(err) != "denied" {
		t.Errorf("read of an undeclared file: %v", err)
	}
	// A symbolic link where an engine file goes must not redirect the write.
	if err := os.MkdirAll(filepath.Join(root, "etc/kea"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "victim")
	if err := os.Symlink(target, filepath.Join(root, "etc/kea/kea-dhcp4.conf")); err != nil {
		t.Fatal(err)
	}
	if err := c.Write([]render.File{{Path: "/etc/kea/kea-dhcp4.conf", Content: []byte("x")}}); code(err) != "denied" {
		t.Errorf("write through a symlink: %v", err)
	}
	if _, err := c.Read("/etc/kea/kea-dhcp4.conf"); code(err) != "denied" {
		t.Errorf("read through a symlink: %v", err)
	}
	// A symlinked directory on the way too.
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "etc/frr")); err != nil {
		t.Fatal(err)
	}
	if err := c.Write([]render.File{{Path: "/etc/frr/frr.conf", Content: []byte("x")}}); code(err) != "denied" {
		t.Errorf("write through a symlinked directory: %v", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the symlink's target was written")
	}
	// Unknown operations and fields.
	if _, err := c.call(context.Background(), "exec", map[string]string{"cmd": "sh"}); code(err) != "invalid" {
		t.Errorf("unknown op: %v", err)
	}
	if _, err := c.call(context.Background(), OpRead, map[string]string{"path": "/etc/frr/frr.conf", "follow": "yes"}); code(err) != "invalid" {
		t.Errorf("unknown field: %v", err)
	}
}

func TestUnits(t *testing.T) {
	c, _, svc := start(t, os.Getuid())
	ctx := context.Background()
	if err := c.ReloadOrRestart(ctx, "frr.service"); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(ctx, "strongswan.service"); err != nil {
		t.Fatal(err)
	}
	if err := c.Restart(ctx, "sshd.service"); code(err) != "denied" {
		t.Fatalf("a unit no engine owns: %v", err)
	}
	if _, err := c.call(ctx, OpUnit, UnitArgs{Action: "enable", Unit: "frr.service"}); code(err) != "invalid" {
		t.Fatalf("unknown action: %v", err)
	}
	svc.fail["kea-dhcp4-server.service"] = exitErr(5)
	err := c.Start(ctx, "kea-dhcp4-server.service")
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) || ec.ExitCode() != 5 {
		t.Fatalf("systemctl's exit status must reach the agent: %v", err)
	}
	if got := strings.Join(svc.calls, ","); got != "reload frr.service,stop strongswan.service,start kea-dhcp4-server.service" {
		t.Fatalf("calls %s", got)
	}
}

func TestPeerRefused(t *testing.T) {
	c, _, _ := start(t, os.Getuid()+1)
	if _, err := c.Read("/etc/frr/frr.conf"); err == nil || code(err) != "" {
		t.Fatalf("another uid must get no answer: %v", err)
	}
}

// The render pipeline applies through privd as it does locally (ADR-0158 B1).
func TestPipelineThroughPrivd(t *testing.T) {
	c, root, svc := start(t, os.Getuid())
	p, err := render.New(render.Options{Engines: []render.Engine{render.FRR{}}, Runner: render.ExecRunner{}, Files: c, Services: c,
		Secret: func(string) (string, error) { return "s3cret", nil },
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(context.Background(), example(t), nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "etc/frr/frr.conf"))
	if err != nil || !strings.Contains(string(b), "frr defaults") {
		t.Fatalf("frr.conf through privd: %v\n%s", err, b)
	}
	if len(svc.calls) != 1 || svc.calls[0] != "reload frr.service" {
		t.Fatalf("calls %v", svc.calls)
	}
	// A failed reload restores the previous file through privd too.
	svc.fail["frr.service"] = errors.New("reload failed")
	cfg := example(t)
	cfg.System.Hostname = "other"
	if err := p.Apply(context.Background(), cfg, nil); err == nil {
		t.Fatal("a failed reload must fail the apply")
	}
	if b2, _ := os.ReadFile(filepath.Join(root, "etc/frr/frr.conf")); string(b2) != string(b) {
		t.Fatal("the previous frr.conf was not restored")
	}
}

// tempNetns creates a namespace (root only), removed after the test.
func tempNetns(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "gc-privd-" + hex.EncodeToString(b)
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Skipf("ip netns add: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", name).Run() })
	if out, err := exec.Command("ip", "-n", name, "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("lo up: %v %s", err, out)
	}
	return "/run/netns/" + name
}

// B2: privd opens sockets in an allowed namespace and passes them; the agent binds them there.
func TestSocket(t *testing.T) {
	ns := tempNetns(t)
	c, _, _ := start(t, os.Getuid(), ns)
	ctx := context.Background()
	netns.SetOpener(c.Socket)
	defer netns.SetOpener(nil)
	l, err := netns.ListenTCP(ctx, ns, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if conn, err := l.Accept(); err == nil {
			_, _ = conn.Write([]byte("ok"))
			_ = conn.Close()
		}
	}()
	conn, err := netns.DialTCP(ctx, ns, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(b) != "ok" {
		t.Fatalf("read %q through sockets privd opened", b)
	}
	fd, err := c.Socket(ctx, ns, netns.ICMP6)
	if err != nil {
		t.Fatal(err)
	}
	if idx, err := netns.IfIndex(fd, "lo"); err != nil || idx != 1 {
		t.Fatalf("lo in the passed socket's namespace: %d %v", idx, err)
	}
	_ = unix.Close(fd)

	if _, err := c.Socket(ctx, "/proc/1/ns/net", netns.UDP4); code(err) != "denied" {
		t.Fatalf("a namespace outside the policy: %v", err)
	}
	if _, err := c.Socket(ctx, ns, "packet"); code(err) != "denied" {
		t.Fatalf("a socket kind outside the policy: %v", err)
	}
	// The connection used for files is unaffected by socket calls.
	if _, err := c.Read("/etc/frr/frr.conf"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("files after sockets: %v", err)
	}
}

// B2 operations that a passed socket cannot do: routes, tunnels, XFRM and PPPoE in the
// namespace, through privd.
func TestNetnsOperations(t *testing.T) {
	ns := tempNetns(t)
	name := filepath.Base(ns)
	c, _, _ := start(t, os.Getuid(), ns)
	netns.SetOpener(c.Socket)
	defer netns.SetOpener(nil)

	bh := hostroute.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Blackhole: true}
	if err := c.SyncHostRoutes(ns, []hostroute.Route{bh}, nil); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("ip", "-n", name, "route", "show", "type", "blackhole").CombinedOutput()
	if !strings.Contains(string(out), "198.51.100.0/24") {
		t.Fatalf("blackhole route not in the namespace: %s", out)
	}
	if err := c.SyncHostRoutes(ns, nil, nil); err != nil {
		t.Fatal(err)
	}
	if out, _ := exec.Command("ip", "-n", name, "route", "show", "type", "blackhole").CombinedOutput(); strings.Contains(string(out), "198.51.100.0/24") {
		t.Fatalf("route not removed: %s", out)
	}

	if _, err := os.Stat("/dev/net/tun"); err == nil {
		tun := hostroute.Tunnel{Name: "gctun0", Address: netip.MustParsePrefix("10.211.0.1/24"), MTU: 1400, Peer: "10.211.0.2"}
		if err := c.SyncTunnels(ns, []hostroute.Tunnel{tun}); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("ip", "-n", name, "addr", "show", "gctun0").CombinedOutput(); err != nil || !strings.Contains(string(out), "10.211.0.1/24") {
			t.Fatalf("tunnel: %v %s", err, out)
		}
	}

	// XFRM: the watch sees an SA charon would add, and the list returns it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan struct{}, 8)
	x := ipsec.XFRM{Netns: ns, List: func() ([]ipsec.KernelSA, error) { return c.XFRMSAs(ns) }}
	go func() { _ = x.Watch(ctx, func() { events <- struct{}{} }) }()
	time.Sleep(200 * time.Millisecond)
	if out, err := exec.Command("ip", "-n", name, "xfrm", "state", "add", "src", "192.0.2.1", "dst", "192.0.2.2", "proto", "esp",
		"spi", "0x1234", "mode", "tunnel", "aead", "rfc4106(gcm(aes))", "0x"+strings.Repeat("11", 20), "128").CombinedOutput(); err != nil {
		t.Skipf("ip xfrm state add: %v %s", err, out)
	}
	select {
	case <-events:
	case <-time.After(5 * time.Second):
		t.Fatal("no XFRM event through the socket privd opened")
	}
	sas, err := x.SAs()
	if err != nil || len(sas) != 1 || sas[0].SPI != 0x1234 {
		t.Fatalf("SAs through privd: %+v %v", sas, err)
	}

	if _, err := c.PPPoESessions(ns); err != nil {
		t.Fatalf("pppoe sessions: %v", err)
	}
	if err := c.SyncHostRoutes("/proc/1/ns/net", []hostroute.Route{bh}, nil); code(err) != "denied" {
		t.Fatalf("routes in another namespace: %v", err)
	}
}

// B4 (ADR-0165): privd connects to an engine's control socket and passes the connection; the
// conversation then runs between the agent and the engine. Paths outside ctlsock.Paths are
// refused.
func TestControlConnect(t *testing.T) {
	dir, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	engine := filepath.Join(dir, "engine.sock")
	l, err := net.Listen("unix", engine)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			_, _ = conn.Write(append([]byte("echo "), buf[:n]...))
			_ = conn.Close()
		}
	}()
	ctx := context.Background()
	quiet := slog.New(slog.DiscardHandler)
	def := serve(t, &Server{UID: os.Getuid(), Logger: quiet})
	if _, err := def.DialControl(ctx, engine); code(err) != "denied" {
		t.Fatalf("a socket outside ctlsock.Paths: %v", err)
	}
	c := serve(t, &Server{UID: os.Getuid(), Logger: quiet, Controls: []string{engine}})
	conn, err := c.DialControl(ctx, engine)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("status")); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(conn)
	if err != nil || string(b) != "echo status" {
		t.Fatalf("answer %q %v", b, err)
	}
	// Through ctlsock, as the engines' clients dial.
	ctlsock.SetDialer(c.DialControl)
	t.Cleanup(func() { ctlsock.SetDialer(nil) })
	conn2, err := ctlsock.Dial(ctx, engine)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn2.Write([]byte("x"))
	if b, _ := io.ReadAll(conn2); string(b) != "echo x" {
		t.Fatalf("through ctlsock: %q", b)
	}
	_ = conn2.Close()
	// An allowed path with nothing listening fails, not denied.
	_ = os.Remove(engine)
	if _, err := c.DialControl(ctx, engine); code(err) != "failed" {
		t.Fatalf("nothing listening: %v", err)
	}
}
