package ispdns

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// fakeUnbound answers the control protocol as Unbound 1.26 does (checked 2026-12-27): "forward"
// prints the root forwarders (in its own order) or "off (using root hints)", "forward ..."
// sets them and answers "ok".
type fakeUnbound struct {
	mu   sync.Mutex
	fwd  []string
	cmds []string
}

func (f *fakeUnbound) serve(t *testing.T) string {
	sock := filepath.Join(t.TempDir(), "unbound.ctl")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			cmd, ok := strings.CutPrefix(strings.TrimSpace(line), "UBCT1 ")
			f.mu.Lock()
			f.cmds = append(f.cmds, cmd)
			switch {
			case !ok:
				_, _ = c.Write([]byte("error version mismatch\n"))
			case cmd == "forward" && len(f.fwd) == 0:
				_, _ = c.Write([]byte("off (using root hints)\n"))
			case cmd == "forward":
				r := slices.Clone(f.fwd)
				slices.Reverse(r)
				_, _ = c.Write([]byte(strings.Join(r, " ") + "\n"))
			case cmd == "forward off":
				f.fwd = nil
				_, _ = c.Write([]byte("ok\n"))
			default:
				f.fwd = strings.Fields(strings.TrimPrefix(cmd, "forward "))
				_, _ = c.Write([]byte("ok\n"))
			}
			f.mu.Unlock()
			c.Close()
		}
	}()
	return sock
}

func (f *fakeUnbound) sets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(f.cmds), func(c string) bool { return c == "forward" })
}

func resolver(isp bool, upstreams ...string) *appconfig.Config {
	c := &appconfig.Config{}
	c.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"lan"}, ISPDNS: isp, Upstreams: upstreams}
	return c
}

func TestController(t *testing.T) {
	f := &fakeUnbound{}
	sock := f.serve(t)
	cfg := resolver(true)
	learned := []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("::ffff:192.0.2.53"), netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.53")}
	c := New(Options{Config: func() *appconfig.Config { return cfg }, Learned: func() []netip.Addr { return learned }, Socket: sock})
	ctx := context.Background()
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Unmapped, without duplicates or unusable addresses, sorted; then nothing to do.
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.sets(); !slices.Equal(got, []string{"forward 192.0.2.53 198.51.100.53"}) {
		t.Fatalf("commands = %q", got)
	}
	// A restart of Unbound forgets them: set again.
	f.mu.Lock()
	f.fwd = nil
	f.mu.Unlock()
	_ = c.Sync(ctx)
	// The link lost its servers: recursion.
	learned = nil
	_ = c.Sync(ctx)
	if got := f.sets(); len(got) != 3 || got[1] != got[0] || got[2] != "forward off" {
		t.Fatalf("commands = %q", got)
	}
	// Upstreams set, or the setting off: hands off.
	n := len(f.sets())
	learned = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	for _, cc := range []*appconfig.Config{resolver(true, "9.9.9.9"), resolver(false), {}} {
		cfg = cc
		if err := c.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.sets()) != n {
		t.Fatalf("touched Unbound while not managing it: %q", f.sets())
	}
}

func TestControllerErrors(t *testing.T) {
	c := New(Options{Config: func() *appconfig.Config { return resolver(true) }, Socket: filepath.Join(t.TempDir(), "none")})
	if err := c.Sync(context.Background()); err == nil {
		t.Fatal("no socket: no error")
	}
	if _, err := parseForwards("error unknown command"); err == nil {
		t.Fatal("error reply accepted")
	}
	if a, err := parseForwards("192.0.2.1@5353 2001:db8::53\n"); err != nil || len(a) != 2 {
		t.Fatalf("with a port: %v %v", a, err)
	}
}

// TestRealUnbound runs the controller against a real Unbound's control socket, named by
// GENCORE_UNBOUND_CTL (a throwaway Unbound: it changes the forwarders).
func TestRealUnbound(t *testing.T) {
	sock := os.Getenv("GENCORE_UNBOUND_CTL")
	if sock == "" {
		t.Skip("GENCORE_UNBOUND_CTL not set")
	}
	learned := []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("192.0.2.53")}
	c := New(Options{Config: func() *appconfig.Config { return resolver(true) }, Learned: func() []netip.Addr { return learned }, Socket: sock})
	ctx := context.Background()
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	reply, err := c.control(ctx, "forward")
	if got, _ := parseForwards(reply); err != nil || len(got) != 2 || got[0] != learned[1] {
		t.Fatalf("forwarders after sync: %q %v", reply, err)
	}
	learned = nil
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if reply, _ = c.control(ctx, "forward"); !strings.HasPrefix(reply, "off") {
		t.Fatalf("forwarders after losing them: %q", reply)
	}
}
