package ctlsock

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Dial goes through the dialer only for the engines' sockets; other paths are dialled here.
func TestDial(t *testing.T) {
	dir, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	errPrivd := errors.New("through the dialer")
	var asked []string
	SetDialer(func(_ context.Context, p string) (net.Conn, error) { asked = append(asked, p); return nil, errPrivd })
	t.Cleanup(func() { SetDialer(nil) })
	ctx := context.Background()
	c, err := Dial(ctx, path)
	if err != nil {
		t.Fatalf("a test's own socket: %v", err)
	}
	_ = c.Close()
	for _, p := range []string{Kea4, Charon, SuricataCtrl} {
		if _, err := Dial(ctx, p); !errors.Is(err, errPrivd) {
			t.Errorf("%s: %v, want the dialer", p, err)
		}
	}
	if _, err := DialContext(ctx, "unix", Unbound); !errors.Is(err, errPrivd) {
		t.Errorf("DialContext: %v", err)
	}
	if len(asked) != 4 {
		t.Errorf("dialer asked for %v", asked)
	}
	SetDialer(nil)
	if c, err := Dial(ctx, path); err != nil {
		t.Fatal(err)
	} else {
		_ = c.Close()
	}
}
