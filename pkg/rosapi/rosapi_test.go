package rosapi

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// router answers one session like RouterOS.
func router(t *testing.T, answers map[string][]string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				c := &Client{c: nc, r: bufio.NewReader(nc)}
				for {
					s, err := c.sentence()
					if err != nil {
						return
					}
					for _, a := range answers[strings.Join(s, " ")] {
						var b []byte
						for _, w := range strings.Split(a, "|") {
							b = append(appendLen(b, len(w)), w...)
						}
						_, _ = nc.Write(append(b, 0))
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestClient(t *testing.T) {
	long := strings.Repeat("x", 20000)
	addr := router(t, map[string][]string{
		"/login =name=ipdr =password=good":          {"!done"},
		"/login =name=ipdr =password=bad":           {"!trap|=message=invalid user name or password (6)", "!done"},
		"/ppp/active/print =.proplist=name,address": {"!re|=name=alice|=address=100.64.1.2", "!re|=name=" + long, "!done"},
		"/ip/dhcp-server/lease/print":               {"!trap|=message=no such command", "!done"},
	})
	if _, err := Dial(context.Background(), Options{Addr: addr, User: "ipdr", Password: "bad"}); err == nil || !strings.Contains(err.Error(), "invalid user name") {
		t.Fatalf("bad password: %v", err)
	}
	c, err := Dial(context.Background(), Options{Addr: addr, User: "ipdr", Password: "good"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	rows, err := c.Print("/ppp/active", "name", "address")
	if err != nil || len(rows) != 2 || rows[0]["address"] != "100.64.1.2" || rows[1]["name"] != long {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	if _, err := c.Print("/ip/dhcp-server/lease"); err == nil {
		t.Error("a trap is not an error")
	}
	if errors.Is(err, ErrCertificate) {
		t.Error("pin")
	}
}

func TestLengths(t *testing.T) {
	for _, n := range []int{0, 1, 127, 128, 16383, 16384, 0x1FFFFF, 0x200000, 0xFFFFFFF, 0x10000000} {
		got, err := readLen(bufio.NewReader(strings.NewReader(string(appendLen(nil, n)))))
		if err != nil || got != n {
			t.Errorf("%d: %d %v", n, got, err)
		}
	}
}

func TestDuration(t *testing.T) {
	for s, want := range map[string]time.Duration{"1w2d03:04:05": 9*24*time.Hour + 3*time.Hour + 4*time.Minute + 5*time.Second, "3d4h5m6s": 76*time.Hour + 5*time.Minute + 6*time.Second,
		"04:05:06": 4*time.Hour + 5*time.Minute + 6*time.Second, "5s": 5 * time.Second, "1m30s": 90 * time.Second} {
		if got, ok := Duration(s); !ok || got != want {
			t.Errorf("%s: %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"", "never", "5", "1:2:3:4", "h"} {
		if d, ok := Duration(s); ok {
			t.Errorf("%q: %v", s, d)
		}
	}
}
