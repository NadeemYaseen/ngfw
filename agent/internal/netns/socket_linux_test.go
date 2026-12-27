package netns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// tempNetns creates a namespace with its loopback up (root only), removed after the test.
func tempNetns(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip not installed")
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "gc-test-" + hex.EncodeToString(b)
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Skipf("ip netns add: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", name).Run() })
	if out, err := exec.Command("ip", "-n", name, "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("lo up: %v %s", err, out)
	}
	return "/run/netns/" + name
}

func TestSocketsInNamespace(t *testing.T) {
	ns := tempNetns(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// TCP: listen and dial inside the namespace; the host cannot reach it.
	l, err := ListenTCP(ctx, ns, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	go func() {
		c, err := l.Accept()
		if err == nil {
			_, _ = c.Write([]byte("hi"))
			_ = c.Close()
		}
	}()
	c, err := DialTCP(ctx, ns, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	_ = c.Close()
	if string(b) != "hi" {
		t.Fatalf("read %q", b)
	}
	if hc, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		_ = hc.Close()
		t.Log("note: the host also listens on", addr)
	}
	// A refused connection fails promptly.
	if _, err := DialTCP(ctx, ns, "tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}

	// UDP, dual-stack wildcard.
	u, err := ListenUDP(ns, ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if a := u.LocalAddr().(*net.UDPAddr); a.Port == 0 || a.IP.To4() != nil {
		t.Fatalf("wildcard UDP bound to %v", a)
	}

	// Raw ICMP and interface lookups in the socket's namespace.
	fd, err := Socket(ctx, ns, ICMP4)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if idx, err := IfIndex(fd, "lo"); err != nil || idx != 1 {
		t.Fatalf("lo index %d %v", idx, err)
	}
	if mac, err := HardwareAddr(fd, "lo"); err != nil || mac.String() != "00:00:00:00:00:00" {
		t.Fatalf("lo MAC %v %v", mac, err)
	}
	if _, err := IfIndex(fd, "nosuchdev0"); err == nil {
		t.Fatal("unknown interface found")
	}
	if _, err := Socket(ctx, ns, "sctp"); err == nil {
		t.Fatal("unknown kind opened")
	}
}

// SetOpener routes the helpers through another opener (privd's client in the agent).
func TestSetOpener(t *testing.T) {
	ns := tempNetns(t)
	var kinds []Kind
	SetOpener(func(ctx context.Context, path string, k Kind) (int, error) {
		kinds = append(kinds, k)
		return Local(ctx, path, k)
	})
	defer SetOpener(nil)
	u, err := ListenUDPNetwork(context.Background(), ns, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = u.Close()
	if len(kinds) != 1 || kinds[0] != UDP4 {
		t.Fatalf("opener calls %v", kinds)
	}
}
