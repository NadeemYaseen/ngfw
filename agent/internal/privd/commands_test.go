package privd

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/runner"
)

func testCommandPolicy(t *testing.T) CommandPolicy {
	t.Helper()
	zi := t.TempDir()
	if err := os.MkdirAll(filepath.Join(zi, "Europe"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, z := range []string{"UTC", "Europe/Berlin"} {
		if err := os.WriteFile(filepath.Join(zi, z), []byte("TZif"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	up := t.TempDir()
	if err := os.WriteFile(filepath.Join(up, "update.raucb"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(up, strings.Repeat("a", 64))); err != nil {
		t.Fatal(err)
	}
	return CommandPolicy{Netns: "dataplane", Units: []string{"frr.service"}, BundleDirs: []string{up}, ZoneinfoDir: zi}
}

func TestCommandTemplates(t *testing.T) {
	p := testCommandPolicy(t)
	up := p.BundleDirs[0]
	allowed := [][]string{
		{"ip", "netns", "exec", "dataplane", "ping", "-n", "-c", "4", "-W", "2", "--", "192.0.2.1"},
		{"ip", "netns", "exec", "dataplane", "ping", "-n", "-c", "4", "-W", "2", "--", "example.com"},
		{"ip", "netns", "exec", "dataplane", "traceroute", "-n", "-q", "1", "-w", "2", "-m", "20", "--", "2001:db8::1"},
		{"ip", "-6", "-j", "-n", "dataplane", "route", "show", "proto", "bgp"},
		{"ip", "netns", "exec", "dataplane", "vtysh", "-c", "show bgp summary json"},
		{"unbound-control", "-c", "/etc/unbound/unbound.conf", "auth_zone_reload", "rpz.gencore."},
		{"hostnamectl", "set-hostname", "fw-01"},
		{"timedatectl", "set-timezone", "Europe/Berlin"},
		{"systemctl", "try-restart", "frr.service"},
		{"systemctl", "reboot"},
		{"rauc", "install", filepath.Join(up, "update.raucb")},
		{"rauc", "status", "mark-good", "booted"},
	}
	for _, a := range allowed {
		if err := p.commandAllowed(a); err != nil {
			t.Errorf("refused %q: %v", a, err)
		}
	}
	denied := [][]string{
		{"sh", "-c", "id"},
		{"ip", "netns", "exec", "dataplane", "sh"},
		{"ip", "netns", "exec", "other", "ping", "-n", "-c", "4", "-W", "2", "--", "192.0.2.1"},
		{"ip", "netns", "exec", "dataplane", "ping", "-n", "-c", "500", "-W", "2", "--", "192.0.2.1"},
		{"ip", "netns", "exec", "dataplane", "ping", "-n", "-c", "04", "-W", "2", "--", "192.0.2.1"},
		{"ip", "netns", "exec", "dataplane", "ping", "-n", "-c", "4", "-W", "2", "--", "-f"},
		{"ip", "netns", "exec", "dataplane", "ping", "-n", "-c", "4", "-W", "2", "--", "a b"},
		{"ip", "netns", "exec", "dataplane", "vtysh", "-c", "configure terminal"},
		{"ip", "netns", "exec", "dataplane", "vtysh", "-c", "show run\nconfigure"},
		{"ip", "-4", "-j", "-n", "dataplane", "route", "flush", "proto", "bgp"},
		{"hostnamectl", "set-hostname", "-h"},
		{"hostnamectl", "set-hostname", "fw_01"},
		{"timedatectl", "set-timezone", "../../etc/passwd"},
		{"timedatectl", "set-timezone", "Mars/Olympus"},
		{"systemctl", "try-restart", "sshd.service"},
		{"systemctl", "poweroff"},
		{"rauc", "install", "/tmp/update.raucb"},
		{"rauc", "install", filepath.Join(up, strings.Repeat("a", 64))}, // a symlink
		{"rauc", "install", up + "/../" + filepath.Base(up) + "/update.raucb"},
		{"rauc", "install", "--ignore-compatible", filepath.Join(up, "update.raucb")},
		{"rauc", "status", "mark-bad", "booted"},
		{},
	}
	for _, a := range denied {
		if err := p.commandAllowed(a); err == nil {
			t.Errorf("allowed %q", a)
		}
	}
}

// Commands through privd: output, a failure's output and exit code, a missing program, refusals.
func TestExec(t *testing.T) {
	ns := tempNetns(t)
	name := filepath.Base(ns)
	srv := &Server{Policy: PolicyFor(engines), UID: os.Getuid(), Logger: slog.New(slog.DiscardHandler),
		Commands: CommandPolicy{Netns: name}}
	var r runner.Runner = serve(t, srv)
	ctx := context.Background()

	out, err := r.Output(ctx, "ip", "-4", "-j", "-n", name, "route", "show", "proto", "kernel")
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(out)), "[") {
		t.Fatalf("route show: %q %v", out, err)
	}
	// The namespace has no route to 192.0.2.1: ping fails, its output comes back (DIAG-01).
	out, err = r.CombinedOutput(ctx, "ip", "netns", "exec", name, "ping", "-n", "-c", "1", "-W", "2", "--", "192.0.2.1")
	if !runner.Exited(err) || len(out) == 0 {
		t.Fatalf("failing ping: %q %v", out, err)
	}
	if _, err := exec.LookPath("traceroute"); err != nil {
		_, err := r.CombinedOutput(ctx, "ip", "netns", "exec", name, "traceroute", "-n", "-q", "1", "-w", "2", "-m", "20", "--", "192.0.2.1")
		if !errors.Is(err, exec.ErrNotFound) && !runner.Exited(err) {
			t.Fatalf("missing program: %v", err)
		}
	}
	if _, err := r.Output(ctx, "cat", "/etc/shadow"); code(err) != "denied" {
		t.Fatalf("cat: %v", err)
	}
	if _, err := r.Output(ctx, "ip", "netns", "exec", name, "vtysh", "-c", "write memory"); code(err) != "denied" {
		t.Fatalf("vtysh write: %v", err)
	}
}

// A long command does not hold up the shared connection, and its context ends it.
func TestExecOwnConnection(t *testing.T) {
	ns := tempNetns(t)
	name := filepath.Base(ns)
	c := serve(t, &Server{Policy: PolicyFor(engines), Files: render.LocalFiles{Root: t.TempDir()}, Services: &fakeServices{fail: map[string]error{}},
		UID: os.Getuid(), Logger: slog.New(slog.DiscardHandler), Commands: CommandPolicy{Netns: name}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		// 20 pings a second apart to an unreachable address in a namespace whose lo is up.
		_, err := c.CombinedOutput(ctx, "ip", "netns", "exec", name, "ping", "-n", "-c", "20", "-W", "2", "--", "127.0.0.2")
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if _, err := c.Read("/etc/frr/frr.conf"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file read during a command: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the file read waited for the command")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the command was not ended by its context")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the command outlived its context")
	}
}
