package integration

import (
	"context"
	"net/netip"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/openvpn"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type memSecrets map[string]string

func (m memSecrets) Get(id string) (string, error) {
	if v, ok := m[id]; ok {
		return v, nil
	}
	return "", os.ErrNotExist
}
func (m memSecrets) Set(id, v string) error { m[id] = v; return nil }

// TestOpenVPN: a real OpenVPN 2.6 server with the agent's configuration and keys, and a real
// client with the agent's profile, in containers of GENCORE_OPENVPN_IMAGE (Debian with openvpn
// and iproute2); the agent's service decides the logins over the management socket (DP-20,
// ADR-0113). The right password connects and gets a pool address; a wrong one is refused; a
// disabled user is disconnected.
func TestOpenVPN(t *testing.T) {
	image := os.Getenv("GENCORE_OPENVPN_IMAGE")
	if image == "" {
		t.Skip("GENCORE_OPENVPN_IMAGE not set")
	}
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &appconfig.Config{}
	cfg.Identity = &appconfig.Identity{Groups: []appconfig.NetworkGroup{{Name: "staff"}},
		Users: []appconfig.NetworkUser{{Name: "alice", Password: "secret://alice", Groups: []string{"staff"}}}}
	o := &appconfig.OpenVPNServer{Interface: "ovpn0", ServerName: "ovpn-it-server", Pool: "10.8.0.0/24", DirectoryGroups: []string{"staff"}}
	cfg.VPN.OpenVPN = o
	keys, err := openvpn.Keys(memSecrets{}, o)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := render.OpenVPNServerConfig(o)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := openvpn.Profile(o, keys)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]string{"server.conf": string(conf), "ca.crt": keys.CA, "server.crt": keys.Cert, "server.key": keys.Key,
		"tls-crypt.key": keys.TLSCrypt, "client.ovpn": string(profile)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	docker := func(args ...string) string {
		out, err := osexec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	net := "gencore-ovpn-it"
	_ = osexec.Command("docker", "rm", "-f", "ovpn-it-server", "ovpn-it-client").Run()
	_ = osexec.Command("docker", "network", "rm", net).Run()
	docker("network", "create", net)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := osexec.Command("docker", "logs", "ovpn-it-server").CombinedOutput()
			t.Logf("server log:\n%s", out)
			out, _ = osexec.Command("docker", "logs", "ovpn-it-client").CombinedOutput()
			t.Logf("client log:\n%s", out)
		}
		_ = osexec.Command("docker", "rm", "-f", "ovpn-it-server", "ovpn-it-client").Run()
		_ = osexec.Command("docker", "network", "rm", net).Run()
	})
	// The server attaches to the persistent tun the agent creates and addresses (ADR-0113 §3).
	docker("run", "-d", "--name", "ovpn-it-server", "--network", net, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
		"-v", dir+":/etc/gencore/openvpn:ro", "-v", run+":/run/gencore/openvpn", image, "sh", "-c",
		"ip tuntap add dev ovpn0 mode tun && ip addr add 10.8.0.1/24 dev ovpn0 && ip link set ovpn0 up && exec openvpn --config /etc/gencore/openvpn/server.conf --suppress-timestamps")

	secrets := map[string]string{"secret://alice": "wonderland"}
	var current atomic.Pointer[appconfig.Config]
	current.Store(cfg)
	svc := openvpn.NewService(openvpn.Options{Socket: filepath.Join(run, "management.sock"),
		Config: current.Load,
		Check:  &authn.Checker{Secret: func(ref string) (string, error) { return secrets[ref], nil }},
		Poll:   time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go svc.Run(ctx)

	client := func(password string) {
		_ = osexec.Command("docker", "rm", "-f", "ovpn-it-client").Run()
		if err := os.WriteFile(filepath.Join(dir, "auth.txt"), []byte("alice\n"+password+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		docker("run", "-d", "--name", "ovpn-it-client", "--network", net, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
			"-v", dir+":/c:ro", image, "openvpn", "--config", "/c/client.ovpn", "--auth-user-pass", "/c/auth.txt", "--auth-retry", "none")
	}
	waitFor := func(what string, ok func() bool) {
		for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	logs := func(c string) string {
		out, _ := osexec.Command("docker", "logs", c).CombinedOutput()
		return string(out)
	}

	// A wrong password: refused.
	client("guess")
	waitFor("AUTH_FAILED", func() bool { return strings.Contains(logs("ovpn-it-client"), "AUTH_FAILED") })

	// The right one: connected, with a pool address, through the tunnel to the server.
	client("wonderland")
	waitFor("the client in the status", func() bool {
		cs := svc.Clients()
		return len(cs) == 1 && cs[0].User == "alice" && netip.MustParsePrefix(o.Pool).Contains(cs[0].Virtual)
	})
	waitFor("Initialization Sequence Completed", func() bool { return strings.Contains(logs("ovpn-it-client"), "Initialization Sequence Completed") })
	if out := docker("exec", "ovpn-it-client", "ping", "-c", "1", "-W", "2", "10.8.0.1"); !strings.Contains(out, "1 received") {
		t.Fatalf("ping through the tunnel: %s", out)
	}
	if !strings.Contains(logs("ovpn-it-client"), "AES-256-GCM") {
		t.Error("the data channel is not AES-256-GCM")
	}

	// alice is disabled: disconnected.
	next := *cfg
	id := *cfg.Identity
	id.Users = []appconfig.NetworkUser{{Name: "alice", Password: "secret://alice", Groups: []string{"staff"}, Disabled: true}}
	next.Identity = &id
	current.Store(&next)
	// Killed, the client reconnects and is refused.
	waitFor("the disconnect", func() bool {
		return len(svc.Clients()) == 0 && strings.Contains(logs("ovpn-it-client"), "AUTH_FAILED")
	})
}
