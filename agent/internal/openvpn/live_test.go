package openvpn

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
	fwpolicy "github.com/gencore/ngfw/pkg/policy"
)

type liveStore map[string]string

func (m liveStore) Get(id string) (string, error) {
	if v, ok := m[id]; ok {
		return v, nil
	}
	return "", os.ErrNotExist
}
func (m liveStore) Set(id, v string) error { m[id] = v; return nil }

// TestLiveOpenVPN runs the appliance's OpenVPN server in the dev VPP's data-plane namespace
// (ADR-0113) with the agent's tun, rules and filter, and a client in h2 (the Internet side):
//   - the client signs in (the agent's service decides) and gets a pool address;
//   - its traffic reaches h1 on the LAN through VPP: the policy allows vpn → lan;
//   - h1 cannot open a connection to the client: the policy has no lan → vpn rule;
//   - the namespace forwards between OpenVPN's tun and its tap only;
//   - removing the server removes the interface, the rules and the tun.
//
// Needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (tools/vpp-dev, with OpenVPN).
func TestLiveOpenVPN(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(what, script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", what, err, out)
		}
		return out
	}
	if _, err := sh("command -v openvpn"); err != nil {
		t.Skip("OpenVPN missing in the VPP container (rebuild tools/vpp-dev)")
	}
	pid, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", ctr).Output()
	if err != nil {
		t.Fatal(err)
	}
	nsPath := "/proc/" + strings.TrimSpace(string(pid)) + "/root/run/netns/dataplane"
	runDir := filepath.Dir(sock) // the container's /run/vpp volume, seen from here
	mgmt := filepath.Join(runDir, "ovpn-mgmt.sock")

	stopAll := `pkill -x openvpn; for i in $(seq 50); do pgrep -x openvpn >/dev/null || break; sleep 0.1; done
		[ -f /srv/ovpn/listener.pid ] && kill $(cat /srv/ovpn/listener.pid) 2>/dev/null; rm -f /srv/ovpn/listener.pid
		pkill -x nc; ip netns exec dataplane nft delete table inet gencore 2>/dev/null
		ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp; true`
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "exec", ctr, "sh", "-c", "tail -40 /srv/ovpn/server.log; echo ---; tail -30 /srv/ovpn/client.log; echo ---; ip netns exec dataplane ip rule; ip netns exec dataplane ip route show table all | grep -v local").CombinedOutput()
			t.Logf("logs:\n%s", out)
		}
		_, _ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll).CombinedOutput()
	})
	must("hosts", stopAll+`
		set -e
		ip -n h1 addr add 10.0.1.2/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1
		ip -n h2 addr add 10.0.2.2/24 dev veth-bp
		for h in h1:veth-ap h2:veth-bp; do ip netns exec ${h%%:*} ethtool -K ${h#*:} tx off >/dev/null; done
		mkdir -p /srv/ovpn
		ip netns exec h1 sh -c 'while :; do echo hi-from-lan | nc -l -N -p 5002 >/dev/null 2>&1; done' >/dev/null 2>&1 &
		echo $! > /srv/ovpn/listener.pid
		true`)

	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Disconnect)
	vpp, err := vpprender.NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	r := vpprender.New(vpprender.Options{Ports: map[string]vpprender.Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (vpprender.Dataplane, error) { return vpp, nil },
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(nsPath, want, rules)
		},
		Tunnels: func(want []hostroute.Tunnel) error { return hostroute.SyncTunnels(nsPath, want) }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Identity = &appconfig.Identity{Groups: []appconfig.NetworkGroup{{Name: "staff"}},
		Users: []appconfig.NetworkUser{{Name: "alice", Password: "secret://alice", Groups: []string{"staff"}}}}
	cfg.VPN.OpenVPN = &appconfig.OpenVPNServer{Interface: "ovpn0", ServerName: "10.0.2.1", Pool: "10.8.0.0/24",
		Networks: []string{"10.0.1.0/24"}, DirectoryGroups: []string{"staff"}}
	cfg.Policy = &fwpolicy.Policy{SchemaVersion: 1,
		Zones: []fwpolicy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}},
			{Name: "vpn", Interfaces: []string{"ovpn0"}}},
		Rules: []fwpolicy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: fwpolicy.ActionAllow},
			{ID: "2", Name: "vpn in", Enabled: true, From: []string{"vpn"}, To: []string{"lan"}, Action: fwpolicy.ActionAllow},
		},
		Defaults: fwpolicy.Defaults{InterZoneAction: fwpolicy.ActionDeny}}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.TunnelsError != "" || st.HostRoutesError != "" {
		t.Fatalf("kernel plumbing: tunnels %q routes %q", st.TunnelsError, st.HostRoutesError)
	}

	// The namespace's filter, as the engine pipeline renders it.
	rctx := &render.Context{Config: cfg, Net: render.NewNetInfo(cfg)}
	filter, err := render.DPFilter{Services: []render.Exposer{render.OpenVPN{}}}.Render(rctx)
	if err != nil {
		t.Fatal(err)
	}
	must("filter", "ip netns exec dataplane nft -f - <<'EOF'\n"+string(filter.Files[0].Content)+"EOF")

	// The server's files as the engine renders them; the management socket on the shared volume.
	store := liveStore{}
	keys, err := Keys(store, cfg.VPN.OpenVPN)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := render.OpenVPNServerConfig(cfg.VPN.OpenVPN)
	if err != nil {
		t.Fatal(err)
	}
	serverConf := strings.Replace(string(conf), render.OpenVPNManagement, "/run/vpp/ovpn-mgmt.sock", 1)
	profile, err := Profile(cfg.VPN.OpenVPN, keys)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"/etc/gencore/openvpn/server.conf": serverConf, "/etc/gencore/openvpn/ca.crt": keys.CA,
		"/etc/gencore/openvpn/server.crt": keys.Cert, "/etc/gencore/openvpn/server.key": keys.Key,
		"/etc/gencore/openvpn/tls-crypt.key": keys.TLSCrypt, "/srv/ovpn/client.ovpn": string(profile), "/srv/ovpn/auth": "alice\nwonderland\n"}
	must("dirs", "mkdir -p /etc/gencore/openvpn /srv/ovpn; rm -f /run/vpp/ovpn-mgmt.sock /srv/ovpn/*.log")
	for path, content := range files {
		must("write "+path, "cat > "+path+" <<'EOF'\n"+content+"\nEOF")
	}
	must("server", `ip netns exec dataplane openvpn --config /etc/gencore/openvpn/server.conf --daemon --log /srv/ovpn/server.log
		for i in $(seq 50); do [ -S /run/vpp/ovpn-mgmt.sock ] && break; sleep 0.1; done; [ -S /run/vpp/ovpn-mgmt.sock ]`)

	var current atomic.Pointer[appconfig.Config]
	current.Store(cfg)
	secrets := map[string]string{"secret://alice": "wonderland"}
	logins := make(chan []Client, 32)
	svc := NewService(Options{Socket: mgmt, Config: current.Load, Poll: time.Second,
		Check:     &authn.Checker{Secret: func(ref string) (string, error) { return secrets[ref], nil }},
		OnClients: func(c []Client) { logins <- c }})
	sctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { svc.Run(sctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })

	must("client", "ip netns exec h2 openvpn --config /srv/ovpn/client.ovpn --auth-user-pass /srv/ovpn/auth --auth-retry none --daemon --log /srv/ovpn/client.log")
	var virtual netip.Addr
	for deadline := time.After(30 * time.Second); !virtual.IsValid(); {
		select {
		case cs := <-logins:
			if len(cs) == 1 && cs[0].User == "alice" {
				virtual = cs[0].Virtual
			}
		case <-deadline:
			t.Fatal("the client did not connect")
		}
	}
	if !netip.MustParsePrefix("10.8.0.0/24").Contains(virtual) {
		t.Fatalf("virtual address %s", virtual)
	}
	must("client up", `for i in $(seq 100); do grep -q "Initialization Sequence Completed" /srv/ovpn/client.log && break; sleep 0.1; done
		grep -q "Initialization Sequence Completed" /srv/ovpn/client.log`)

	// Through VPP to the LAN, as the policy allows.
	start := time.Now()
	if out := must("vpn to lan", "ip netns exec h2 nc -w 3 10.0.1.2 5002 </dev/null"); out != "hi-from-lan" {
		t.Fatalf("vpn → lan: %q", out)
	}
	t.Logf("vpn → lan through VPP in %v", time.Since(start).Round(time.Millisecond))
	if out := must("ping", "ip netns exec h2 ping -c 5 -i 0.2 -W 1 10.0.1.2 | tail -1"); !strings.Contains(out, "rtt") {
		t.Fatalf("ping through the tunnel: %s", out)
	} else {
		t.Logf("ping vpn → lan: %s", out)
	}
	// VPP received it on its TUN tap (VPP's name for it; ovpn0 is the agent's tag).
	if out := must("counters", "vppctl show interface tun4087"); !strings.Contains(out, "rx packets") {
		t.Fatalf("ovpn0 (tun4087) counters:\n%s", out)
	}
	// No lan → vpn rule: h1 cannot open a connection to the client.
	must("listener", "(ip netns exec h2 sh -c 'echo hi-from-vpn | nc -l -N -s "+virtual.String()+" -p 5003' >/dev/null 2>&1 &); sleep 0.3")
	if out, err := sh("ip netns exec h1 nc -w 2 " + virtual.String() + " 5003 </dev/null"); err == nil && strings.Contains(out, "hi-from-vpn") {
		t.Fatal("lan → vpn passed without a rule")
	}
	// The agent turned forwarding on for the pair (a new namespace inherits the host's
	// settings, so all.forwarding is the host's; the filter's forward chain is the guard).
	if out := must("sysctl", "ip netns exec dataplane sysctl -n net.ipv4.conf.ovpn0.forwarding net.ipv4.conf.gc-ovpn0.forwarding net.ipv4.conf.ovpn0.rp_filter"); out != "1\n1\n2" {
		t.Fatalf("forwarding (ovpn0, gc-ovpn0), rp_filter: %q", out)
	}

	// Removed: the interface, the rules and the tun go.
	stop()
	<-done
	must("stop", "pkill -x openvpn; for i in $(seq 50); do pgrep -x openvpn >/dev/null || break; sleep 0.1; done")
	if err := r.Apply(ctx, &appconfig.Config{Network: cfg.Network}, nil); err != nil {
		t.Fatal(err)
	}
	if out := must("gone", "ip netns exec dataplane ip -o link; ip netns exec dataplane ip rule"); strings.Contains(out, "ovpn0") {
		t.Fatalf("left behind:\n%s", out)
	}
}
