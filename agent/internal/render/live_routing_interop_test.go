package render_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/learned"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// interopImage holds FRR and BIRD (tools/vpp-dev/routing-interop).
const interopImage = "gencore-routing-interop"

// TestLiveRoutingInteropBIRD tests the appliance's routing against BIRD 2, a BGP, OSPF and BFD
// implementation independent of FRR (QA-03, ADR-0178). FRR runs the frr.conf the agent renders,
// in the dev VPP's data-plane namespace as on the appliance, so its routes reach VPP through
// linux-cp. BIRD runs in h2, the Internet side, with the networks 172.31.77.0/24 and
// 172.31.88.0/24 behind it.
//
//   - eBGP with TCP-MD5 and BFD: BIRD's route reaches VPP's FIB, the appliance announces only
//     its own network, the LAN reaches BIRD's network and back; when the link fails, BFD takes
//     the route out of VPP within 3 s, and it comes back with the link.
//   - OSPF area 0 with BFD: the adjacency forms, BIRD's stub network reaches VPP's FIB, the
//     LAN reaches it, and the appliance's passive LAN reaches BIRD.
//
// Needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (tools/vpp-dev), Docker and root.
func TestLiveRoutingInteropBIRD(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	run := func(stdin, name string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return strings.TrimSpace(out.String()), err
	}
	sh := func(script string) (string, error) { return run("", "docker", "exec", ctr, "sh", "-c", script) }
	must := func(what, script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", what, err, out)
		}
		return out
	}
	if out, err := run("", "docker", "build", "-q", "-t", interopImage, "../../../tools/vpp-dev/routing-interop"); err != nil {
		t.Fatalf("building the interop image: %v\n%s", err, out)
	}
	pid, err := run("", "docker", "inspect", "-f", "{{.State.Pid}}", ctr)
	if err != nil {
		t.Fatalf("VPP container: %v %s", err, pid)
	}
	netns := func(name string) string { return "/proc/" + pid + "/root/run/netns/" + name }

	// Two helper containers from the interop image, in the host's PID namespace so that they
	// can enter the VPP container's namespaces: FRR for the appliance, BIRD for h2.
	const frrName, birdName = "gc-interop-frr", "gc-interop-bird"
	for _, c := range []string{frrName, birdName} {
		_, _ = run("", "docker", "rm", "-f", c)
		if out, err := run("", "docker", "run", "-d", "--rm", "--privileged", "--pid=host", "--name", c, interopImage); err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", frrName, "nsenter", "--net="+netns("dataplane"), "/usr/lib/frr/frrinit.sh", "stop").Run()
		_ = exec.Command("docker", "rm", "-f", frrName, birdName).Run()
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", "for p in bgp ospf; do ip -n dataplane route flush proto $p; done").Run()
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip -n h2 link del gcstub 2>/dev/null; ip -n h2 link set veth-bp up
			ip -n h2 route flush proto bird 2>/dev/null; ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp; true`).Run()
	})
	frr := func(script string) (string, error) {
		return run("", "docker", "exec", frrName, "nsenter", "--net="+netns("dataplane"), "sh", "-c", script)
	}
	bird := func(script string) (string, error) {
		return run("", "docker", "exec", birdName, "nsenter", "--net="+netns("h2"), "sh", "-c", script)
	}

	// h1 on the LAN behind the appliance; h2 the neighbor router, its networks on a dummy link.
	// h2 has no route to the LAN but what it learns.
	must("hosts", `set -e
		for p in bgp ospf; do ip -n dataplane route flush proto $p 2>/dev/null || true; done
		ip -n h2 link del gcstub 2>/dev/null || true; ip -n h2 link set veth-bp up
		ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp
		ip -n h1 addr add 10.0.1.2/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1
		ip -n h2 addr add 10.0.2.2/24 dev veth-bp; ip -n h2 route del default 2>/dev/null || true
		ip -n h2 link add gcstub type dummy; ip -n h2 link set gcstub up
		ip -n h2 addr add 172.31.77.1/24 dev gcstub; ip -n h2 addr add 172.31.88.1/24 dev gcstub`)

	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Disconnect)
	vpp, err := vpprender.NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &appconfig.Config{}
	const md5 = "an-md5-key-for-bgp"
	secrets := map[string]string{"secret://bgp": md5}
	// The routes FRR learned join their zones, read as the agent reads them (ADR-0048).
	routes := learned.New("dataplane")
	routes.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "docker", append([]string{"exec", ctr, name}, args...)...).Output()
	}
	r := vpprender.New(vpprender.Options{Ports: map[string]vpprender.Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Secret:    func(ref string) (string, error) { return secrets[ref], nil },
		Dataplane: func() (vpprender.Dataplane, error) { return vpp, nil },
		Learned:   routes.Routes})
	// learn does what the agent does when the learned routes change: commit again.
	learn := func() {
		t.Helper()
		if _, err := routes.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	// Cleanups run last first: FRR stops and its routes leave before the interfaces go.
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", frrName, "nsenter", "--net="+netns("dataplane"), "/usr/lib/frr/frrinit.sh", "stop").Run()
	})
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	cfg.System.Hostname = "gencore-interop"
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
			{ID: "2", Name: "neighbor in", Enabled: true, From: []string{"wan"}, To: []string{"lan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}

	diag := func() string {
		a, _ := frr(`vtysh -c 'show bgp summary' -c 'show ip ospf neighbor' -c 'show bfd peers brief' -c 'show ip route' 2>&1`)
		b, _ := sh(`vppctl show ip fib 172.31.0.0/16 2>&1 | head -30`)
		c, _ := bird(`birdc show protocols all 2>&1 | head -60; ip route; tail -20 /tmp/bird.log 2>/dev/null`)
		return "== appliance FRR\n" + a + "\n== VPP\n" + b + "\n== BIRD\n" + c
	}
	waitFor := func(what string, limit time.Duration, ok func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for time.Since(start) < limit {
			if ok() {
				return time.Since(start)
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("%s (after %s):\n%s", what, limit, diag())
		return 0
	}
	inFIB := func(prefix string) bool {
		out, err := sh("vppctl show ip fib " + prefix)
		// A resolved path through the neighbor, not a leftover drop entry.
		return err == nil && strings.Contains(out, prefix) && strings.Contains(out, "ipv4 via 10.0.2.2")
	}
	ping := func(ns, src, dst string) bool {
		_, err := sh(fmt.Sprintf("ip netns exec %s ping -c1 -W1 -I %s %s", ns, src, dst))
		return err == nil
	}
	// startFRR commits cfg to VPP and (re)starts FRR with the configuration the agent renders for
	// it, with the daemons the appliance enables.
	startFRR := func() {
		t.Helper()
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		out, err := render.FRR{}.Render(&render.Context{Config: cfg, Secret: func(ref string) (string, error) { return secrets[ref], nil },
			Net: render.NewNetInfo(cfg)})
		if err != nil || len(out.Files) != 1 {
			t.Fatalf("render frr.conf: %v %+v", err, out)
		}
		if o, err := run(string(out.Files[0].Content), "docker", "exec", "-i", frrName, "sh", "-c", `set -e
			cat > /etc/frr/frr.conf; chown frr:frr /etc/frr/frr.conf; chmod 640 /etc/frr/frr.conf
			sed -i -e 's/^bgpd=no/bgpd=yes/' -e 's/^ospfd=no/ospfd=yes/' -e 's/^bfdd=no/bfdd=yes/' /etc/frr/daemons`); err != nil {
			t.Fatalf("frr.conf: %v %s", err, o)
		}
		if o, err := frr(`/usr/lib/frr/frrinit.sh stop >/dev/null 2>&1; /usr/lib/frr/frrinit.sh start`); err != nil {
			t.Fatalf("starting FRR: %v %s\n%s", err, o, out.Files[0].Content)
		}
	}
	startBIRD := func(conf string) {
		t.Helper()
		if o, err := run(conf, "docker", "exec", "-i", birdName, "sh", "-c", "cat > /etc/bird/bird.conf"); err != nil {
			t.Fatalf("bird.conf: %v %s", err, o)
		}
		if o, err := bird(`birdc down >/dev/null 2>&1; for i in $(seq 50); do pgrep -x bird >/dev/null || break; sleep 0.1; done
			ip route flush proto bird 2>/dev/null; rm -f /tmp/bird.log
			mkdir -p /run/bird; bird -c /etc/bird/bird.conf -u root && for i in $(seq 50); do birdc show status >/dev/null 2>&1 && break; sleep 0.1; done`); err != nil {
			t.Fatalf("starting BIRD: %v %s", err, o)
		}
	}
	const birdCommon = `router id 10.0.2.2;
log "/tmp/bird.log" all;
protocol device {}
protocol direct { ipv4; interface "gcstub"; }
# Learned routes into h2's kernel, so that replies to the LAN find their way.
protocol kernel { ipv4 { import none; export where source ~ [ RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]; }; }
protocol bfd { interface "veth-bp" { min rx interval 300 ms; min tx interval 300 ms; multiplier 3; }; }
`

	// 1. eBGP, TCP-MD5 and BFD.
	cfg.Network.Routing.BGP = &appconfig.BGP{ASN: 65001, RouterID: "10.0.2.1", Networks: []string{"10.0.1.0/24"},
		Neighbors: []appconfig.BGPNeighbor{{Address: "10.0.2.2", RemoteASN: 65002, Password: "secret://bgp", BFD: true}}}
	startBIRD(birdCommon + `protocol bgp gencore {
  local 10.0.2.2 as 65002;
  neighbor 10.0.2.1 as 65001;
  password "` + md5 + `";
  bfd on;
  ipv4 { import all; export where net = 172.31.77.0/24; };
}
`)
	if inFIB("172.31.77.0/24") {
		t.Fatalf("BIRD's network is in VPP's FIB before FRR started:\n%s", diag())
	}
	startFRR()
	took := waitFor("BIRD's network not in VPP's FIB through BGP", 90*time.Second, func() bool { return inFIB("172.31.77.0/24") })
	t.Logf("BGP route in VPP after %s", took.Round(100*time.Millisecond))
	waitFor("BIRD did not learn the appliance's LAN", 30*time.Second, func() bool {
		out, _ := bird("birdc show route for 10.0.1.2 protocol gencore")
		return strings.Contains(out, "10.0.1.0/24")
	})
	if out, _ := bird("birdc show route protocol gencore"); strings.Count(out, "/") != 1 {
		t.Errorf("the appliance announces more than its own network:\n%s", out)
	}
	learn()
	waitFor("the LAN does not reach BIRD's network", 30*time.Second, func() bool { return ping("h1", "10.0.1.2", "172.31.77.1") })
	waitFor("BFD session with BIRD not up", 30*time.Second, func() bool {
		out, _ := frr(`vtysh -c 'show bfd peers brief'`)
		return strings.Contains(out, "10.0.2.2") && strings.Contains(out, "up")
	})
	// The link fails: BFD (3 × 300 ms) takes the route out long before BGP's hold time (180 s).
	must("link down", "ip -n h2 link set veth-bp down")
	took = waitFor("BGP route still in VPP 3 s after the link failed", 3*time.Second, func() bool { return !inFIB("172.31.77.0/24") })
	t.Logf("BGP route withdrawn %s after the link failed", took.Round(100*time.Millisecond))
	learn()
	must("link up", "ip -n h2 link set veth-bp up")
	waitFor("BGP route not back after the link returned", 90*time.Second, func() bool { return inFIB("172.31.77.0/24") })
	learn()
	waitFor("the LAN does not reach BIRD's network after the link returned", 30*time.Second, func() bool { return ping("h1", "10.0.1.2", "172.31.77.1") })

	// 2. OSPF area 0 with BFD on the WAN, the LAN passive.
	cfg.Network.Routing.BGP = nil
	cfg.Network.Routing.OSPF = &appconfig.OSPF{RouterID: "10.0.2.1",
		Areas: []appconfig.OSPFArea{{ID: "0", Interfaces: []string{"eth2"}, Passive: []string{"eth1"}, BFD: true}}}
	startBIRD(birdCommon + `protocol ospf v2 gencore {
  ipv4 { import all; export none; };
  area 0 {
    interface "veth-bp" { type broadcast; bfd on; };
    interface "gcstub" { stub yes; };
  };
}
`)
	startFRR()
	// A broadcast network waits up to the dead interval (40 s) before electing a router.
	took = waitFor("OSPF: BIRD's network not in VPP's FIB", 120*time.Second, func() bool { return inFIB("172.31.88.0/24") })
	t.Logf("OSPF route in VPP after %s", took.Round(100*time.Millisecond))
	if out, _ := frr(`vtysh -c 'show ip ospf neighbor'`); !strings.Contains(out, "Full") {
		t.Errorf("OSPF adjacency not Full:\n%s", out)
	}
	waitFor("BIRD did not learn the appliance's passive LAN over OSPF", 60*time.Second, func() bool {
		out, _ := bird("birdc show route for 10.0.1.2 protocol gencore")
		return strings.Contains(out, "10.0.1.0/24")
	})
	learn()
	waitFor("the LAN does not reach BIRD's OSPF network", 30*time.Second, func() bool { return ping("h1", "10.0.1.2", "172.31.88.1") })
	waitFor("BFD session for OSPF not up", 30*time.Second, func() bool {
		out, _ := frr(`vtysh -c 'show bfd peers brief'`)
		return strings.Contains(out, "10.0.2.2") && strings.Contains(out, "up")
	})

	// 3. The WAN interface leaves the configuration while FRR holds routes over it. The routes
	// must leave VPP with it: a leftover entry would drop traffic to BIRD's network instead of
	// letting it follow another route.
	rest := &appconfig.Config{}
	rest.System = cfg.System
	rest.Network.Interfaces = cfg.Network.Interfaces[:1]
	rest.Policy = &policy.Policy{SchemaVersion: 1, Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, rest, nil); err != nil {
		t.Fatal(err)
	}
	waitFor("OSPF route left in VPP after its interface was removed", 10*time.Second, func() bool {
		out, err := sh("vppctl show ip fib 172.31.88.0/24")
		return err == nil && !strings.Contains(out, "172.31.88.0/24")
	})
	if out, err := frr(`/usr/lib/frr/frrinit.sh stop`); err != nil {
		t.Logf("stopping FRR: %v %s", err, out)
	}
}
