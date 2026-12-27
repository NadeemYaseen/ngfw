package vpprender

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/pppoesrv"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLivePPPoEServer runs the PPPoE server end to end (DP-17, ADR-0092): the renderer's anchor
// and control tap, pppoe-server with the files the engine renders and the installed hook, the
// agent's RADIUS service in the container's data-plane namespace, and the sessions in VPP.
// Subscribers dial from test host h1 behind eth1 with pppd (CHAP, then MS-CHAPv2), reach h2
// behind eth2 masqueraded, reach the appliance and are reached by it; then an operator
// disconnect and a disabled user end sessions. Then subscriber management (DP-21, ADR-0093):
// traffic over a daily quota moves alice to a slower profile in her session; without the
// slower profile she redials into notice mode, where every name resolves to the notice page and
// nothing else is reached; accounting records the sessions. It needs GENCORE_VPP_SOCKET and
// GENCORE_VPP_CONTAINER and a VPP whose pppoe plugin carries patches 0002 and 0009
// (GC_VPP_PLUGIN_OVERRIDES before the CI build has them).
func TestLivePPPoEServer(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return out
	}
	cp := func(local, remote string) {
		t.Helper()
		must("mkdir -p " + filepath.Dir(remote))
		if b, err := exec.CommandContext(ctx, "docker", "cp", local, ctr+":"+remote).CombinedOutput(); err != nil {
			t.Fatalf("docker cp %s: %v %s", remote, err, b)
		}
	}
	pidOut, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Pid}}", ctr).Output()
	if err != nil {
		t.Fatal(err)
	}
	root := "/proc/" + strings.TrimSpace(string(pidOut)) + "/root"
	stopAll := "pkill -x pppoe-server; pkill -x pppd; pkill -x nc; rm -rf /run/gencore/pppoe-server; true"
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", stopAll).Run() })
	// The namespace's loopback is up, as vpp.service's drop-in brings it up on the appliance.
	must(stopAll + "; sleep 1; ip -n dataplane link set lo up; : > /tmp/pppd-srv.log; : > /tmp/pppd-sub.log")

	// The hook and the dictionary, as static-setup installs them.
	cp(filepath.Join("..", "..", "..", "engines", "pppoe", "pppoe-server-hook"), "/usr/lib/gencore/pppoe-server-hook")
	cp(filepath.Join("..", "..", "..", "engines", "pppoe", "radius-dictionary"), "/usr/share/gencore/pppoe/radius-dictionary")
	must(`chmod 0755 /usr/lib/gencore/pppoe-server-hook
		ln -sf pppoe-server-hook /usr/lib/gencore/pppoe-server-up; ln -sf pppoe-server-hook /usr/lib/gencore/pppoe-server-down`)

	// The appliance: subscribers on eth1, the internet (h2) on eth2.
	var mu sync.Mutex
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1"},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Network.PPPoEServer = &appconfig.PPPoEServer{Name: "subs", Interfaces: []string{"eth1"}, Address: "100.64.255.1", ACName: "gencore-lab",
		DirectoryGroups: []string{"*"}, DefaultProfile: "home", Profiles: []appconfig.PPPoEProfile{{Name: "home", Pool: "100.64.0.0/24", DNS: []string{"100.64.255.1"}}}}
	cfg.Identity = &appconfig.Identity{Users: []appconfig.NetworkUser{
		{Name: "alice", Password: "secret://u-alice", Services: []string{appconfig.ServicePPPoE}},
		{Name: "bob", Password: "secret://u-bob", PPPoEAddress: "100.64.0.77"},
	}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "subs", Interfaces: []string{"subs"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{{ID: "1", Name: "subs out", Enabled: true, From: []string{"subs"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		NATRules: []policy.NATRule{{ID: "n1", Name: "masq", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "subs", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	running := func() *appconfig.Config {
		mu.Lock()
		defer mu.Unlock()
		return cfg
	}
	passwords := map[string]string{"secret://u-alice": "alice's pw", "secret://u-bob": "b0b"}

	// The sessions' counters, as the agent reads them (ADR-0093 §2).
	stats := vppconn.NewStats(filepath.Join(filepath.Dir(os.Getenv("GENCORE_VPP_SOCKET")), "stats.sock"))
	t.Cleanup(stats.Close)
	counters := func() map[uint16]pppoesrv.Counters {
		cs, err := stats.InterfaceCounters(ctx)
		if err != nil {
			return nil
		}
		out := map[uint16]pppoesrv.Counters{}
		for _, c := range cs {
			if _, id, ok := ParseSessionInterface(vpp.Name(c.Index)); ok {
				out[id] = pppoesrv.Counters{In: c.RxBytes, Out: c.TxBytes}
			}
		}
		return out
	}

	// The agent's RADIUS service, in the container's data-plane namespace.
	svc := pppoesrv.New(pppoesrv.Options{Config: running, Counters: counters, StateDir: t.TempDir(),
		Secret: func(ref string) (string, error) { return passwords[ref], nil },
		Netns:  root + "/run/netns/dataplane", Dir: root + pppoesrv.DefaultDir,
		Probe: pppoe.NetnsProbe{Path: root + "/run/netns/dataplane"},
		Alive: func(pid int) bool { _, err := sh("kill -0 " + strconv.Itoa(pid)); return err == nil },
		Kill:  func(pid int) error { _, err := sh("kill " + strconv.Itoa(pid)); return err }})
	sctx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	served := make(chan error, 1)
	go func() { served <- svc.Serve(sctx) }()
	go svc.ServeNotice(sctx)

	sessions := func() []PPPoEServerSession {
		var out []PPPoEServerSession
		for _, s := range svc.Sessions() {
			out = append(out, PPPoEServerSession{ID: s.ID, MAC: s.MAC, Address: s.Address, Profile: s.Profile, Notice: s.Notice != ""})
		}
		return out
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }, PPPoEServer: sessions,
		// The pools' routes reach the kernel, for the appliance's own traffic (DP-14).
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(root+"/run/netns/dataplane", want, rules)
		}})
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	must("ip -n dataplane link show " + PPPoEServerHostIf + " && ip -n dataplane link show subs")
	if got := must("vppctl -s /run/vpp/cli.sock show pppoe control-plane"); !strings.Contains(got, "host-veth-a served by control plane") {
		t.Fatalf("control plane: %s", got)
	}

	// pppoe-server with the rendered files.
	eng := render.PPPoEServer{Secret: svc.RadiusSecret, AuthPort: pppoesrv.AuthPort, AcctPort: pppoesrv.AcctPort, Device: PPPoEServerHostIf}
	out, err := eng.Render(&render.Context{Config: cfg})
	if err != nil || !out.Enabled {
		t.Fatalf("render: %v %+v", err, out)
	}
	dir := t.TempDir()
	var args string
	for k, f := range out.Files {
		local := filepath.Join(dir, strconv.Itoa(k))
		if strings.HasSuffix(f.Path, "/options") { // the subscribers' pppd logs for the failure report
			f.Content = append(f.Content, "debug\nlogfile /tmp/pppd-srv.log\n"...)
		}
		if err := os.WriteFile(local, f.Content, 0o600); err != nil {
			t.Fatal(err)
		}
		cp(local, f.Path)
		if strings.HasSuffix(f.Path, "/args") {
			args = strings.TrimSpace(strings.TrimPrefix(string(f.Content[strings.Index(string(f.Content), "PPPOE_SERVER_ARGS="):]), "PPPOE_SERVER_ARGS="))
		}
	}
	must("mkdir -p /run/gencore/pppoe-server && ip netns exec dataplane pppoe-server " + args)

	// Subscribers: pppd in h1 over veth-ap. TCP leaves h1 with complete checksums (see TestLivePPPoE).
	must("ip netns exec h1 ethtool -K veth-ap tx off >/dev/null; ip -n h1 addr flush dev veth-ap; ip -n h1 route flush table main")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "ip", "netns", "exec", "h1", "ethtool", "-K", "veth-ap", "tx", "on").Run()
	})
	dial := func(user, pw, refuse string) {
		t.Helper()
		if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "h1", "pppd", "plugin", "pppoe.so", "nic-veth-ap",
			"user", user, "password", pw, "noauth", "noipdefault", "defaultroute", "nodetach", "unit", "9", "mtu", "1492", "mru", "1492",
			refuse, "noccp", "novj", "noipv6", "lcp-echo-interval", "5", "lcp-echo-failure", "3", "logfile", "/tmp/pppd-sub.log").CombinedOutput(); err != nil {
			t.Fatalf("pppd: %v %s", err, b)
		}
	}
	wait := func(stage string, ok func(map[string]pppoesrv.Session) bool) map[string]pppoesrv.Session {
		t.Helper()
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if svc.Refresh() {
				if _, err := r.Resync(ctx); err != nil {
					t.Fatalf("%s: resync: %v", stage, err)
				}
			}
			if s := svc.Sessions(); ok(s) {
				return s
			}
			time.Sleep(500 * time.Millisecond)
		}
		select {
		case err := <-served:
			t.Errorf("RADIUS service ended: %v", err)
		default:
		}
		log, _ := sh("tail -30 /tmp/pppd-sub.log; echo ---; tail -40 /tmp/pppd-srv.log; ls -la /run/gencore/pppoe-server; ip netns exec dataplane cat /proc/net/pppoe; vppctl -s /run/vpp/cli.sock show pppoe session")
		t.Fatalf("%s: sessions %v errors %v\n%s", stage, svc.Sessions(), svc.Errors(), log)
		return nil
	}
	one := func(s map[string]pppoesrv.Session) (pppoesrv.Session, string) {
		for k, x := range s {
			return x, k
		}
		return pppoesrv.Session{}, ""
	}

	dial("alice", "alice's pw", "refuse-pap")
	s, iface := one(wait("CHAP dial", func(m map[string]pppoesrv.Session) bool { return len(m) == 1 }))
	t.Logf("alice: session %d on %s, %s from %s, profile %s", s.ID, iface, s.Address, s.MAC, s.Profile)
	if s.User != "alice" || !netip.MustParsePrefix("100.64.0.0/24").Contains(s.Address) || s.Profile != "home" {
		t.Fatalf("session %+v", s)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("VPP drifted after the session came: %v\n%s", err, plan(ops))
	}
	vs := must("vppctl -s /run/vpp/cli.sock show pppoe session")
	if !strings.Contains(vs, "client-ip "+s.Address.String()) || !strings.Contains(vs, "session-id "+strconv.Itoa(int(s.ID))) {
		t.Fatalf("VPP sessions: %s", vs)
	}
	// The subscriber's side: address, DNS from the profile, a default route through the session.
	if a := must("ip -n h1 -4 -o addr show dev ppp9"); !strings.Contains(a, "inet "+s.Address.String()+" peer 100.64.255.1/32") {
		t.Errorf("subscriber address: %s", a)
	}
	pingFrom := func(ns, to string) bool {
		_, err := sh("ip netns exec " + ns + " ping -c2 -W1 " + to)
		return err == nil
	}
	if !pingFrom("h1", "10.0.2.2") || !tcp("h1", "10.0.2.2", "5001") {
		t.Error("subscriber → internet through the session failed")
	}
	ns, err := vpp.NATSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	masq := false
	for _, n := range ns {
		masq = masq || (n.Inside.Addr() == s.Address && n.Outside.Addr().String() == "10.0.2.1")
	}
	if !masq {
		t.Errorf("subscriber not masqueraded: %+v", ns)
	}
	// The appliance and the subscriber reach each other through the anchor's pair.
	if k := must("ip -n dataplane route show proto 247"); !strings.Contains(k, "100.64.0.0/24 dev subs") {
		t.Errorf("kernel pool route missing: %q", k)
	}
	if !pingFrom("dataplane", s.Address.String()) {
		dump, _ := sh(`vppctl -s /run/vpp/cli.sock clear trace; vppctl -s /run/vpp/cli.sock trace add virtio-input 20; vppctl -s /run/vpp/cli.sock trace add af-packet-input 20
			ip netns exec dataplane ping -c1 -W1 ` + s.Address.String() + `; vppctl -s /run/vpp/cli.sock show trace max 20; vppctl -s /run/vpp/cli.sock show ip fib ` + s.Address.String() + `/32
			vppctl -s /run/vpp/cli.sock show lcp; vppctl -s /run/vpp/cli.sock show ip punt redirect; ip -n dataplane route get ` + s.Address.String())
		t.Errorf("appliance → subscriber ping failed\n%s", dump)
	}
	if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane", "sh", "-c",
		"echo hi | nc -l -p 5002 -s 100.64.255.1 -N >/dev/null 2>&1").CombinedOutput(); err != nil {
		t.Fatalf("listener: %v %s", err, b)
	}
	time.Sleep(300 * time.Millisecond)
	if !tcp("h1", "100.64.255.1", "5002") {
		t.Error("subscriber → appliance tcp failed (punt to the anchor's host side)")
	}

	// The operator disconnects the session: pppd ends, VPP forgets it.
	if err := svc.Disconnect(iface); err != nil {
		t.Fatal(err)
	}
	wait("disconnect", func(m map[string]pppoesrv.Session) bool { return len(m) == 0 })
	if vs := must("vppctl -s /run/vpp/cli.sock show pppoe session"); strings.Contains(vs, "client-ip") {
		t.Errorf("VPP kept the session: %s", vs)
	}
	must("pkill -x pppd; true")
	wait("client gone", func(m map[string]pppoesrv.Session) bool { return len(m) == 0 })

	// bob with MS-CHAPv2 gets his static address; disabling him ends the session.
	time.Sleep(time.Second)
	dial("bob", "b0b", "refuse-chap")
	s, _ = one(wait("MS-CHAPv2 dial", func(m map[string]pppoesrv.Session) bool { return len(m) == 1 }))
	if s.User != "bob" || s.Address.String() != "100.64.0.77" {
		t.Fatalf("bob: %+v", s)
	}
	if !pingFrom("h1", "10.0.2.2") {
		t.Error("bob → internet failed")
	}
	mu.Lock()
	next := *cfg
	id := *cfg.Identity
	id.Users = append([]appconfig.NetworkUser(nil), cfg.Identity.Users...)
	id.Users[1].Disabled = true
	next.Identity = &id
	cfg = &next
	mu.Unlock()
	wait("revocation", func(m map[string]pppoesrv.Session) bool { return len(m) == 0 })

	// A wrong password is refused.
	must("pkill -x pppd; true")
	time.Sleep(time.Second)
	dial("alice", "wrong", "refuse-pap")
	time.Sleep(6 * time.Second)
	if svc.Refresh(); len(svc.Sessions()) != 0 {
		t.Errorf("a wrong password was admitted: %v", svc.Sessions())
	}
	if l, _ := sh("cat /tmp/pppd-sub.log"); !strings.Contains(l, "failed") {
		t.Logf("client log:\n%s", l)
	}

	// Subscriber management (DP-21): a 1 MB daily quota on home, over it the slow profile.
	must("pkill -x pppd; true")
	wait("before quotas", func(m map[string]pppoesrv.Session) bool { return len(m) == 0 })
	setServer := func(f func(*appconfig.PPPoEServer)) {
		t.Helper()
		mu.Lock()
		next := *cfg
		srv := *cfg.Network.PPPoEServer
		srv.Profiles = append([]appconfig.PPPoEProfile(nil), srv.Profiles...)
		f(&srv)
		next.Network.PPPoEServer = &srv
		cfg = &next
		mu.Unlock()
		if err := r.Apply(ctx, running(), nil); err != nil {
			t.Fatal(err)
		}
	}
	setServer(func(s *appconfig.PPPoEServer) {
		s.NoticeAddress, s.NoticeMessage = "100.64.255.2", "Renew at the Gencore shop"
		s.Profiles[0].Quota, s.Profiles[0].OverQuotaProfile = &appconfig.PPPoEQuota{DailyMB: 1}, "slow"
		s.Profiles = append(s.Profiles, appconfig.PPPoEProfile{Name: "slow", Pool: "100.65.0.0/24", DownloadKbps: 2000, UploadKbps: 2000})
	})
	time.Sleep(time.Second)
	dial("alice", "alice's pw", "refuse-pap")
	s, _ = one(wait("quota dial", func(m map[string]pppoesrv.Session) bool { return len(m) == 1 }))
	if s.Profile != "home" || s.Notice != "" {
		t.Fatalf("before the quota: %+v", s)
	}
	// About 1.7 MB through the session.
	must("ip netns exec h1 ping -q -c 600 -i 0.005 -s 1400 10.0.2.2 >/dev/null")
	s, _ = one(wait("moved to slow", func(m map[string]pppoesrv.Session) bool {
		x, _ := one(m)
		return x.Profile == "slow"
	}))
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("VPP drifted after the move: %v\n%s", err, plan(ops))
	}
	if !pingFrom("h1", "10.0.2.2") {
		t.Error("the moved subscriber lost the internet")
	}
	// More connections than the ACL plugin clears in one pass (100 per timeout list): each of
	// them must end with notice mode (patch 0011), or it keeps reaching the internet.
	must("ip netns exec h1 bash -c 'for p in $(seq 20000 20299); do echo x > /dev/udp/10.0.2.2/$p; done'; true")
	u := svc.UsageReport()
	t.Logf("usage after the move: %+v", u)
	if len(u) == 0 || u[0].User != "alice" || u[0].DayBytes < 1_000_000 || u[0].Current != "slow" {
		t.Errorf("usage %+v", u)
	}

	// Without the slower profile, alice must redial into notice mode.
	setServer(func(s *appconfig.PPPoEServer) { s.Profiles[0].OverQuotaProfile = "" })
	wait("ended for notice mode", func(m map[string]pppoesrv.Session) bool { return len(m) == 0 })
	must("pkill -x pppd; true")
	time.Sleep(time.Second)
	dial("alice", "alice's pw", "refuse-pap")
	s, _ = one(wait("notice dial", func(m map[string]pppoesrv.Session) bool {
		x, _ := one(m)
		return x.Notice != ""
	}))
	if s.Notice != pppoesrv.NoticeQuotaDaily {
		t.Fatalf("notice session %+v", s)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("VPP drifted in notice mode: %v\n%s", err, plan(ops))
	}
	// The connections of the session before are gone: notice mode starts with none.
	live := func() string {
		out, _ := sh("sw=$(vppctl show int | awk '/^pppoe_session/{print $2; exit}'); " +
			"vppctl show acl-plugin sessions | grep -E \"^ +sw_if_index $sw:\" | sed 's/.*= *\\([0-9]*\\);.*/\\1/' | awk '{n+=$1} END {print n+0}'")
		return strings.TrimSpace(out)
	}
	for deadline := time.Now().Add(3 * time.Second); live() != "0" && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}
	if n := live(); n != "0" {
		t.Errorf("%s ACL sessions of the session before notice mode are still open", n)
	}
	if pingFrom("h1", "10.0.2.2") || tcp("h1", "10.0.2.2", "5001") {
		// What enforces notice mode (ADR-0093 §4): the session's ACLs, and one ping's path.
		dump, _ := sh("vppctl show acl-plugin interface; vppctl show acl-plugin acl | grep -E 'acl-index|applied'; " +
			"vppctl clear trace; vppctl trace add af-packet-input 4; ip netns exec h1 ping -c1 -W1 10.0.2.2 >/dev/null; vppctl show trace max 2")
		t.Errorf("a subscriber in notice mode reached the internet\n%s", dump)
	}
	// Any name resolves to the notice address, whose page says why (h1's resolver: the notice address).
	must("mkdir -p /etc/netns/h1 && echo 'nameserver 100.64.255.2' > /etc/netns/h1/resolv.conf")
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "rm", "-f", "/etc/netns/h1/resolv.conf").Run() })
	var page string
	for range 10 { // the notice server binds once the address reached the namespace
		if page, err = sh("ip netns exec h1 curl -s -m 3 http://www.example.com/"); err == nil && strings.Contains(page, "Renew") {
			break
		}
		time.Sleep(time.Second)
	}
	if !strings.Contains(page, "used today") || !strings.Contains(page, "Renew at the Gencore shop") {
		dump, _ := sh("ip -n dataplane -4 addr show subs; ip netns exec dataplane ss -lntup")
		t.Errorf("notice page: %v %q\n%s", err, page, dump)
	}

	// The accounting records of alice's quota sessions.
	must("pkill -x pppd; true")
	wait("notice session ended", func(m map[string]pppoesrv.Session) bool { return len(m) == 0 })
	rs, err := svc.Records(time.Now().Add(-time.Hour), time.Now().Add(time.Minute), "alice")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, x := range rs {
		kinds = append(kinds, x.Type+":"+x.Cause)
	}
	t.Logf("records %v", kinds)
	if j := strings.Join(kinds, " "); !strings.Contains(j, "stop:quota") || !strings.HasSuffix(j, "start: stop:user-request") {
		t.Errorf("records %v", kinds)
	}
}
