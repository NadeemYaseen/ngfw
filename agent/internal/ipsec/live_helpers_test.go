package ipsec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// startAppliance runs the appliance's IPsec side in the dev VPP container, as the appliance does
// (ADR-0077): charon with the shipped configuration in the data-plane namespace, its VICI socket
// on the shared volume; the renderer applying cfg; and the service that loads charon and copies
// its SAs into VPP. Everything is undone when the test ends.
func startAppliance(t *testing.T, ctx context.Context, ctr, sock string, must func(what, script string) string,
	secrets map[string]string, cfg *appconfig.Config) (*vpprender.GoVPP, *vpprender.Renderer, *Service, memStore) {
	t.Helper()
	pid, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", ctr).Output()
	if err != nil {
		t.Fatal(err)
	}
	nsPath := "/proc/" + strings.TrimSpace(string(pid)) + "/root/run/netns/dataplane"
	runDir := filepath.Dir(sock) // the container's /run/vpp volume, seen from here

	conf, err := os.ReadFile("../../../engines/strongswan/gencore.conf")
	if err != nil {
		t.Fatal(err)
	}
	appConf := strings.Replace(string(conf), "unix:///run/charon.vici", "unix:///run/vpp/charon.vici", 1)
	// No journal in the container: log to a file.
	appConf = strings.Replace(appConf, "  journal {", "  filelog {\n    app {\n      path = /srv/gc-ipsec/app/charon.log\n      flush_line = yes\n      default = 1\n      ike = 2\n      knl = 2\n    }\n  }\n  journal {", 1)
	must("charon config", "mkdir -p /srv/gc-ipsec/app /srv/gc-ipsec/peer && cat > /srv/gc-ipsec/app/strongswan.conf <<'EOF'\n"+appConf+"\nEOF")
	must("charon", `rm -f /run/vpp/charon.vici /srv/gc-ipsec/app/charon.log /srv/gc-ipsec/peer/charon.log; (ip netns exec dataplane env STRONGSWAN_CONF=/srv/gc-ipsec/app/strongswan.conf /usr/sbin/charon-systemd >/srv/gc-ipsec/app/log 2>&1 &)
		for i in $(seq 50); do [ -S /run/vpp/charon.vici ] && break; sleep 0.1; done; [ -S /run/vpp/charon.vici ]`)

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
		Secret:    func(ref string) (string, error) { return secrets[ref], nil },
		Dataplane: func() (vpprender.Dataplane, error) { return vpp, nil },
		// charon's packets leave through the namespace's kernel routes (DP-14).
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(nsPath, want, rules)
		}})
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}

	store := memStore{}
	svc := New(Options{Socket: filepath.Join(runDir, "charon.vici"), Kernel: XFRM{Netns: nsPath}, Plan: r.IPsec,
		VPP: func() (Dataplane, error) { return vpp, nil }, Secrets: store, Interval: time.Second, Poll: 200 * time.Millisecond, Retry: 2 * time.Second})
	sctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { svc.Run(sctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	return vpp, r, svc, store
}
