package ipsec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveIPsec runs strongSwan in the dev VPP's data-plane namespace, as the appliance does
// (ADR-0077), against a peer in h3 behind h2 (the Internet side):
//   - a site-to-site connection with an ECP group and PFS (VPP's own IKEv2 could do neither),
//     the LAN reaching the branch network behind the peer;
//   - a road warrior with EAP-MSCHAPv2 and a pool address (the built-in clients' method), the
//     server authenticated by the certificate the agent issues, NAT-T forced;
//   - a rekey under traffic, a disconnect, and the removal of everything.
//
// Needs GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER (tools/vpp-dev, with strongSwan).
func TestLiveIPsec(t *testing.T) {
	sock, ctr := os.Getenv("GENCORE_VPP_SOCKET"), os.Getenv("GENCORE_VPP_CONTAINER")
	if sock == "" || ctr == "" {
		t.Skip("GENCORE_VPP_SOCKET and GENCORE_VPP_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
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
	if _, err := sh("command -v charon-systemd && test -e /usr/lib/ipsec/plugins/libstrongswan-eap-identity.so"); err != nil {
		t.Skip("strongSwan missing in the VPP container (rebuild tools/vpp-dev)")
	}
	pid, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", ctr).Output()
	if err != nil {
		t.Fatal(err)
	}
	nsPath := "/proc/" + strings.TrimSpace(string(pid)) + "/root/run/netns/dataplane"
	runDir := filepath.Dir(sock) // the container's /run/vpp volume, seen from here

	// Hosts: h1 on the LAN, h2 the Internet router, h3 the peer and road warrior behind it with
	// the branch network 192.168.60.0/24.
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "exec", ctr, "sh", "-c", `kill $(pgrep -x charon-systemd) 2>/dev/null; for i in $(seq 50); do pgrep -x charon-systemd >/dev/null || break; sleep 0.1; done
			ip netns del h3 2>/dev/null; ip -n h2 link del v3a 2>/dev/null; pkill -x nc
			ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp; true`).CombinedOutput()
	})
	must("hosts", `set -e
		kill $(pgrep -x charon-systemd) 2>/dev/null || true
		for i in $(seq 50); do pgrep -x charon-systemd >/dev/null || break; sleep 0.1; done
		ip netns del h3 2>/dev/null || true
		ip -n h2 link del v3a 2>/dev/null || true
		ip -n h1 addr flush dev veth-ap; ip -n h2 addr flush dev veth-bp
		ip -n h1 addr add 10.0.1.2/24 dev veth-ap; ip -n h1 route replace default via 10.0.1.1
		ip -n h2 addr add 10.0.2.2/24 dev veth-bp
		ip netns add h3
		ip link add v3a netns h2 type veth peer name v3b netns h3
		ip -n h2 addr add 10.0.3.1/24 dev v3a; ip -n h2 link set v3a up; ip netns exec h2 sysctl -qw net.ipv4.ip_forward=1
		ip -n h3 link set lo up; ip -n h3 addr add 10.0.3.2/24 dev v3b; ip -n h3 link set v3b up
		ip -n h3 route add default via 10.0.3.1
		ip -n h3 addr add 192.168.60.1/24 dev lo
		# Checksums finished on the veths: VPP encrypts what af_packet hands it as it is.
		for h in h1:veth-ap h2:veth-bp h2:v3a h3:v3b; do ip netns exec ${h%%:*} ethtool -K ${h#*:} tx off >/dev/null; done
		ip netns exec h1 sh -c 'while :; do echo hi | nc -l -N -p 5000 >/dev/null 2>&1; done' >/dev/null 2>&1 &
		true`)

	// The appliance's charon: the shipped configuration, its VICI socket on the shared volume.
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
	secrets := map[string]string{"secret://branch": "a-long-pre-shared-key-for-the-branch", "secret://alice": "Alice-Passw0rd",
		"secret://bob": "Bob-Passw0rd", "secret://carol": "Carol-Passw0rd", "secret://nu-dora": "Dora-Passw0rd"}
	r := vpprender.New(vpprender.Options{Ports: map[string]vpprender.Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Secret:    func(ref string) (string, error) { return secrets[ref], nil },
		Dataplane: func() (vpprender.Dataplane, error) { return vpp, nil },
		// charon's packets leave through the namespace's kernel routes (DP-14).
		HostRoutes: func(want []hostroute.Route, rules []hostroute.Rule) error {
			return hostroute.SyncNetns(nsPath, want, rules)
		}})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "0.0.0.0/0", NextHop: "10.0.2.2"}}
	cfg.VPN.IPsec = []appconfig.IPsecConnection{{Name: "branch", RemoteAddr: "10.0.3.2", PSK: "secret://branch", Interface: "ipsec0",
		LocalTS: []string{"10.0.1.0/24"}, RemoteTS: []string{"192.168.60.0/24"},
		IKEProposal: "aes256gcm16-prfsha384-ecp384", ESPProposal: "aes256gcm16-ecp384"}}
	cfg.VPN.IPsecRemoteAccess = &appconfig.IPsecRemoteAccess{Interface: "ipsec9", ServerName: "vpn.test", Pool: "10.97.0.0/24",
		DNS: []string{"10.0.1.1"}, Users: []appconfig.VPNUser{{Name: "alice", Password: "secret://alice"},
			{Name: "bob", Password: "secret://bob", Disabled: true}, {Name: "carol", Password: "secret://carol"}},
		DirectoryGroups: []string{"staff"}}
	// dora is a network user of the directory (ADR-0091), admitted by her group.
	cfg.Identity = &appconfig.Identity{Groups: []appconfig.NetworkGroup{{Name: "staff"}},
		Users: []appconfig.NetworkUser{{Name: "dora", Password: "secret://nu-dora", Groups: []string{"staff"}}}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}},
			{Name: "vpn", Interfaces: []string{"ipsec0", "ipsec9"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan", "vpn"}, Action: policy.ActionAllow},
			{ID: "2", Name: "vpn in", Enabled: true, From: []string{"vpn"}, To: []string{"lan"}, Action: policy.ActionAllow},
		},
		NATRules: []policy.NATRule{{ID: "n1", Name: "masq", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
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

	// The peer and road warrior: kernel IPsec in h3.
	ca, err := CACert(store)
	for i := 0; err != nil && i < 50; i++ { // the service creates the CA when it loads remote access
		time.Sleep(100 * time.Millisecond)
		ca, err = CACert(store)
	}
	if err != nil {
		t.Fatal(err)
	}
	peerConf := `charon-systemd {
  load_modular = no
  load = random drbg nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey kernel-netlink socket-default vici eap-identity eap-mschapv2 resolve updown
  filelog {
    peer {
      path = /srv/gc-ipsec/peer/charon.log
      default = 1
      ike = 2
    }
  }
  plugins {
    vici {
      socket = unix:///srv/gc-ipsec/peer/vici
    }
    resolve {
      file = /srv/gc-ipsec/peer/resolv.conf
    }
  }
}`
	swanctl := `connections {
  branch {
    version = 2
    local_addrs = 10.0.3.2
    remote_addrs = 10.0.2.1
    proposals = aes256gcm16-prfsha384-ecp384
    local {
      auth = psk
      id = 10.0.3.2
    }
    remote {
      auth = psk
      id = 10.0.2.1
    }
    children {
      net {
        local_ts = 192.168.60.0/24
        remote_ts = 10.0.1.0/24
        esp_proposals = aes256gcm16-ecp384
      }
    }
  }
  home {
    version = 2
    remote_addrs = 10.0.2.1
    vips = 0.0.0.0
    encap = yes
    proposals = aes256-sha256-modp2048
    local {
      auth = eap-mschapv2
      eap_id = alice
    }
    remote {
      auth = pubkey
      id = vpn.test
    }
    children {
      home {
        # Native clients ask for everything; the appliance narrows to its networks.
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256
      }
    }
  }

  bob {
    version = 2
    remote_addrs = 10.0.2.1
    vips = 0.0.0.0
    encap = yes
    proposals = aes256-sha256-modp2048
    local {
      auth = eap-mschapv2
      eap_id = bob
    }
    remote {
      auth = pubkey
      id = vpn.test
    }
    children {
      bob {
        # Native clients ask for everything; the appliance narrows to its networks.
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256
      }
    }
  }

  carol {
    version = 2
    remote_addrs = 10.0.2.1
    vips = 0.0.0.0
    encap = yes
    proposals = aes256-sha256-modp2048
    local {
      auth = eap-mschapv2
      eap_id = carol
    }
    remote {
      auth = pubkey
      id = vpn.test
    }
    children {
      carol {
        # Native clients ask for everything; the appliance narrows to its networks.
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256
      }
    }
  }

  dora {
    version = 2
    remote_addrs = 10.0.2.1
    vips = 0.0.0.0
    encap = yes
    proposals = aes256-sha256-modp2048
    local {
      auth = eap-mschapv2
      eap_id = dora
    }
    remote {
      auth = pubkey
      id = vpn.test
    }
    children {
      dora {
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256
      }
    }
  }

  mallory {
    version = 2
    remote_addrs = 10.0.2.1
    vips = 0.0.0.0
    encap = yes
    proposals = aes256-sha256-modp2048
    local {
      auth = eap-mschapv2
      eap_id = mallory
    }
    remote {
      auth = pubkey
      id = vpn.test
    }
    children {
      mallory {
        # Native clients ask for everything; the appliance narrows to its networks.
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256
      }
    }
  }
}
secrets {
  ike-branch {
    id = 10.0.2.1
    secret = "a-long-pre-shared-key-for-the-branch"
  }
  eap-alice {
    id = alice
    secret = "Alice-Passw0rd"
  }
  eap-bob {
    id = bob
    secret = "Bob-Passw0rd"
  }
  eap-carol {
    id = carol
    secret = "not-carols-password"
  }
  eap-dora {
    id = dora
    secret = "Dora-Passw0rd"
  }
  eap-mallory {
    id = mallory
    secret = "Mallory-Passw0rd"
  }
}`
	must("peer config", "mkdir -p /srv/gc-ipsec/peer/x509ca && cat > /srv/gc-ipsec/peer/strongswan.conf <<'EOF'\n"+peerConf+"\nEOF\ncat > /srv/gc-ipsec/peer/swanctl.conf <<'EOF'\n"+swanctl+"\nEOF\ncat > /srv/gc-ipsec/peer/x509ca/ca.pem <<'EOF'\n"+ca+"\nEOF")
	must("peer charon", `rm -f /srv/gc-ipsec/peer/vici; (ip netns exec h3 env STRONGSWAN_CONF=/srv/gc-ipsec/peer/strongswan.conf /usr/sbin/charon-systemd >/srv/gc-ipsec/peer/log 2>&1 &)
		for i in $(seq 50); do [ -S /srv/gc-ipsec/peer/vici ] && break; sleep 0.1; done
		cd /srv/gc-ipsec/peer && swanctl --load-all --noprompt --uri unix:///srv/gc-ipsec/peer/vici --file /srv/gc-ipsec/peer/swanctl.conf`)
	peer := func(args string) (string, error) {
		return sh("swanctl " + args + " --uri unix:///srv/gc-ipsec/peer/vici")
	}
	diag := func() string {
		out, _ := sh(`swanctl --list-sas 2>/dev/null --uri unix:///run/vpp/charon.vici; vppctl show ipsec protect; vppctl show ipsec sa | head -20;
			vppctl show interface ipsec0; vppctl show interface ipsec9; echo == appliance; tail -40 /srv/gc-ipsec/app/charon.log; echo == peer; tail -20 /srv/gc-ipsec/peer/charon.log`)
		return out + fmt.Sprintf("\nstatus: %+v", svc.Status())
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 100; i++ {
			if ok() {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("%s:\n%s", what, diag())
	}
	ping := func(ns, src, dst string) bool {
		_, err := sh(fmt.Sprintf("ip netns exec %s ping -c2 -W1 -I %s %s", ns, src, dst))
		return err == nil
	}

	// Site-to-site: the appliance initiates at load (start_action), with ECP-384 and PFS.
	waitFor("site-to-site tunnel not established and copied", func() bool {
		st := svc.Status()
		for _, c := range st.Children {
			if c.Conn == connName("branch") && c.State == "INSTALLED" {
				up, _ := vpp.IPsecUp(ctx, "ipsec0")
				return up
			}
		}
		return false
	})
	waitFor("the LAN does not reach the branch network", func() bool { return ping("h1", "10.0.1.2", "192.168.60.1") })
	if !ping("h3", "192.168.60.1", "10.0.1.2") {
		t.Fatalf("the branch does not reach the LAN:\n%s", diag())
	}

	// Refusals (SEC-08 item 8): a disabled user, a wrong password, an unknown user.
	for _, who := range []string{"bob", "carol", "mallory"} {
		if out, err := peer("--initiate --timeout 10 --child " + who); err == nil {
			t.Fatalf("%s was let in:\n%s", who, out)
		}
	}
	if ip, _ := sh("ip -n h3 -4 addr show | grep -o '10\\.97\\.0\\.[0-9]*'"); ip != "" {
		t.Fatalf("a refused client holds a pool address: %s", ip)
	}

	// Remote access: EAP-MSCHAPv2, a pool address, the agent's certificate, NAT-T forced.
	if out, err := peer("--initiate --child home"); err != nil {
		t.Fatalf("road warrior: %v\n%s\n%s", err, out, diag())
	}
	vipOut := must("virtual IP", "ip -n h3 -4 addr show | grep -o '10\\.97\\.0\\.[0-9]*' | head -1")
	if vipOut == "" {
		t.Fatalf("no pool address on the client:\n%s", diag())
	}
	if dns, _ := sh("cat /srv/gc-ipsec/peer/resolv.conf"); !strings.Contains(dns, "10.0.1.1") {
		t.Errorf("DNS server not given to the client: %q", dns)
	}
	waitFor("the road warrior does not reach the LAN", func() bool { return ping("h3", vipOut, "10.0.1.2") })
	if out, _ := sh("echo x | ip netns exec h3 nc -w2 -N -s " + vipOut + " 10.0.1.2 5000"); !strings.Contains(out, "hi") {
		t.Fatalf("TCP through the road warrior's tunnel: %q\n%s", out, diag())
	}
	// The appliance's own services through the tunnel (DP-15): the interface holds the pool's
	// first address with a linux-cp TUN; a service in the namespace answers the client there.
	if vipOut == "10.97.0.1" {
		t.Fatalf("the client was given the gateway address")
	}
	must("namespace service", `(ip netns exec dataplane sh -c 'while :; do echo ns | nc -l -N -s 10.97.0.1 -p 5300 >/dev/null 2>&1; done' >/dev/null 2>&1 &)`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `pkill -f "nc -l -N -s 10.97.0.1" ; true`).Run()
	})
	waitFor("the client does not reach a service of the appliance through the tunnel", func() bool {
		out, _ := sh("echo x | ip netns exec h3 nc -w2 -N -s " + vipOut + " 10.97.0.1 5300")
		return strings.Contains(out, "ns")
	})
	st := svc.Status()
	var user string
	for _, c := range st.Children {
		if c.Conn == raConn && c.State == "INSTALLED" { // refused attempts linger half-open
			user = c.User
		}
	}
	if user != "alice" {
		t.Fatalf("status: road warrior %q: %+v", user, st)
	}

	// Rekey under traffic: count what is lost while the client rekeys its child SA.
	must("ping in background", "(ip netns exec h3 ping -i 0.02 -c 250 -I "+vipOut+" 10.0.1.2 > /srv/gc-ipsec/rekey.ping 2>&1 &)")
	time.Sleep(time.Second)
	if out, err := peer("--rekey --child home"); err != nil {
		t.Fatalf("rekey: %v %s", err, out)
	}
	time.Sleep(5 * time.Second)
	loss := must("rekey ping", "grep -o '[0-9]* received' /srv/gc-ipsec/rekey.ping; grep -o '[0-9.]*% packet loss' /srv/gc-ipsec/rekey.ping")
	t.Logf("rekey under traffic (250 pings, 20 ms apart): %s", strings.ReplaceAll(loss, "\n", ", "))
	if !ping("h3", vipOut, "10.0.1.2") {
		t.Fatalf("no traffic after the rekey:\n%s", diag())
	}
	if f := strings.Fields(loss); len(f) == 0 {
		t.Errorf("rekey ping: %q", loss)
	} else if n, _ := strconv.Atoi(f[0]); n < 240 {
		t.Errorf("more than 10 of 250 packets lost during the rekey: %s", loss)
	}

	// Disconnect: the client's route and protection go.
	if err := svc.Disconnect(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	waitFor("road warrior still protected after the disconnect", func() bool {
		ps, _ := vpp.IPsecProtections(ctx)
		for _, p := range ps {
			if p.Interface == "ipsec9" {
				return false
			}
		}
		rs, _ := vpp.IPsecHostRoutes(ctx)
		return len(rs) == 0
	})

	// A directory user (ADR-0091) connects with her directory password; disabling her ends the
	// session within 5 s and refuses her afterwards.
	if out, err := peer("--initiate --timeout 15 --child dora"); err != nil {
		t.Fatalf("directory user: %v\n%s\n%s", err, out, diag())
	}
	connected := func(user string) bool {
		for _, c := range svc.Status().Children {
			if c.Conn == raConn && c.State == "INSTALLED" && c.User == user {
				return true
			}
		}
		return false
	}
	waitFor("the directory user is not connected", func() bool { return connected("dora") })
	cfg.Identity.Users[0].Disabled = true
	disabledAt := time.Now()
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	waitFor("the disabled directory user is still connected", func() bool { return !connected("dora") })
	if d := time.Since(disabledAt); d > 5*time.Second {
		t.Errorf("disabling took %s to disconnect (want 5 s at most)", d)
	} else {
		t.Logf("disabled user disconnected in %s", d.Round(10*time.Millisecond))
	}
	if out, err := peer("--initiate --timeout 10 --child dora"); err == nil {
		t.Fatalf("a disabled directory user was let in:\n%s", out)
	}
	cfg.Identity.Users[0].Disabled = false
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}

	// Certificates (ADR-0083): the branch switches from its PSK to X.509 on both sides. The
	// appliance's certificate comes from its VPN CA (the peer trusts that CA already); the peer's
	// from a CA of its own, which the appliance gets as peer_ca.
	peerCA, peerCert, peerKey := peerPKI(t, "10.0.3.2")
	cert := strings.Replace(swanctl, `    local {
      auth = psk
      id = 10.0.3.2
    }
    remote {
      auth = psk
      id = 10.0.2.1
    }`, `    local {
      auth = pubkey
      certs = peer.pem
      id = 10.0.3.2
    }
    remote {
      auth = pubkey
      id = 10.0.2.1
    }`, 1)
	if cert == swanctl {
		t.Fatal("peer configuration not switched to certificates")
	}
	must("peer certificate", "mkdir -p /srv/gc-ipsec/peer/x509 /srv/gc-ipsec/peer/private && cd /srv/gc-ipsec/peer && cat > x509/peer.pem <<'EOF'\n"+peerCert+"EOF\ncat > private/peer.key <<'EOF'\n"+peerKey+"EOF\ncat > swanctl.conf <<'EOF'\n"+cert+"\nEOF\nswanctl --load-all --noprompt --uri unix:///srv/gc-ipsec/peer/vici --file /srv/gc-ipsec/peer/swanctl.conf")
	cfg.VPN.IPsec[0].Auth, cfg.VPN.IPsec[0].PSK, cfg.VPN.IPsec[0].PeerCA = "certificate", "", peerCA
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	// The PSK SA goes; the agent loads the new connection and initiates it.
	_, _ = peer("--terminate --ike branch --timeout 5")
	waitFor("site-to-site tunnel with certificates not established", func() bool {
		out, _ := sh("swanctl --list-sas --ike " + connName("branch") + " --uri unix:///run/vpp/charon.vici")
		return strings.Contains(out, "ESTABLISHED") && strings.Contains(out, "INSTALLED") && ping("h1", "10.0.1.2", "192.168.60.1")
	})
	if log, _ := sh("grep -c \"authentication of '10.0.3.2' with ECDSA_WITH_SHA256_DER successful\" /srv/gc-ipsec/app/charon.log"); log == "0" || log == "" {
		t.Fatalf("the peer was not authenticated by its certificate:\n%s", diag())
	}
	if store["ipsec-s2s-branch.crt"] == "" {
		t.Fatal("no site certificate issued")
	}
	// A peer CA that did not issue the peer's certificate: the appliance refuses the peer.
	otherCA, _, _ := peerPKI(t, "10.0.3.2")
	cfg.VPN.IPsec[0].PeerCA = otherCA
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	_, _ = peer("--terminate --ike branch --timeout 5")
	_, _ = sh("swanctl --terminate --ike " + connName("branch") + " --force --timeout 5 --uri unix:///run/vpp/charon.vici")
	time.Sleep(3 * time.Second)
	if out, err := peer("--initiate --child net --timeout 10"); err == nil {
		t.Fatalf("a peer with a certificate from another CA was let in:\n%s", out)
	}

	// Removing the configuration unloads charon's connections and deletes every SA.
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor("SAs left after the configuration was removed", func() bool {
		sas, _ := vpp.IPsecSAs(ctx)
		out, _ := sh("swanctl --list-conns --uri unix:///run/vpp/charon.vici 2>/dev/null | grep -c '^gc-'")
		return len(sas) == 0 && strings.TrimSpace(out) == "0"
	})
}

// peerPKI makes a CA and a certificate issued by it for id (an IP address), as the peer's own
// PKI: the CA's certificate, the peer's certificate and key (PEM).
func peerPKI(t *testing.T, id string) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	start := time.Now().Add(-time.Hour)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "branch CA"}, NotBefore: start,
		NotAfter: start.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: id}, NotBefore: start,
		NotAfter: start.Add(48 * time.Hour), IPAddresses: []net.IP{net.ParseIP(id)}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leafT, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", der), enc("PRIVATE KEY", k)
}
