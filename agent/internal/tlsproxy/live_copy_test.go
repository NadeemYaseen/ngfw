package tlsproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netns"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveTLSCopySuricata runs the packaged Suricata (GENCORE_SURICATA_IMAGE,
// tools/vpp-dev/suricata-image.sh) on the decrypted copy (ADR-0182), with the configuration the
// agent renders and the devices the agent makes, in both af-packet transports: the mirror (IDS)
// and the gsteer TAP pair (IPS, where gc-tlscopy echoes into gc-tlssink). Over IPv4 and IPv6:
//   - a request rule and a response-body rule alert on the copy, on gc-tlscopy, with the real
//     addresses and client port and server port 80;
//   - the file in the response is hashed, whole when under the body limit;
//   - in IPS mode a drop rule alerts with action blocked;
//   - a body over the copy's limit is cut, and the stream after it is still parsed.
func TestLiveTLSCopySuricata(t *testing.T) {
	image := os.Getenv("GENCORE_SURICATA_IMAGE")
	if image == "" {
		t.Skip("GENCORE_SURICATA_IMAGE not set (tools/vpp-dev/suricata-image.sh)")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: the devices are made in the container's namespace")
	}
	for _, mode := range []string{"mirror", "gsteer"} {
		t.Run(mode, func(t *testing.T) { liveTLSCopy(t, image, mode == "gsteer") })
	}
}

func liveTLSCopy(t *testing.T, image string, gsteer bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"203.0.113.1/24"}}},
	}
	cfg.Security.IPSProfiles = []appconfig.IPSProfile{{Name: "watch", Mode: "ips"}}
	cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, Sources: []string{"lan"}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "1", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow, IPSProfile: "watch"}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	rc := &render.Context{Config: cfg, Net: render.NewNetInfo(cfg)}
	srcs := render.TLSCopySources(rc)
	if strings.Join(srcs, ",") != "10.0.1.0/24,2001:db8:1::/64" {
		t.Fatalf("copy sources %v", srcs)
	}
	dir := t.TempDir()
	eng := render.Suricata{EVESocket: "/run/gencore/eve.sock", AlertDir: "/cfg/alerts", ConfigDir: "/cfg", RulesDir: "/cfg/rules",
		Gsteer: func() bool { return gsteer }}
	out, err := eng.Render(rc)
	if err != nil || !out.Enabled {
		t.Fatalf("render: %+v %v", out, err)
	}
	for _, f := range out.Files {
		if err := os.WriteFile(filepath.Join(dir, strings.TrimPrefix(f.Path, "/cfg")), f.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if y := string(out.Files[0].Content); !strings.Contains(y, "- interface: "+render.TLSCopyIf) || gsteer != strings.Contains(y, "- interface: "+render.TLSSinkIf) {
		t.Fatalf("no copy interfaces:\n%s", y)
	}
	for _, d := range []string{"rules", "alerts"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	rules := `alert http any any -> any any (msg:"gencore copy request"; flow:to_server,established; http.uri; content:"/gencore-copy-test"; sid:9018201; rev:1;)
alert http any any -> any any (msg:"gencore copy response body"; flow:to_client,established; file.data; content:"gencore-secret-body"; sid:9018202; rev:1;)
drop http any any -> any any (msg:"gencore copy drop"; flow:to_server,established; http.uri; content:"/gencore-copy-drop"; sid:9018203; rev:1;)
alert http any any -> any any (msg:"gencore copy after a cut body"; flow:to_server,established; http.uri; content:"/after-the-cut"; sid:9018204; rev:1;)
`
	if err := os.WriteFile(filepath.Join(dir, "rules", "local.rules"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules", "gencore.rules"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// The container's namespace stands for the data-plane namespace.
	name := fmt.Sprintf("gc-tlscopy-live-%d", os.Getpid())
	_ = exec.Command("docker", "rm", "-f", name).Run()
	if b, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--network", "none",
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--cap-add", "DAC_OVERRIDE", "--cap-add", "DAC_READ_SEARCH",
		"-v", dir+":/cfg", image, "sleep", "infinity").CombinedOutput(); err != nil {
		t.Fatalf("container: %v %s", err, b)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	pid, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command("ip", "netns", "attach", name, strings.TrimSpace(string(pid))).CombinedOutput(); err != nil {
		t.Fatalf("netns attach: %v %s", err, b)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", name).Run() })
	nsPath := "/run/netns/" + name
	ip := func(args ...string) {
		t.Helper()
		if b, err := exec.Command("ip", append([]string{"-n", name}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, b)
		}
	}
	ip("link", "set", "lo", "up")
	// The transports' own interfaces, which VPP would make.
	if gsteer {
		ip("link", "add", render.IPSTxIf, "type", "veth", "peer", "name", render.IPSRxIf)
	} else {
		ip("link", "add", render.IDSCaptureIf, "type", "dummy")
	}
	if err := hostroute.SyncTunnels(nsPath, hostroute.TLSCopyTunnels()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{render.IPSTxIf, render.IPSRxIf, render.IDSCaptureIf} {
		_ = exec.Command("ip", "-n", name, "link", "set", f, "up").Run()
	}
	exe := func(args ...string) string {
		b, _ := exec.CommandContext(ctx, "docker", append([]string{"exec", name}, args...)...).CombinedOutput()
		return string(b)
	}
	if b, err := exec.CommandContext(ctx, "docker", "exec", "-d", name, "sh", "-c",
		"mkdir -p "+render.MPMCacheDir+" /run/gencore-suricata /var/log/gencore-suricata && exec suricata -c /cfg/suricata.yaml --af-packet").CombinedOutput(); err != nil {
		t.Fatalf("suricata: %v %s", err, b)
	}
	started := false
	for range 600 {
		if l := exe("cat", "/var/log/gencore-suricata/suricata.log"); strings.Contains(l, "Engine started") || strings.Contains(l, "engine started") {
			started = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !started {
		t.Fatalf("suricata did not start:\n%s", exe("cat", "/var/log/gencore-suricata/suricata.log"))
	}

	// The proxy's sender, its socket in the namespace.
	c := &Copier{Sources: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}}
	c.dial = func() (net.Conn, error) { return dialIn(nsPath, render.TLSCopyAddr) }
	go c.Run(ctx)
	if c.Stream(netip.MustParseAddrPort("192.0.2.9:4000"), netip.MustParseAddrPort("203.0.113.7:443")) != nil {
		t.Fatal("a client outside the sources is copied")
	}
	body := []byte("<html>gencore-secret-body</html>")
	big := bytes.Repeat([]byte("x"), CopyBodyLimit+5000)
	req := func(method, uri string) *http.Request {
		r, _ := http.NewRequest(method, "https://shop.example"+uri, nil)
		r.Header.Set("User-Agent", "gencore-live")
		return r
	}
	ok := func(b []byte) []byte {
		return RenderResponse(200, http.Header{"Content-Type": {"text/html"}, "Content-Length": {"999999"}}, b)
	}
	type conn struct{ cli, srv string }
	conns := []conn{{"10.0.1.10:40001", "203.0.113.7:443"}, {"[2001:db8:1::10]:40002", "[2001:db8:2::7]:443"}}
	for _, cn := range conns {
		s := c.Stream(netip.MustParseAddrPort(cn.cli), netip.MustParseAddrPort(cn.srv))
		s.Exchange(RenderRequest(req("GET", "/gencore-copy-test?q=1"), nil), ok(body))
		s.Exchange(RenderRequest(req("GET", "/large"), nil), ok(big[:CopyBodyLimit]))
		s.Exchange(RenderRequest(req("GET", "/after-the-cut"), nil), ok([]byte("end")))
		// Last: a drop rule ends Suricata's inspection of the flow, in IDS mode too.
		s.Exchange(RenderRequest(req("GET", "/gencore-copy-drop"), nil), ok([]byte("dropped")))
		s.Close()
	}
	// Records for each connection: alerts, and the file of the first response.
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	type rec struct {
		EventType string `json:"event_type"`
		InIface   string `json:"in_iface"`
		SrcIP     string `json:"src_ip"`
		SrcPort   int    `json:"src_port"`
		DestIP    string `json:"dest_ip"`
		DestPort  int    `json:"dest_port"`
		Alert     *struct {
			SID    int    `json:"signature_id"`
			Action string `json:"action"`
		} `json:"alert"`
		FileInfo *struct {
			SHA256 string `json:"sha256"`
			State  string `json:"state"`
		} `json:"fileinfo"`
	}
	var recs []rec
	var raw string
	// Suricata writes IPv6 addresses in full.
	is := func(s string, a netip.Addr) bool { b, err := netip.ParseAddr(s); return err == nil && b == a }
	need := func() string {
		for _, cn := range conns {
			cli := netip.MustParseAddrPort(cn.cli)
			for _, sid := range []int{9018201, 9018202, 9018203, 9018204} {
				found := false
				for _, r := range recs {
					if r.Alert != nil && r.Alert.SID == sid && (is(r.SrcIP, cli.Addr()) || is(r.DestIP, cli.Addr())) {
						found = true
						if r.InIface != render.TLSCopyIf {
							return fmt.Sprintf("sid %d on %q", sid, r.InIface)
						}
						if is(r.SrcIP, cli.Addr()) && (r.SrcPort != int(cli.Port()) || r.DestPort != CopyServerPort) {
							return fmt.Sprintf("sid %d ports %d -> %d", sid, r.SrcPort, r.DestPort)
						}
						if sid == 9018203 && gsteer && r.Alert.Action != "blocked" {
							return fmt.Sprintf("drop rule action %q", r.Alert.Action)
						}
					}
				}
				if !found {
					return fmt.Sprintf("no alert %d for %s", sid, cli.Addr())
				}
			}
			hashed := false
			for _, r := range recs {
				if r.FileInfo != nil && r.FileInfo.SHA256 == want && (is(r.SrcIP, cli.Addr()) || is(r.DestIP, cli.Addr())) {
					hashed = true
				}
			}
			if !hashed {
				return "no file record with the body's hash for " + cli.Addr().String()
			}
		}
		return ""
	}
	missing := "nothing read"
	for range 150 {
		recs, raw = nil, ""
		files, _ := filepath.Glob(filepath.Join(dir, "alerts", "*.json"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			raw += string(b)
			sc := bufio.NewScanner(bytes.NewReader(b))
			sc.Buffer(make([]byte, 1<<20), 1<<20)
			for sc.Scan() {
				var r rec
				if json.Unmarshal(sc.Bytes(), &r) == nil {
					recs = append(recs, r)
				}
			}
		}
		if missing = need(); missing == "" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if missing != "" {
		counters := exe("suricatasc", "-c", "dump-counters", "/run/gencore-suricata/command.socket")
		t.Fatalf("%s (frames sent %d, errors %d, dropped %d)\n%s\n%s\ncounters: %s", missing, c.Sent.Load(), c.Errors.Load(), c.Dropped.Load(),
			lastLines(raw, 30), exe("tail", "-20", "/var/log/gencore-suricata/suricata.log"), nonZero(counters))
	}
	if c.Errors.Load() != 0 || c.Dropped.Load() != 0 {
		t.Fatalf("errors %d, dropped %d", c.Errors.Load(), c.Dropped.Load())
	}
	t.Logf("%d frames; %d records", c.Sent.Load(), len(recs))
}

// dialIn opens a UDP socket in the namespace at path.
func dialIn(path, addr string) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := netns.Get()
		if err != nil {
			ch <- res{nil, err}
			return
		}
		ns, err := netns.GetFromPath(path)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		defer ns.Close()
		if err := netns.Set(ns); err != nil {
			ch <- res{nil, err}
			return
		}
		c, err := net.Dial("udp", addr)
		if netns.Set(orig) == nil {
			runtime.UnlockOSThread()
		}
		ch <- res{c, err}
	}()
	r := <-ch
	return r.c, r.err
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// nonZero keeps the counters of a dump-counters answer that are not zero.
func nonZero(dump string) string {
	var m struct {
		Message map[string]any `json:"message"`
	}
	if json.Unmarshal([]byte(dump), &m) != nil {
		return dump
	}
	var out []string
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				walk(prefix+"."+k, e)
			}
		case float64:
			if x != 0 {
				out = append(out, fmt.Sprintf("%s=%v", prefix, x))
			}
		}
	}
	walk("", m.Message)
	slices.Sort(out)
	return strings.Join(out, " ")
}
