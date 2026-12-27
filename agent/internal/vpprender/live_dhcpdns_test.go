package vpprender

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// dhcpMessage builds a BOOTP message with the DHCP options given as code, value pairs.
func dhcpMessage(op byte, mac []byte, yiaddr netip.Addr, opts ...[]byte) []byte {
	m := make([]byte, 240)
	m[0], m[1], m[2] = op, 1, 6
	binary.BigEndian.PutUint32(m[4:], 0x1234abcd) // xid
	if yiaddr.IsValid() {
		a := yiaddr.As4()
		copy(m[16:], a[:])
	}
	copy(m[28:], mac)
	copy(m[236:], []byte{0x63, 0x82, 0x53, 0x63})
	for _, o := range opts {
		m = append(m, o...)
	}
	return append(m, 0xff)
}

func dhcpOpt(code byte, v []byte) []byte { return append([]byte{code, byte(len(v))}, v...) }

// dnsAnswer builds a response to an A question for name with one address and a TTL.
func dnsAnswer(name string, a netip.Addr, ttl uint32) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0})
	for _, l := range strings.Split(name, ".") {
		b.WriteByte(byte(len(l)))
		b.WriteString(l)
	}
	b.Write([]byte{0, 0, 1, 0, 1})              // A, IN
	b.Write([]byte{0xc0, 12, 0, 1, 0, 1})       // the name by pointer, A, IN
	_ = binary.Write(&b, binary.BigEndian, ttl) // TTL
	b.Write([]byte{0, 4})                       // rdlength
	b.Write(a.AsSlice())
	return b.Bytes()
}

// metaCounts reads the DHCP and DNS records exported from show gdpi.
func metaCounts(show string) (n [2]int) {
	m := regexp.MustCompile(`(\d+) DHCP, (\d+) DNS exported`).FindStringSubmatch(show)
	if m != nil {
		n[0], _ = strconv.Atoi(m[1])
		n[1], _ = strconv.Atoi(m[2])
	}
	return n
}

// TestLiveDHCPAndDNSRecords checks gdpi's DHCP and DNS records (ADR-0129) with real packets
// through VPP between the tools/vpp-dev hosts: a DHCP discover h1 sends (relayed to a server
// on h2, as a DHCP relay would), the server's ack, and a DNS query and its answer. The records
// are captured on the export link and decoded with the agent's collector; with GENCORE_CH_URL
// (a ClickHouse with the migrations applied, for example after the integration tests) the rows
// are also stored and read back through the analytics API's queries.
func TestLiveDHCPAndDNSRecords(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	put := func(path string, b []byte) {
		cmd := exec.CommandContext(ctx, "docker", "exec", "-i", ctr, "sh", "-c", "cat > "+path)
		cmd.Stdin = bytes.NewReader(b)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("write %s: %v %s", path, err, out)
		}
	}
	_ = sh("pkill -x tcpdump; rm -f /tmp/gdpi-meta.pcap")
	// -s and -B: a burst of export packets must not overflow the capture ring (live_flows6_test.go).
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", ctr, "ip", "netns", "exec", "dataplane",
		"tcpdump", "-U", "--immediate-mode", "-s", "2048", "-B", "8192", "-i", "any", "-w", "/tmp/gdpi-meta.pcap", "udp and src port 4740").CombinedOutput(); err != nil {
		t.Fatalf("tcpdump: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "exec", ctr, "pkill", "-x", "tcpdump").Run() })
	time.Sleep(time.Second)

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil },
		Flows: FlowOptions{Enabled: true, Active: 15, Passive: 60}})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:    []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules:    []policy.Rule{{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI {
		t.Skip("this VPP has no gdpi plugin")
	}

	var packets [][]byte
	var dhcp, dns []ipfix.Record
	decode := func() (templates int) {
		dhcp, dns, packets = dhcp[:0], dns[:0], packets[:0]
		dec := ipfix.NewDecoder(ipfix.LabPEN)
		for _, p := range pcapUDP(t, sh("base64 -w0 /tmp/gdpi-meta.pcap")) {
			msg, err := dec.Decode(p)
			if err != nil || msg.ObservationDomain != 2 {
				continue
			}
			packets = append(packets, p)
			templates += msg.Templates
			for _, rec := range msg.Records {
				switch rec.Kind {
				case ipfix.KindDHCP:
					dhcp = append(dhcp, rec)
				case ipfix.KindDNS:
					dns = append(dns, rec)
				}
			}
		}
		return templates
	}
	// Seven templates: classification, end and DNS per family, and DHCP.
	for wait := time.Now().Add(30 * time.Second); decode() < 7; time.Sleep(time.Second) {
		if time.Now().After(wait) {
			t.Fatalf("gdpi templates on the export link: %d of 7", decode())
		}
	}
	if !tcp("h1", "10.0.2.2", "5000") {
		t.Fatal("allowed port unreachable")
	}

	before := metaCounts(sh("vppctl -s /run/vpp/cli.sock show gdpi")) // the counters of earlier runs
	mac := []byte{0x02, 0x42, 0xac, 0x11, 0x00, 0x07}
	windows := []byte{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}
	put("/tmp/discover.bin", dhcpMessage(1, mac, netip.Addr{}, dhcpOpt(53, []byte{1}), dhcpOpt(12, []byte("DESKTOP-LIVE01")),
		dhcpOpt(60, []byte("MSFT 5.0")), dhcpOpt(55, windows), dhcpOpt(50, []byte{10, 0, 1, 2})))
	// A discover broadcast to the appliance itself, as a client on the LAN sends it to the
	// appliance's DHCP server (from the client's address here: nc cannot send from 0.0.0.0).
	put("/tmp/bcast.bin", dhcpMessage(1, []byte{0x02, 0x42, 0xac, 0x11, 0x00, 0x08}, netip.Addr{}, dhcpOpt(53, []byte{1}),
		dhcpOpt(12, []byte("bcast-phone")), dhcpOpt(55, []byte{1, 121, 3, 6, 15, 108, 114, 119, 252})))
	put("/tmp/ack.bin", dhcpMessage(2, mac, netip.MustParseAddr("10.0.1.2"), dhcpOpt(53, []byte{5})))
	put("/tmp/query.bin", []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'l', 'i', 'v', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1})
	put("/tmp/answer.bin", dnsAnswer("live.example", netip.MustParseAddr("192.0.2.80"), 120))
	// h1 → h2: the discover (68 → 67) and the query; h2 answers both on the flows they opened.
	for _, step := range []string{
		"ip netns exec h1 nc -u -w1 -p 68 10.0.2.2 67 < /tmp/discover.bin",
		"ip netns exec h2 nc -u -w1 -p 67 10.0.1.2 68 < /tmp/ack.bin",
		"ip netns exec h1 nc -u -w1 -p 40053 10.0.2.2 53 < /tmp/query.bin",
		"ip netns exec h2 nc -u -w1 -p 53 10.0.1.2 40053 < /tmp/answer.bin",
		"ip netns exec h1 nc -u -b -w1 -p 68 255.255.255.255 67 < /tmp/bcast.bin",
	} {
		_ = sh(step)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if decode(); len(dhcp) >= 3 && len(dns) >= 1 {
			break
		}
	}
	if len(dhcp) != 3 || len(dns) != 1 {
		t.Fatalf("records: %d DHCP %+v, %d DNS %+v; gdpi: %s", len(dhcp), dhcp, len(dns), dns, sh("vppctl -s /run/vpp/cli.sock show gdpi | grep -i dhcp"))
	}
	d := dhcp[0].DHCP
	if d.MsgType != 1 || !bytes.Equal(d.MAC, mac) || d.Hostname != "DESKTOP-LIVE01" || d.Vendor != "MSFT 5.0" || !bytes.Equal(d.Params, windows) ||
		d.Requested != netip.MustParseAddr("10.0.1.2") || dhcp[0].SrcPort != 68 || dhcp[0].DstPort != 67 || dhcp[0].SessionID == 0 {
		t.Fatalf("discover record: %+v %+v", dhcp[0], d)
	}
	if a := dhcp[1].DHCP; a.MsgType != 5 || a.Yiaddr != netip.MustParseAddr("10.0.1.2") || len(a.Params) != 0 {
		t.Fatalf("ack record: %+v %+v", dhcp[1], a)
	}
	if b := dhcp[2]; b.DHCP.Hostname != "bcast-phone" || b.Dst != netip.MustParseAddr("255.255.255.255") || b.DHCP.MsgType != 1 {
		t.Fatalf("broadcast discover record: %+v %+v", b, b.DHCP)
	}
	n := dns[0]
	if n.Src != netip.MustParseAddr("10.0.1.2") || n.SrcPort != 40053 || n.Dst != netip.MustParseAddr("10.0.2.2") || n.DstPort != 53 ||
		n.DNS.Query != "live.example" || n.DNS.QType != 1 || n.DNS.Rcode != 0 || n.DNS.TTL != 120 ||
		len(n.DNS.Answers) != 1 || n.DNS.Answers[0] != netip.MustParseAddr("192.0.2.80") {
		t.Fatalf("DNS record: %+v %+v", n, n.DNS)
	}
	if got := metaCounts(sh("vppctl -s /run/vpp/cli.sock show gdpi")); got[0]-before[0] != 3 || got[1]-before[1] != 1 {
		t.Fatalf("show gdpi: DHCP and DNS records %v, before %v", got, before)
	}
	t.Logf("discover %s %q %q; ack %s; answer %s -> %v", d.MAC, d.Hostname, d.Vendor, dhcp[1].DHCP.Yiaddr, n.DNS.Query, n.DNS.Answers)

	// The collector's rows, stored and read back (optional: needs a ClickHouse with the schema).
	chURL := os.Getenv("GENCORE_CH_URL")
	if chURL == "" {
		return
	}
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: chURL})
	if err != nil {
		t.Fatal(err)
	}
	const dev = "live-dhcp-dns"
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: dev, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	tables := []string{"flows", "dhcp_events", "dns_answers"}
	pol := telemetry.Policy{MaxRows: 1000, FlushEvery: time.Hour}
	var flows *telemetry.Table
	for _, name := range tables {
		tb, err := p.Table(name, pol)
		if err != nil {
			t.Fatal(err)
		}
		if name == "flows" {
			flows = tb
		}
	}
	c := ipfix.New(ipfix.Options{Logger: slog.New(slog.DiscardHandler), Policy: pol})
	if err := c.UseTables(p); err != nil {
		t.Fatal(err)
	}
	for _, pk := range packets {
		c.Handle(pk, "127.0.0.1", dev, flows)
	}
	for _, name := range tables {
		p.Flush(context.Background(), name)
	}
	ac, err := analytics.New(analytics.Config{URL: chURL, DeviceID: dev})
	if err != nil {
		t.Fatal(err)
	}
	devs, err := ac.DHCPDevices(ctx, analytics.Filter{Window: "1h", Text: "02:42:ac:11:00:07"})
	if err != nil || len(devs) != 1 || devs[0].Hostname != "DESKTOP-LIVE01" || devs[0].OSFamily != "Windows" || devs[0].Addr != "10.0.1.2" {
		t.Fatalf("dhcp devices from the live records: %+v %v", devs, err)
	}
	ans, err := ac.DNSAnswers(ctx, analytics.Filter{Window: "1h", Text: "live.example"})
	if err != nil || len(ans) != 1 || ans[0].Client != "10.0.1.2" || len(ans[0].Answers) != 1 || ans[0].Answers[0] != "192.0.2.80" {
		t.Fatalf("dns answers from the live records: %+v %v", ans, err)
	}
	t.Logf("stored: %+v; %+v", devs[0], ans[0])
}
