package plugintest

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/api"

	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/vlib"
	"github.com/gencore/ngfw/pkg/urlcat"
)

// shared is the directory of the API socket on this side, which the dev VPP container mounts
// at /run/vpp: files written here are readable by VPP under that path.
func shared(t *testing.T, name string, b []byte) string {
	t.Helper()
	dir := filepath.Dir(os.Getenv("GENCORE_VPP_SOCKET"))
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
		t.Skipf("cannot share files with VPP through %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = os.Remove(filepath.Join(dir, name)) })
	return "/run/vpp/" + name
}

func cli(t *testing.T, ch api.Channel, cmd string) string {
	t.Helper()
	var rep vlib.CliInbandReply
	if err := ch.SendRequest(&vlib.CliInband{Cmd: cmd}).ReceiveReply(&rep); err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return rep.Reply
}

// pgInterface creates (or reuses) a packet-generator interface with these addresses, up. VPP
// cannot delete a pg interface: the cleanup takes its addresses away and sets it down, so the
// tests that share the VPP (the live tests) see nothing of it.
func pgInterface(t *testing.T, ch api.Channel, name string, addrs ...string) interface_types.InterfaceIndex {
	t.Helper()
	_ = ch.SendRequest(&vlib.CliInband{Cmd: "create packet-generator interface " + name}).ReceiveReply(&vlib.CliInbandReply{})
	for _, a := range addrs {
		if !strings.Contains(cli(t, ch, "show interface addr "+name), strings.Split(a, "/")[0]+"/") {
			cli(t, ch, "set interface ip address "+name+" "+a)
		}
	}
	cli(t, ch, "set interface state "+name+" up")
	t.Cleanup(func() {
		for _, a := range addrs {
			_ = ch.SendRequest(&vlib.CliInband{Cmd: "set interface ip address del " + name + " " + a}).ReceiveReply(&vlib.CliInbandReply{})
		}
		_ = ch.SendRequest(&vlib.CliInband{Cmd: "set interface state " + name + " down"}).ReceiveReply(&vlib.CliInbandReply{})
	})
	req := ch.SendMultiRequest(&interfaces.SwInterfaceDump{NameFilterValid: true, NameFilter: name})
	idx := ^interface_types.InterfaceIndex(0)
	for {
		var d interfaces.SwInterfaceDetails
		last, err := req.ReceiveReply(&d)
		if err != nil {
			t.Fatal(err)
		}
		if last {
			break
		}
		if d.InterfaceName == name {
			idx = d.SwIfIndex
		}
	}
	if idx == ^interface_types.InterfaceIndex(0) {
		t.Fatalf("no interface %s", name)
	}
	return idx
}

// replay sends packets once into ip4-input (ip6-input when the first is IPv6) as if received on
// iface, and waits for them.
func replay(t *testing.T, ch api.Channel, iface, stream string, pkts ...[]byte) {
	t.Helper()
	node := "ip4-input"
	if len(pkts) > 0 && len(pkts[0]) > 0 && pkts[0][0]>>4 == 6 {
		node = "ip6-input"
	}
	replayInto(t, ch, iface, stream, node, Pcap(pkts...), len(pkts))
}

// replayEth sends Ethernet frames into ethernet-input as if received on iface.
func replayEth(t *testing.T, ch api.Channel, iface, stream string, frames ...[]byte) {
	t.Helper()
	replayInto(t, ch, iface, stream, "ethernet-input", PcapEth(frames...), len(frames))
}

func replayInto(t *testing.T, ch api.Channel, iface, stream, node string, pcap []byte, n int) {
	t.Helper()
	path := shared(t, stream+".pcap", pcap)
	if out := cli(t, ch, fmt.Sprintf("packet-generator new { name %s limit %d node %s interface %s pcap %s }", stream, n, node, iface, path)); strings.TrimSpace(out) != "" {
		t.Fatalf("packet-generator new: %s", out)
	}
	defer cli(t, ch, "packet-generator delete "+stream)
	cli(t, ch, "packet-generator enable-stream "+stream)
	deadline := time.Now().Add(5 * time.Second)
	for strings.Contains(cli(t, ch, "show packet-generator"), stream+" ") && strings.Contains(cli(t, ch, "show packet-generator"), "Yes") {
		if time.Now().After(deadline) {
			t.Fatalf("stream %s did not finish:\n%s", stream, cli(t, ch, "show packet-generator"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // the handoff to the flow's owner thread
}

// counter sums a node's error counter over the threads in show errors (which cuts reasons at
// 35 characters: give the start of one).
func counter(t *testing.T, ch api.Channel, node, reason string) int {
	t.Helper()
	n := 0
	for _, l := range strings.Split(cli(t, ch, "show errors"), "\n") {
		if f := strings.Fields(l); len(f) > 2 && f[1] == node && strings.Contains(l, reason) {
			v, _ := strconv.Atoi(f[0])
			n += v
		}
	}
	return n
}

// gdpiWindow is gdpi's default classification window: a flow nDPI has not finished by then
// gets nDPI's best guess (gdpi_done with gave_up).
const gdpiWindow = 32

// conversation6 is conversation over IPv6.
func conversation6(client, server netip.Addr, cport, sport uint16, data, answer []byte) [][]byte {
	var out [][]byte
	for _, p := range conversation(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), cport, sport, data, answer) {
		src, dst := client, server
		if p[12] == 10 && p[15] == 2 { // from the server
			src, dst = server, client
		}
		out = append(out, IP6{Src: src, Dst: dst, Proto: 6, Payload: p[20:]}.Bytes())
	}
	return out
}

// conversation is a TCP connection: the handshake, the client's first data, the server's
// answer, then ACKs until gdpi's window ends, so the flow is finished whether nDPI classified
// it on the data (state CLASSIFIED) or only guessed it (PARTIAL, then the window's end).
func conversation(client, server netip.Addr, cport, sport uint16, data, answer []byte) [][]byte {
	c := uint32(1001 + len(data))
	s := uint32(5001 + len(answer))
	pkts := [][]byte{
		IP4{Src: client, Dst: server, Proto: 6, Payload: TCP(cport, sport, 0x02, 1000, 0, nil)}.Bytes(),
		IP4{Src: server, Dst: client, Proto: 6, Payload: TCP(sport, cport, 0x12, 5000, 1001, nil)}.Bytes(),
		IP4{Src: client, Dst: server, Proto: 6, Payload: TCP(cport, sport, 0x10, 1001, 5001, nil)}.Bytes(),
		IP4{Src: client, Dst: server, Proto: 6, Payload: TCP(cport, sport, 0x18, 1001, 5001, data)}.Bytes(),
		IP4{Src: server, Dst: client, Proto: 6, Payload: TCP(sport, cport, 0x18, 5001, c, answer)}.Bytes(),
	}
	for len(pkts) < gdpiWindow {
		pkts = append(pkts, IP4{Src: client, Dst: server, Proto: 6, Payload: TCP(cport, sport, 0x10, c, s, nil)}.Bytes())
	}
	return pkts
}

// TestPluginGdpiNode feeds gdpi's input node crafted packets: classification with the host
// name and its URL categories, IP options, ICMP, and the packets gdpi must leave alone
// (later fragments, transport headers cut short) without reading past them.
func TestPluginGdpiNode(t *testing.T) {
	ch := vppChannel(t)
	// A URL category database: bet.example is "gambling" (bit 0).
	var db bytes.Buffer
	if err := urlcat.Build(&db, []urlcat.Category{{Name: "gambling", Domains: []string{"bet.example"}}}); err != nil {
		t.Fatal(err)
	}
	dbPath := shared(t, "plugintest-urlcat.db", db.Bytes())
	if err := ch.SendRequest(&gdpi.GdpiURLDbLoad{ID: 42, Path: dbPath}).ReceiveReply(&gdpi.GdpiURLDbLoadReply{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ch.SendRequest(&gdpi.GdpiURLDbLoad{}).ReceiveReply(&gdpi.GdpiURLDbLoadReply{}) })

	sw := pgInterface(t, ch, "pg7", "10.77.0.1/24")
	// Enabled twice, as a re-applied configuration does: gdpi must still see each packet once
	// (the "left alone" counts below).
	for range 2 {
		if err := ch.SendRequest(&gdpi.GdpiEnableDisable{SwIfIndex: sw, Enable: true}).ReceiveReply(&gdpi.GdpiEnableDisableReply{}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = ch.SendRequest(&gdpi.GdpiEnableDisable{SwIfIndex: sw}).ReceiveReply(&gdpi.GdpiEnableDisableReply{})
	})
	// Each run uses its own client address: flows of an earlier run stay until they expire.
	src := netip.AddrFrom4([4]byte{10, 77, byte(1 + rand.IntN(250)), byte(2 + rand.IntN(250))})
	dst := netip.MustParseAddr("192.0.2.80")
	flows := func() string { return cli(t, ch, "show gdpi flows verbose max 100000") }
	flowOf := func(out string, sport, dport int) string {
		re := regexp.MustCompile(regexp.QuoteMeta(fmt.Sprintf("%s:%d -> %s:%d", src, sport, dst, dport)) + `.*(\n\s+category.*)?`)
		return re.FindString(out)
	}

	t.Run("TLS with SNI", func(t *testing.T) {
		replay(t, ch, "pg7", "gdpi-tls", conversation(src, dst, 40000, 443, ClientHello("www.Bet.Example"), ServerHello())...)
		f := flowOf(flows(), 40000, 443)
		if !strings.Contains(f, "TLS") || !strings.Contains(strings.ToLower(f), "host www.bet.example") || !strings.Contains(f, "web categories 0x1") {
			t.Fatalf("flow not classified with its host and category:\n%s\nall flows:\n%s", f, flows())
		}
	})
	t.Run("HTTP Host", func(t *testing.T) {
		replay(t, ch, "pg7", "gdpi-http", conversation(src, dst, 40001, 80,
			[]byte("GET / HTTP/1.1\r\nHost: other.example\r\nUser-Agent: t\r\n\r\n"),
			[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"))...)
		f := flowOf(flows(), 40001, 80)
		if !strings.Contains(f, "HTTP") || !strings.Contains(f, "host other.example") || !strings.Contains(f, "web categories 0x0") {
			t.Fatalf("HTTP flow: %s", f)
		}
	})
	t.Run("IP options", func(t *testing.T) {
		// VPP punts packets with IP options (other than router alert) before the ip4-unicast
		// features: they reach neither gdpi nor the firewall, and are not forwarded.
		before := counter(t, ch, "ip4-input", "ip4 options present")
		replay(t, ch, "pg7", "gdpi-opts",
			IP4{Src: src, Dst: dst, Proto: 17, Options: []byte{1, 1, 1, 0}, Payload: UDP(5353, 9999, []byte("x"))}.Bytes())
		if counter(t, ch, "ip4-input", "ip4 options present") != before+1 || flowOf(flows(), 5353, 9999) != "" {
			t.Fatalf("a packet with IP options took the feature path:\n%s", cli(t, ch, "show errors"))
		}
	})
	t.Run("ICMP", func(t *testing.T) {
		replay(t, ch, "pg7", "gdpi-icmp", IP4{Src: src, Dst: dst, Proto: 1, Payload: ICMPEcho()}.Bytes())
		if f := flowOf(flows(), 0, 0); !strings.Contains(f, "ICMP") {
			t.Fatalf("no ICMP flow:\n%s", flows())
		}
	})
	t.Run("left alone", func(t *testing.T) {
		before := counter(t, ch, "gdpi-ip4-input", "not TCP/UDP/ICMP")
		replay(t, ch, "pg7", "gdpi-other",
			// A later fragment: its first bytes are data, not ports.
			IP4{Src: src, Dst: dst, Proto: 17, FragOffset: 100, Payload: UDP(7000, 7001, []byte("frag"))}.Bytes(),
			// The UDP header cut to 2 bytes by the IP length.
			IP4{Src: src, Dst: dst, Proto: 17, Payload: []byte{0x1b, 0x58}}.Bytes(),
			// A protocol gdpi does not track (GRE).
			IP4{Src: src, Dst: dst, Proto: 47, Payload: []byte{0, 0, 8, 0}}.Bytes())
		if got := counter(t, ch, "gdpi-ip4-input", "not TCP/UDP/ICMP") - before; got != 3 {
			t.Fatalf("%d packets counted as not tracked, want 3 (6: gdpi is in the feature chain twice)", got)
		}
		out := flows()
		for _, p := range []int{7000, 7001, 0x1b58} {
			if strings.Contains(out, fmt.Sprintf("%s:%d ", src, p)) {
				t.Fatalf("a flow for a packet gdpi must leave alone:\n%s", out)
			}
		}
	})
	alive(t, ch, "the gdpi node tests")
}

// TestPluginGdpiNodeIPv6 feeds gdpi's IPv6 input node (ADR-0098): classification with the host
// name and URL categories, extension headers before the transport header, ICMPv6, and the
// packets it must leave alone.
func TestPluginGdpiNodeIPv6(t *testing.T) {
	ch := vppChannel(t)
	var db bytes.Buffer
	if err := urlcat.Build(&db, []urlcat.Category{{Name: "gambling", Domains: []string{"bet.example"}}}); err != nil {
		t.Fatal(err)
	}
	dbPath := shared(t, "plugintest-urlcat6.db", db.Bytes())
	if err := ch.SendRequest(&gdpi.GdpiURLDbLoad{ID: 43, Path: dbPath}).ReceiveReply(&gdpi.GdpiURLDbLoadReply{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ch.SendRequest(&gdpi.GdpiURLDbLoad{}).ReceiveReply(&gdpi.GdpiURLDbLoadReply{}) })
	sw := pgInterface(t, ch, "pg8", "10.78.0.1/24", "2001:db8:78::1/64")
	if err := ch.SendRequest(&gdpi.GdpiEnableDisable{SwIfIndex: sw, Enable: true}).ReceiveReply(&gdpi.GdpiEnableDisableReply{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ch.SendRequest(&gdpi.GdpiEnableDisable{SwIfIndex: sw}).ReceiveReply(&gdpi.GdpiEnableDisableReply{})
	})
	src := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, byte(1 + rand.IntN(250)), byte(1 + rand.IntN(250))})
	dst := netip.MustParseAddr("2001:db8:80::80")
	flows := func() string { return cli(t, ch, "show gdpi flows verbose max 100000") }
	flowOf := func(out string, sport, dport int) string {
		re := regexp.MustCompile(regexp.QuoteMeta(fmt.Sprintf("[%s]:%d -> [%s]:%d", src, sport, dst, dport)) + `.*(\n\s+category.*)?`)
		return re.FindString(out)
	}

	t.Run("TLS with SNI", func(t *testing.T) {
		replay(t, ch, "pg8", "gdpi6-tls", conversation6(src, dst, 40000, 443, ClientHello("www.Bet.Example"), ServerHello())...)
		f := flowOf(flows(), 40000, 443)
		if !strings.Contains(f, "TLS") || !strings.Contains(f, "host www.bet.example") || !strings.Contains(f, "web categories 0x1") {
			t.Fatalf("IPv6 flow not classified with its host and category:\n%s\nall flows:\n%s", f, flows())
		}
	})
	t.Run("cut packet", func(t *testing.T) {
		// A request larger than a buffer arrives as a chain: nDPI is given the first segment,
		// with the payload length fitted to it (ADR-0098; nDPI skips an IPv6 packet whose
		// payload length runs past the bytes it is given).
		big := []byte("GET / HTTP/1.1\r\nHost: big.example\r\nX-Pad: " + strings.Repeat("p", 3000) + "\r\n\r\n")
		replay(t, ch, "pg8", "gdpi6-cut", conversation6(src, dst, 40002, 80, big,
			[]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))...)
		if f := flowOf(flows(), 40002, 80); !strings.Contains(f, "host big.example") {
			t.Fatalf("the cut packet was not inspected:\n%s", f)
		}
	})
	t.Run("extension headers", func(t *testing.T) {
		// Destination options, then UDP: the ports come after the extension header.
		replay(t, ch, "pg8", "gdpi6-ext",
			IP6{Src: src, Dst: dst, Proto: 17, Next: 60, Ext: DestOpts(17), Payload: UDP(5353, 9999, []byte("x"))}.Bytes(),
			// A first fragment: its transport header is there.
			IP6{Src: src, Dst: dst, Proto: 17, Next: 44, Ext: Fragment(17, 0, true), Payload: UDP(5354, 9999, []byte("y"))}.Bytes())
		out := flows()
		if flowOf(out, 5353, 9999) == "" || flowOf(out, 5354, 9999) == "" {
			t.Fatalf("no flows with the ports after the extension headers:\n%s", out)
		}
	})
	t.Run("ICMPv6", func(t *testing.T) {
		replay(t, ch, "pg8", "gdpi6-icmp", IP6{Src: src, Dst: dst, Proto: 58, Payload: ICMP6Echo()}.Bytes())
		if flowOf(flows(), 0, 0) == "" {
			t.Fatalf("no ICMPv6 flow:\n%s", flows())
		}
	})
	t.Run("left alone", func(t *testing.T) {
		before := counter(t, ch, "gdpi-ip6-input", "not TCP/UDP/ICMP")
		replay(t, ch, "pg8", "gdpi6-other",
			// A later fragment: no transport header.
			IP6{Src: src, Dst: dst, Proto: 17, Next: 44, Ext: Fragment(17, 100, false), Payload: []byte("data data")}.Bytes(),
			// ESP: encrypted, no ports.
			IP6{Src: src, Dst: dst, Proto: 50, Payload: []byte{0, 0, 0, 1, 0, 0, 0, 1, 1, 2, 3, 4}}.Bytes(),
			// A destination options header cut short by the payload length.
			IP6{Src: src, Dst: dst, Proto: 17, Next: 60, Ext: []byte{17, 4}}.Bytes())
		if got := counter(t, ch, "gdpi-ip6-input", "not TCP/UDP/ICMP") - before; got != 3 {
			t.Fatalf("%d packets counted as not tracked, want 3", got)
		}
	})
	alive(t, ch, "the gdpi IPv6 node tests")
}
