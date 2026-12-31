package tlsproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/hostroute"
)

// seg is one decoded copy frame.
type seg struct {
	fromClient bool
	flags      byte
	seq, ack   uint32
	payload    []byte
}

// decode checks a VXLAN datagram of the copy (header, MACs, IP and TCP checksums) and returns
// its TCP segment.
func decode(t *testing.T, f []byte, cli, srv netip.AddrPort) seg {
	t.Helper()
	if len(f) < 8+14+20+20 || f[0] != 0x08 || binary.BigEndian.Uint32(f[4:])>>8 != hostroute.TLSCopyVNI {
		t.Fatalf("VXLAN header % x", f[:8])
	}
	if len(f)-8 > copyFrame+14 {
		t.Fatalf("frame of %d bytes over the device's MTU", len(f)-8)
	}
	e := f[8:]
	own, _ := net.ParseMAC(hostroute.TLSCopyMAC)
	if bytes.Equal(e[0:6], own) || bytes.Equal(e[6:12], own) {
		t.Fatal("a frame to or from gc-tlscopy's own MAC: the kernel would take it in")
	}
	var src, dst netip.Addr
	var t4 []byte
	ip := e[14:]
	switch binary.BigEndian.Uint16(e[12:]) {
	case 0x0800:
		if fold(sum(ip[:20], 0)) != 0xffff {
			t.Fatal("IPv4 header checksum")
		}
		if int(binary.BigEndian.Uint16(ip[2:])) != len(ip) || ip[9] != 6 {
			t.Fatalf("IPv4 length %d of %d, protocol %d", binary.BigEndian.Uint16(ip[2:]), len(ip), ip[9])
		}
		src, _ = netip.AddrFromSlice(ip[12:16])
		dst, _ = netip.AddrFromSlice(ip[16:20])
		t4 = ip[20:]
	case 0x86dd:
		if int(binary.BigEndian.Uint16(ip[4:])) != len(ip)-40 || ip[6] != 6 {
			t.Fatal("IPv6 length or next header")
		}
		src, _ = netip.AddrFromSlice(ip[8:24])
		dst, _ = netip.AddrFromSlice(ip[24:40])
		t4 = ip[40:]
	default:
		t.Fatalf("ethertype %x", e[12:14])
	}
	ps := sum(src.AsSlice(), 0)
	ps = sum(dst.AsSlice(), ps)
	ps += 6 + uint32(len(t4))
	if fold(sum(t4, ps)) != 0xffff {
		t.Fatal("TCP checksum")
	}
	sp, dp := binary.BigEndian.Uint16(t4[0:]), binary.BigEndian.Uint16(t4[2:])
	s := seg{flags: t4[13], seq: binary.BigEndian.Uint32(t4[4:]), ack: binary.BigEndian.Uint32(t4[8:]), payload: t4[20:]}
	switch {
	case netip.AddrPortFrom(src, sp) == cli && netip.AddrPortFrom(dst, dp) == srv:
		s.fromClient = true
	case netip.AddrPortFrom(src, sp) == srv && netip.AddrPortFrom(dst, dp) == cli:
	default:
		t.Fatalf("segment %s:%d -> %s:%d", src, sp, dst, dp)
	}
	return s
}

// tcpCheck replays the segments as each end sees them: sequence numbers continue, every byte
// in flight is within the 64 KiB window the other side acknowledged, and returns each side's
// data and whether it opened and closed.
func tcpCheck(t *testing.T, segs []seg) (fromClient, fromServer []byte) {
	t.Helper()
	if len(segs) < 3 || segs[0].flags != tcpSYN || segs[1].flags != tcpSYN|tcpACK || segs[2].flags != tcpACK {
		t.Fatalf("no three-way handshake: %+v", segs[:min(3, len(segs))])
	}
	next := map[bool]uint32{true: segs[0].seq + 1, false: segs[1].seq + 1}
	acked := map[bool]uint32{true: next[true], false: next[false]} // what the other side acknowledged
	if segs[1].ack != next[true] {
		t.Fatal("SYN-ACK does not acknowledge the SYN")
	}
	data := map[bool]*bytes.Buffer{true: {}, false: {}}
	for i, s := range segs[2:] {
		if s.seq != next[s.fromClient] {
			t.Fatalf("segment %d: seq %d, want %d", i+2, s.seq, next[s.fromClient])
		}
		if s.flags&tcpACK != 0 {
			if s.ack != next[!s.fromClient] {
				t.Fatalf("segment %d: ack %d, want %d", i+2, s.ack, next[!s.fromClient])
			}
			acked[!s.fromClient] = s.ack
		}
		data[s.fromClient].Write(s.payload)
		next[s.fromClient] += uint32(len(s.payload))
		if s.flags&tcpFIN != 0 {
			next[s.fromClient]++
		}
		if inFlight := next[s.fromClient] - acked[s.fromClient]; inFlight > 65535 {
			t.Fatalf("segment %d: %d bytes beyond the acknowledged window", i+2, inFlight)
		}
	}
	return data[true].Bytes(), data[false].Bytes()
}

func drain(c *Copier) [][]byte {
	var out [][]byte
	for {
		select {
		case b := <-c.queue:
			out = append(out, b...)
		default:
			return out
		}
	}
}

// TestCopyStream: an exchange and the close, over IPv4 and IPv6, as valid TCP; the window is
// respected with a body of many segments; the client's address and port stay, the server's
// port is 80.
func TestCopyStream(t *testing.T) {
	for _, tc := range []struct{ cli, srv string }{{"10.1.0.10:51000", "203.0.113.7:443"}, {"[2001:db8:1::10]:51001", "[2001:db8:2::7]:443"}} {
		c := &Copier{Sources: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}}
		s := c.Stream(netip.MustParseAddrPort(tc.cli), netip.MustParseAddrPort(tc.srv))
		if s == nil {
			t.Fatal("no stream for an inspected client")
		}
		cli, srv := netip.MustParseAddrPort(tc.cli), netip.AddrPortFrom(netip.MustParseAddrPort(tc.srv).Addr(), CopyServerPort)
		req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		resp := append([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"), bytes.Repeat([]byte("y"), 100000)...)
		s.Exchange(req, resp)
		s.Exchange(req, []byte("HTTP/1.1 204 No Content\r\n\r\n"))
		s.Close()
		s.Close()
		s.Exchange(req, resp) // after the close: nothing
		var segs []seg
		for _, f := range drain(c) {
			segs = append(segs, decode(t, f, cli, srv))
		}
		up, down := tcpCheck(t, segs)
		if string(up) != string(req)+string(req) || !bytes.HasPrefix(down, resp) || len(down) != len(resp)+len("HTTP/1.1 204 No Content\r\n\r\n") {
			t.Fatalf("%s: data %d up, %d down", tc.cli, len(up), len(down))
		}
		last := segs[len(segs)-3:]
		if last[0].flags != tcpFIN|tcpACK || last[1].flags != tcpFIN|tcpACK || last[2].flags != tcpACK {
			t.Fatalf("%s: no FIN from each side: %+v", tc.cli, last)
		}
	}
}

// TestCopySources: only inspected clients are copied; an IPv4-mapped client is taken as IPv4.
func TestCopySources(t *testing.T) {
	c := &Copier{Sources: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}}
	srv := netip.MustParseAddrPort("203.0.113.7:443")
	if c.Stream(netip.MustParseAddrPort("10.2.0.5:1000"), srv) != nil {
		t.Fatal("a client outside the sources")
	}
	if s := c.Stream(netip.MustParseAddrPort("[::ffff:10.1.0.5]:1000"), srv); s == nil || !s.cli.Addr().Is4() {
		t.Fatal("an IPv4-mapped client")
	}
	var none *Copier
	if none.Stream(netip.MustParseAddrPort("10.1.0.5:1000"), srv) != nil {
		t.Fatal("a nil copier copies")
	}
	var ns *CopyStream
	ns.Exchange(nil, nil)
	ns.Close()
}

// TestCopyQueueFull: an exchange that finds the queue full is dropped whole and counted; the
// stream goes on consistently with the next one (here: it was never opened, so it opens then).
func TestCopyQueueFull(t *testing.T) {
	c := &Copier{Sources: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	c.init()
	for range copyQueue {
		c.queue <- nil
	}
	cli, srv := netip.MustParseAddrPort("10.0.0.1:1000"), netip.MustParseAddrPort("192.0.2.1:443")
	s := c.Stream(cli, srv)
	s.Exchange([]byte("GET /1 HTTP/1.1\r\n\r\n"), []byte("HTTP/1.1 204 No Content\r\n\r\n"))
	if c.Dropped.Load() != 1 || s.open {
		t.Fatalf("dropped %d, open %v", c.Dropped.Load(), s.open)
	}
	drain(c)
	s.Exchange([]byte("GET /2 HTTP/1.1\r\n\r\n"), []byte("HTTP/1.1 204 No Content\r\n\r\n"))
	var segs []seg
	for _, f := range drain(c) {
		if f != nil {
			segs = append(segs, decode(t, f, cli, netip.AddrPortFrom(srv.Addr(), CopyServerPort)))
		}
	}
	if up, _ := tcpCheck(t, segs); string(up) != "GET /2 HTTP/1.1\r\n\r\n" {
		t.Fatalf("after the drop: %q", up)
	}
	// Headers over the limit: counted, nothing sent.
	s.Exchange(nil, []byte("x"))
	if c.Dropped.Load() != 2 || len(drain(c)) != 0 {
		t.Fatal("an exchange without its rendering")
	}
}

// TestRenderMessages: HTTP/1.1 with the framing of the body as copied, Host from the request,
// headers in a fixed order; no length where HTTP has no body.
func TestRenderMessages(t *testing.T) {
	r, _ := http.NewRequest(http.MethodPost, "https://shop.example/cart?id=1", nil)
	r.Host = "shop.example"
	r.Proto = "HTTP/2.0"
	r.Header = http.Header{"X-B": {"2"}, "A": {"1", "1b"}, "Transfer-Encoding": {"chunked"}, "Content-Length": {"99"}, "Host": {"evil"}}
	got := string(RenderRequest(r, []byte("body")))
	want := "POST /cart?id=1 HTTP/1.1\r\nHost: shop.example\r\nA: 1\r\nA: 1b\r\nX-B: 2\r\nContent-Length: 4\r\n\r\nbody"
	if got != want {
		t.Fatalf("request:\n%q\nwant\n%q", got, want)
	}
	g, _ := http.NewRequest(http.MethodGet, "https://shop.example/", nil)
	if s := string(RenderRequest(g, nil)); strings.Contains(s, "Content-Length") {
		t.Fatalf("GET without a body: %q", s)
	}
	resp := string(RenderResponse(200, http.Header{"Content-Encoding": {"gzip"}, "Transfer-Encoding": {"chunked"}}, []byte("zz")))
	if resp != "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nzz" {
		t.Fatalf("response %q", resp)
	}
	if s := string(RenderResponse(304, nil, nil)); s != "HTTP/1.1 304 Not Modified\r\n\r\n" {
		t.Fatalf("304 %q", s)
	}
	big := http.Header{"X": {strings.Repeat("v", copyHeaderLimit)}}
	if RenderResponse(200, big, nil) != nil {
		t.Fatal("headers over the limit")
	}
}

// TestCopyConstants: the proxy, the agent's devices and Suricata's configuration agree.
func TestCopyConstants(t *testing.T) {
	if CopyAddr != netip.AddrPortFrom(hostroute.TLSCopyLocal, hostroute.TLSCopyPort).String() || CopyVNI != hostroute.TLSCopyVNI || copyFrame != hostroute.TLSCopyMTU {
		t.Fatal("tlsproxy and hostroute disagree on the copy device")
	}
	own, _ := net.ParseMAC(hostroute.TLSCopyMAC)
	if bytes.Equal(copyClientMAC[:], own) || bytes.Equal(copyServerMAC[:], own) {
		t.Fatal("the copy is sent to the device's own MAC")
	}
}

// TestProxyCopiesExchanges: through the proxy, over HTTP/1.1 and HTTP/2, each forwarded
// exchange reaches the copy with its request body; a blocked request does not; the copy ends
// when the client connection does.
func TestProxyCopiesExchanges(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		c := &Copier{Sources: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
		c.init()
		hs := newHarness(t, h2, true, func(p *Proxy) { p.Copy = c })
		cl := hs.client(hs.caPool(), h2)
		if _, _, _, err := hs.get(cl, "https://example.com/first?q=1"); err != nil {
			t.Fatal(err)
		}
		if st, _, _, _ := hs.get(cl, "https://example.com/bad/thing"); st != http.StatusForbidden {
			t.Fatalf("blocked request: %d", st)
		}
		resp, err := cl.Post("https://example.com/upload", "text/plain", strings.NewReader("posted-data"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		cl.CloseIdleConnections()
		var frames [][]byte
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			frames = append(frames, drain(c)...)
			if n := len(frames); n > 3 && decodeFlags(frames[n-1]) == tcpACK && decodeFlags(frames[n-2]) == tcpFIN|tcpACK {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if len(frames) == 0 {
			t.Fatalf("h2=%v: nothing copied", h2)
		}
		// The client end is the proxy's view of the client: its first frame's source.
		first := frames[0][8+14:]
		cliAddr, _ := netip.AddrFromSlice(first[12:16])
		cli := netip.AddrPortFrom(cliAddr, binary.BigEndian.Uint16(first[20:]))
		srv := netip.AddrPortFrom(netip.MustParseAddrPort(hs.upstream.Listener.Addr().String()).Addr(), CopyServerPort)
		var segs []seg
		for _, f := range frames {
			segs = append(segs, decode(t, f, cli, srv))
		}
		up, down := tcpCheck(t, segs)
		u, d := string(up), string(down)
		for _, w := range []string{"GET /first?q=1 HTTP/1.1\r\nHost: example.com\r\n", "POST /upload HTTP/1.1\r\nHost: example.com\r\n", "Content-Length: 11\r\n\r\nposted-data"} {
			if !strings.Contains(u, w) {
				t.Fatalf("h2=%v: no %q in the copy's requests:\n%s", h2, w, u)
			}
		}
		if strings.Contains(u, "/bad/thing") {
			t.Fatalf("h2=%v: a blocked request was copied", h2)
		}
		if !strings.Contains(d, "hello from example.com/first over") || !strings.Contains(d, "hello from example.com/upload over") || strings.Count(d, "HTTP/1.1 200 OK\r\n") != 2 {
			t.Fatalf("h2=%v: responses:\n%s", h2, d)
		}
	}
}

func decodeFlags(f []byte) byte {
	e := f[8:]
	if binary.BigEndian.Uint16(e[12:]) == 0x0800 {
		return e[14+20+13]
	}
	return e[14+40+13]
}
