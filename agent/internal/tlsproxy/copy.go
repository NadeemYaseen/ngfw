package tlsproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The decrypted copy for the IDS/IPS (ADR-0182): each relayed exchange is written as HTTP/1.1
// on a synthesized TCP connection, in Ethernet frames carried as VXLAN over loopback to a
// kernel device (gc-tlscopy) that Suricata captures. The kernel drops the frames after the
// capture point: they are addressed to another MAC.
const (
	// CopyAddr is the VXLAN endpoint of gc-tlscopy in the data-plane namespace.
	CopyAddr = "127.0.0.1:4789"
	// CopyVNI is gc-tlscopy's VXLAN network identifier.
	CopyVNI = 4085
	// CopyServerPort is the copy's server port: rules for $HTTP_PORTS apply to it, and the agent
	// puts 443 back in the records.
	CopyServerPort = 80
	// CopyBodyLimit is how much of each body is copied: more than Suricata inspects or hashes
	// (render.HTTPBodyLimit, 100 KiB).
	CopyBodyLimit = 256 << 10
	// copyHeaderLimit skips exchanges with larger header blocks.
	copyHeaderLimit = 64 << 10
	// copyFrame is the largest inner frame (gc-tlscopy's MTU is 9000).
	copyFrame = 9000
	copyQueue = 1024
)

// The inner frames' MACs: neither is gc-tlscopy's own (render.TLSCopyMAC), so the kernel drops
// what it decapsulates as addressed to another host.
var (
	copyClientMAC = [6]byte{0x02, 0x67, 0x63, 0x00, 0x00, 0x01}
	copyServerMAC = [6]byte{0x02, 0x67, 0x63, 0x00, 0x00, 0x02}
)

// Copier sends decrypted copies. A nil Copier copies nothing.
type Copier struct {
	// Addr is the VXLAN endpoint (empty: CopyAddr).
	Addr string
	// Sources are the clients whose traffic Suricata inspects (agent: ids_sources). Empty: none.
	Sources []netip.Prefix
	Logger  *slog.Logger

	// Sent counts frames written; Dropped exchanges (and closes) that found the queue full or
	// too large headers; Errors failed writes (Suricata not running: the device is missing).
	Sent, Dropped, Errors atomic.Int64

	once  sync.Once
	queue chan [][]byte
	dial  func() (net.Conn, error) // tests: a socket in another namespace
}

func (c *Copier) init() {
	c.once.Do(func() { c.queue = make(chan [][]byte, copyQueue) })
}

// Run writes queued frames until ctx ends.
func (c *Copier) Run(ctx context.Context) {
	c.init()
	addr := c.Addr
	if addr == "" {
		addr = CopyAddr
	}
	var conn net.Conn
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case batch := <-c.queue:
			if conn == nil {
				dial := c.dial
				if dial == nil {
					dial = func() (net.Conn, error) { return net.Dial("udp", addr) }
				}
				var err error
				if conn, err = dial(); err != nil {
					c.Errors.Add(int64(len(batch)))
					conn = nil
					continue
				}
			}
			for _, f := range batch {
				if _, err := conn.Write(f); err != nil {
					c.Errors.Add(1)
					continue
				}
				c.Sent.Add(1)
			}
		}
	}
}

// Report logs the counters every interval while drops or errors rise, until ctx ends.
func (c *Copier) Report(ctx context.Context, every time.Duration) {
	var lastD, lastE int64
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d, e := c.Dropped.Load(), c.Errors.Load()
			if (d != lastD || e != lastE) && c.Logger != nil {
				c.Logger.Warn("decrypted copy for the IDS: exchanges dropped or frames not delivered",
					"dropped", d-lastD, "errors", e-lastE, "frames_sent", c.Sent.Load())
			}
			lastD, lastE = d, e
		}
	}
}

// Stream starts the copy of one client connection: nil when the client is not inspected.
func (c *Copier) Stream(client, server netip.AddrPort) *CopyStream {
	if c == nil {
		return nil
	}
	a := client.Addr().Unmap()
	if !slices.ContainsFunc(c.Sources, func(p netip.Prefix) bool { return p.Contains(a) }) {
		return nil
	}
	c.init()
	return &CopyStream{c: c, cli: netip.AddrPortFrom(a, client.Port()), srv: netip.AddrPortFrom(server.Addr().Unmap(), CopyServerPort)}
}

// CopyStream is one synthesized connection. Exchanges are written whole, in the order they
// complete, so HTTP/2's concurrent streams make a valid HTTP/1.1 keep-alive stream.
type CopyStream struct {
	c          *Copier
	cli, srv   netip.AddrPort
	mu         sync.Mutex
	open, done bool
	cseq, sseq uint32 // next sequence number of each side
	ipid       uint16
}

// Exchange copies one request and its response, rendered (RenderRequest, RenderResponse).
func (s *CopyStream) Exchange(req, resp []byte) {
	if s == nil {
		return
	}
	if req == nil || resp == nil {
		s.c.Dropped.Add(1) // headers over the limit
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	b := s.builder()
	if !s.open {
		var isn [8]byte
		_, _ = rand.Read(isn[:])
		b.cseq, b.sseq = binary.BigEndian.Uint32(isn[:4]), binary.BigEndian.Uint32(isn[4:])
		b.segment(true, tcpSYN, nil)
		b.cseq++
		b.segment(false, tcpSYN|tcpACK, nil)
		b.sseq++
		b.segment(true, tcpACK, nil)
	}
	b.data(true, req)
	b.segment(false, tcpACK, nil)
	b.data(false, resp)
	b.segment(true, tcpACK, nil)
	if s.c.offer(b.frames) {
		s.open, s.cseq, s.sseq, s.ipid = true, b.cseq, b.sseq, b.ipid
	}
}

// Close ends the synthesized connection with a FIN from each side.
func (s *CopyStream) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	s.done = true
	if !s.open {
		return
	}
	b := s.builder()
	b.segment(true, tcpFIN|tcpACK, nil)
	b.cseq++
	b.segment(false, tcpFIN|tcpACK, nil)
	b.sseq++
	b.segment(true, tcpACK, nil)
	s.c.offer(b.frames)
}

func (s *CopyStream) builder() *frameBuilder {
	return &frameBuilder{cli: s.cli, srv: s.srv, cseq: s.cseq, sseq: s.sseq, ipid: s.ipid}
}

// offer queues a batch without waiting: false (counted) when the queue is full.
func (c *Copier) offer(frames [][]byte) bool {
	select {
	case c.queue <- frames:
		return true
	default:
		c.Dropped.Add(1)
		return false
	}
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpPSH = 0x08
	tcpACK = 0x10
)

type frameBuilder struct {
	cli, srv   netip.AddrPort
	cseq, sseq uint32
	ipid       uint16
	frames     [][]byte
}

// data sends payload from one side in segments, advancing its sequence number. The other side
// acknowledges every copyAckEvery segments: the advertised window is 64 KiB (no scaling), and
// Suricata ignores data past the window it saw acknowledged.
func (b *frameBuilder) data(fromClient bool, p []byte) {
	mss := copyFrame - 40 - 20 // IPv6 header, TCP header
	if b.cli.Addr().Is4() {
		mss = copyFrame - 20 - 20
	}
	for i := 1; len(p) > 0; i++ {
		n := min(len(p), mss)
		b.segment(fromClient, tcpACK|tcpPSH, p[:n])
		if fromClient {
			b.cseq += uint32(n)
		} else {
			b.sseq += uint32(n)
		}
		p = p[n:]
		if i%copyAckEvery == 0 && len(p) > 0 {
			b.segment(!fromClient, tcpACK, nil)
		}
	}
}

// copyAckEvery segments of up to 9000 bytes stay under the 64 KiB window.
const copyAckEvery = 4

// segment appends one VXLAN datagram: VXLAN, Ethernet, IP, TCP and payload.
func (b *frameBuilder) segment(fromClient bool, flags byte, payload []byte) {
	src, dst := b.cli, b.srv
	smac, dmac := copyClientMAC, copyServerMAC
	seq, ack := b.cseq, b.sseq
	if !fromClient {
		src, dst = dst, src
		smac, dmac = dmac, smac
		seq, ack = ack, seq
	}
	if flags&tcpACK == 0 {
		ack = 0
	}
	v4 := src.Addr().Is4()
	ipLen := 40
	if v4 {
		ipLen = 20
	}
	tcpLen := 20 + len(payload)
	f := make([]byte, 8+14+ipLen+tcpLen)
	// VXLAN: the I flag, then the VNI.
	f[0] = 0x08
	binary.BigEndian.PutUint32(f[4:], CopyVNI<<8)
	e := f[8:]
	copy(e[0:6], dmac[:])
	copy(e[6:12], smac[:])
	ip := e[14:]
	sa, da := src.Addr().AsSlice(), dst.Addr().AsSlice()
	if v4 {
		binary.BigEndian.PutUint16(e[12:], 0x0800)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(ipLen+tcpLen))
		b.ipid++
		binary.BigEndian.PutUint16(ip[4:], b.ipid)
		binary.BigEndian.PutUint16(ip[6:], 0x4000) // don't fragment
		ip[8], ip[9] = 64, 6
		copy(ip[12:16], sa)
		copy(ip[16:20], da)
		binary.BigEndian.PutUint16(ip[10:], ^fold(sum(ip[:20], 0)))
	} else {
		binary.BigEndian.PutUint16(e[12:], 0x86dd)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(tcpLen))
		ip[6], ip[7] = 6, 64
		copy(ip[8:24], sa)
		copy(ip[24:40], da)
	}
	t := ip[ipLen:]
	binary.BigEndian.PutUint16(t[0:], src.Port())
	binary.BigEndian.PutUint16(t[2:], dst.Port())
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], ack)
	t[12] = 5 << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:], 65535)
	copy(t[20:], payload)
	// The checksum over the pseudo-header (addresses, protocol, length) and the segment.
	ps := sum(sa, 0)
	ps = sum(da, ps)
	ps += 6 + uint32(tcpLen)
	binary.BigEndian.PutUint16(t[16:], ^fold(sum(t, ps)))
	b.frames = append(b.frames, f)
}

func sum(p []byte, s uint32) uint32 {
	for len(p) >= 2 {
		s += uint32(p[0])<<8 | uint32(p[1])
		p = p[2:]
	}
	if len(p) == 1 {
		s += uint32(p[0]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// framing headers are replaced by the length of the body as copied.
func copyHeaders(b *strings.Builder, h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Transfer-Encoding", "Host":
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
}

// RenderRequest renders a request as HTTP/1.1 with the body as copied: nil when its headers are
// over the limit.
func RenderRequest(r *http.Request, body []byte) []byte {
	var b strings.Builder
	b.WriteString(r.Method + " " + r.URL.RequestURI() + " HTTP/1.1\r\nHost: " + r.Host + "\r\n")
	copyHeaders(&b, r.Header)
	if len(body) > 0 || r.ContentLength > 0 || r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
		b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	}
	b.WriteString("\r\n")
	if b.Len() > copyHeaderLimit {
		return nil
	}
	return append([]byte(b.String()), body...)
}

// RenderResponse renders a response as HTTP/1.1 with the body as copied: nil when its headers
// are over the limit.
func RenderResponse(status int, h http.Header, body []byte) []byte {
	var b strings.Builder
	text := http.StatusText(status)
	if text == "" {
		text = "Status"
	}
	b.WriteString("HTTP/1.1 " + strconv.Itoa(status) + " " + text + "\r\n")
	copyHeaders(&b, h)
	if status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified {
		b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	}
	b.WriteString("\r\n")
	if b.Len() > copyHeaderLimit {
		return nil
	}
	return append([]byte(b.String()), body...)
}

// capReader keeps the first CopyBodyLimit bytes read through it. Close does not close the
// client's body: the transport closes it when done with it, and the copy may still read what
// the server did not take (drainRequest); the server closes it after the handler. Reads are
// serialized: the transport's writer may still be reading when the handler drains.
type capReader struct {
	r   io.Reader
	mu  sync.Mutex
	buf []byte
	eof bool
}

func (c *capReader) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.eof {
		return 0, io.EOF
	}
	n, err := c.r.Read(p)
	if n > 0 {
		if room := CopyBodyLimit - len(c.buf); room > 0 {
			c.buf = append(c.buf, p[:min(n, room)]...)
		}
	}
	if err != nil {
		c.eof = true // EOF, or the body cannot be read any more
	}
	return n, err
}

func (c *capReader) Close() error { return nil }

func (c *capReader) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.buf)
}

func (c *capReader) full() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.eof || len(c.buf) >= CopyBodyLimit
}

// copyDrainTimeout bounds how long the handler waits for the rest of a request body the server
// did not read.
const copyDrainTimeout = 2 * time.Second

// exchangeCopy collects one exchange for its stream: the request body as the proxy reads it,
// the response's status and headers when they are written, and its body up to CopyBodyLimit.
// It is written when the body reaches the limit or when the handler returns.
type exchangeCopy struct {
	cs     *CopyStream
	r      *http.Request
	reqb   *capReader
	mu     sync.Mutex
	status int
	h      http.Header
	resp   []byte
	sent   bool
}

func newExchangeCopy(cs *CopyStream, r *http.Request) *exchangeCopy {
	e := &exchangeCopy{cs: cs, r: r}
	if r.Body != nil && r.Body != http.NoBody {
		e.reqb = &capReader{r: r.Body}
		r.Body = e.reqb
	}
	return e
}

// drainRequest reads what the client sent of the request body and the server did not take (a
// server may answer before reading it), up to the copy's limit and copyDrainTimeout: the copy
// then has the request as the client sent it.
func (e *exchangeCopy) drainRequest(w http.ResponseWriter) {
	if e == nil || e.reqb == nil || e.reqb.full() {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(copyDrainTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(e.reqb, CopyBodyLimit))
	_ = rc.SetReadDeadline(time.Time{})
}

// header records the final status and headers; informational answers (100, 103) are not one.
func (e *exchangeCopy) header(status int, h http.Header) {
	if e == nil || (status < 200 && status != http.StatusSwitchingProtocols) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.h == nil {
		e.status, e.h = status, h.Clone()
	}
}

func (e *exchangeCopy) body(b []byte) {
	if e == nil {
		return
	}
	e.mu.Lock()
	full := false
	if room := CopyBodyLimit - len(e.resp); room > 0 && !e.sent {
		e.resp = append(e.resp, b[:min(len(b), room)]...)
		full = len(e.resp) == CopyBodyLimit
	}
	e.mu.Unlock()
	if full {
		e.emit()
	}
}

// emit writes the exchange once. Without a response (the server failed), nothing is written.
func (e *exchangeCopy) emit() {
	e.mu.Lock()
	if e.sent || e.h == nil {
		e.sent = true
		e.mu.Unlock()
		return
	}
	e.sent = true
	status, h, resp := e.status, e.h, e.resp
	e.mu.Unlock()
	var reqb []byte
	if e.reqb != nil {
		reqb = e.reqb.bytes()
	}
	e.cs.Exchange(RenderRequest(e.r, reqb), RenderResponse(status, h, resp))
}
