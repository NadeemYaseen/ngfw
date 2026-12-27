package pppoesrv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/netns"
)

// The notice page of notice mode (ADR-0093 §4): on the notice address in the data-plane
// namespace, a DNS responder that answers every name with the notice address, and an HTTP
// server that says why the subscriber has no service.

// maxNoticeConns bounds the notice page's open connections (network-service checklist item 4):
// more wait in the kernel's backlog.
const maxNoticeConns = 64

// limitListener accepts at most n connections at a time.
func limitListener(l net.Listener, n int) net.Listener {
	return &limited{Listener: l, sem: make(chan struct{}, n)}
}

type limited struct {
	net.Listener
	sem chan struct{}
}

func (l *limited) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

type noticeState struct {
	addr netip.Addr
	udp  *net.UDPConn
	http *http.Server
}

// ServeNotice keeps the notice DNS and HTTP servers on the configured notice address until ctx
// ends; it follows a changed address and retries a bind that fails (the address reaches the
// namespace with the VPP renderer).
func (s *Service) ServeNotice(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	defer s.closeNotice()
	for {
		var want netip.Addr
		if _, srv := s.server(); srv != nil {
			want, _ = netip.ParseAddr(srv.NoticeAddress)
		}
		if want != s.notice.addr || (want.IsValid() && s.notice.udp == nil) {
			s.closeNotice()
			if want.IsValid() {
				if err := s.openNotice(want); err != nil {
					s.Log.Debug("notice page not serving yet", "address", want, "err", err)
				} else {
					s.Log.Info("PPPoE notice page serving", "address", want)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) openNotice(a netip.Addr) error {
	var udp *net.UDPConn
	var tcp net.Listener
	err := func() error {
		var err error
		ctx := context.Background()
		if udp, err = netns.ListenUDPNetwork(ctx, s.Netns, "udp4", netip.AddrPortFrom(a, 53).String()); err != nil {
			return err
		}
		if tcp, err = netns.ListenTCP(ctx, s.Netns, "tcp4", netip.AddrPortFrom(a, 80).String()); err != nil {
			_ = udp.Close()
			return err
		}
		return nil
	}()
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: http.HandlerFunc(s.noticePage), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	s.notice = noticeState{addr: a, udp: udp, http: hs}
	go s.answerDNS(udp, a)
	go func() { _ = hs.Serve(limitListener(tcp, maxNoticeConns)) }()
	return nil
}

func (s *Service) closeNotice() {
	if s.notice.udp != nil {
		_ = s.notice.udp.Close()
	}
	if s.notice.http != nil {
		_ = s.notice.http.Close()
	}
	s.notice = noticeState{}
}

func (s *Service) answerDNS(c *net.UDPConn, a netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if out := dnsAnswer(buf[:n], a); out != nil {
			_, _ = c.WriteToUDPAddrPort(out, from)
		}
	}
}

// dnsAnswer answers a DNS query: an A query of class IN with addr (TTL 10 s), any other type
// with no answer, a query that is not a standard query with NOTIMP. nil drops a malformed one.
func dnsAnswer(q []byte, addr netip.Addr) []byte {
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil
	}
	// The question: labels up to the root, then type and class.
	i := 12
	for {
		if i >= len(q) {
			return nil
		}
		l := int(q[i])
		if l == 0 {
			i++
			break
		}
		if l&0xc0 != 0 || l > 63 {
			return nil
		}
		i += 1 + l
	}
	if i+4 > len(q) {
		return nil
	}
	qtype, qclass := binary.BigEndian.Uint16(q[i:i+2]), binary.BigEndian.Uint16(q[i+2:i+4])
	end := i + 4
	out := make([]byte, 0, end+16)
	out = append(out, q[0], q[1])
	opcode := (q[2] >> 3) & 0x0f
	flags := uint16(0x8400) | uint16(q[2]&0x01)<<8 // QR, AA, RD copied
	if opcode != 0 {
		flags |= 4 // NOTIMP
	}
	out = binary.BigEndian.AppendUint16(out, flags|uint16(opcode)<<11)
	answer := opcode == 0 && qtype == 1 && qclass == 1
	out = binary.BigEndian.AppendUint16(out, 1)
	if answer {
		out = binary.BigEndian.AppendUint16(out, 1)
	} else {
		out = binary.BigEndian.AppendUint16(out, 0)
	}
	out = append(out, 0, 0, 0, 0) // no authority or additional records
	out = append(out, q[12:end]...)
	if answer {
		a4 := addr.As4()
		out = append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4)
		out = append(out, a4[:]...)
	}
	return out
}

// noticePage says why the subscriber at the request's address has no service.
func (s *Service) noticePage(w http.ResponseWriter, r *http.Request) {
	reason, msg := "", ""
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		s.mu.Lock()
		for _, x := range s.sessions {
			if x.Address == ap.Addr().Unmap() {
				reason = x.Notice
			}
		}
		s.mu.Unlock()
	}
	if _, srv := s.server(); srv != nil {
		msg = srv.NoticeMessage
	}
	text := map[string]string{
		NoticeExpired:      "Your account has expired.",
		NoticeQuotaDaily:   "You have used today's allowance. Access resumes at midnight.",
		NoticeQuotaMonthly: "You have used this month's allowance. Access resumes on the first day of next month.",
	}[reason]
	if text == "" {
		text = "Internet access is paused for this connection."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	body := strings.ReplaceAll(html.EscapeString(msg), "\n", "<br>")
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>Internet access paused</title><style>body{font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;line-height:1.5;color:#222;background:#fff}`+
		`h1{font-size:1.4rem}</style></head><body><h1>Internet access paused</h1><p>%s</p><p>%s</p></body></html>`, html.EscapeString(text), body)
}
