package routers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/radacct"
)

const (
	maxLine     = 16 << 10
	maxConns    = 512 // all routers
	maxPerHost  = 16
	readBuffer  = 32 << 20
	congestWait = 100 * time.Millisecond
)

func sendsSyslog(r *router) bool { return r.set.Syslog != "" }

// listen opens the sockets and serves them; the returned function closes them.
func (s *Service) listen(ctx context.Context) (func(), *dropWatch, error) {
	var open []io.Closer
	var drops *dropWatch
	stop := func() {
		for _, c := range open {
			_ = c.Close()
		}
	}
	udp := func(addr string, serve func(pkt []byte, from netip.AddrPort, c *net.UDPConn)) error {
		a, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		c, err := net.ListenUDP("udp", a)
		if err != nil {
			return err
		}
		_ = c.SetReadBuffer(readBuffer)
		open = append(open, c)
		if addr == s.cfg.SyslogAddr {
			if read, err := udpDrops(c); err != nil {
				s.log.Warn("lost syslog messages cannot be noticed", "err", err)
			} else {
				drops = &dropWatch{read: read, at: s.cfg.Now()}
			}
		}
		go func() {
			b := make([]byte, 65535)
			for {
				n, from, err := c.ReadFromUDPAddrPort(b)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err == nil {
					serve(b[:n], from, c)
				}
			}
		}()
		return nil
	}
	if s.cfg.SyslogAddr != "" {
		if err := udp(s.cfg.SyslogAddr, func(p []byte, from netip.AddrPort, _ *net.UDPConn) { s.Syslog(p, from.Addr()) }); err != nil {
			stop()
			return nil, nil, fmt.Errorf("syslog: %w", err)
		}
		l, err := net.Listen("tcp", s.cfg.SyslogAddr)
		if err != nil {
			stop()
			return nil, nil, fmt.Errorf("syslog: %w", err)
		}
		open = append(open, l)
		go s.accept(ctx, l)
		s.log.Info("receiving routers' NAT logs", "addr", s.cfg.SyslogAddr)
	}
	if s.cfg.RADIUSAddr != "" {
		if err := udp(s.cfg.RADIUSAddr, func(p []byte, from netip.AddrPort, c *net.UDPConn) {
			if a := s.Accounting(p, from.Addr()); a != nil {
				_, _ = c.WriteToUDPAddrPort(a, from)
			}
		}); err != nil {
			stop()
			return nil, nil, fmt.Errorf("RADIUS accounting: %w", err)
		}
		s.log.Info("receiving RADIUS accounting", "addr", s.cfg.RADIUSAddr)
	}
	return stop, drops, nil
}

// Syslog takes one datagram; some routers put several lines in one.
func (s *Service) Syslog(p []byte, from netip.Addr) {
	r := s.from(from, "syslog", sendsSyslog)
	if r == nil {
		return
	}
	now := s.cfg.Now()
	for l := range strings.Lines(string(p)) {
		if l = strings.TrimRight(l, "\r\n\x00"); l != "" {
			s.line(r, l, now)
		}
	}
}

func (s *Service) accept(ctx context.Context, l net.Listener) {
	var mu sync.Mutex
	conns := map[net.Conn]netip.Addr{}
	context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		for c := range conns {
			_ = c.Close()
		}
	})
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil || s.from(ap.Addr(), "syslog", sendsSyslog) == nil {
			_ = c.Close()
			continue
		}
		mu.Lock()
		same := 0
		for _, a := range conns {
			if a == ap.Addr() {
				same++
			}
		}
		if len(conns) >= maxConns || same >= maxPerHost {
			mu.Unlock()
			_ = c.Close()
			continue
		}
		conns[c] = ap.Addr()
		mu.Unlock()
		go func() {
			s.stream(ctx, c, ap.Addr())
			_ = c.Close()
			mu.Lock()
			delete(conns, c)
			mu.Unlock()
		}()
	}
}

// stream reads syslog over TCP (RFC 6587): each message preceded by its length, or one a line.
func (s *Service) stream(ctx context.Context, c io.Reader, from netip.Addr) {
	b := bufio.NewReaderSize(c, 256<<10)
	for {
		m, err := frame(b)
		if m != "" {
			// The router may have been removed or changed since it connected.
			r := s.from(from, "syslog", sendsSyslog)
			if r == nil {
				return
			}
			s.line(r, m, s.cfg.Now())
		}
		if err != nil || ctx.Err() != nil {
			return
		}
		for s.buf.congested() && ctx.Err() == nil {
			time.Sleep(congestWait) // the router keeps what we do not read
		}
	}
}

func frame(b *bufio.Reader) (string, error) {
	n := 0
	for i := 0; i < 6; i++ {
		p, err := b.Peek(i + 1)
		if err != nil {
			break
		}
		if ch := p[i]; ch >= '0' && ch <= '9' {
			n = n*10 + int(ch-'0')
			continue
		} else if ch == ' ' && i > 0 && n > 0 && n <= 65535 {
			if p, err := b.Peek(i + 2); err != nil || p[i+1] != '<' {
				break
			}
			_, _ = b.Discard(i + 1)
			buf := make([]byte, n)
			if _, err := io.ReadFull(b, buf); err != nil {
				return "", err
			}
			return strings.TrimRight(string(buf), "\r\n\x00"), nil
		}
		break
	}
	// One message a line; the rest of a line that is too long is skipped.
	var line []byte
	for {
		part, err := b.ReadSlice('\n')
		if room := maxLine - len(line); room > 0 {
			line = append(line, part[:min(room, len(part))]...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return strings.Trim(string(line), "\r\n\x00"), err
	}
}

// Accounting takes one RADIUS Accounting-Request and returns the answer, nil for none.
func (s *Service) Accounting(p []byte, from netip.Addr) []byte {
	sender := s.from(from, "radius", func(r *router) bool { return r.set.RADIUS && len(r.secret) > 0 })
	if sender == nil {
		return nil
	}
	now := s.cfg.Now()
	q, err := radacct.Decode(p, sender.secret)
	if err != nil {
		s.note(sender, func(v *store.RouterSeen) { v.Unreadable++; v.LastUnread = "RADIUS: " + err.Error() })
		return nil
	}
	// A RADIUS server forwards the accounting of many access servers: each is known by its address.
	nas := sender
	if x := s.access(q.NASAddr); x != nil && x.tenant == sender.tenant {
		nas = x
	}
	name := nas.name
	if nas == sender && q.NASAddr.IsValid() && !sender.has(q.NASAddr) {
		if name = q.NASID; name == "" {
			name = q.NASAddr.String()
		}
	}
	q.Track(s.Tracker, natDevice(nas), "radius", name, now)
	s.note(sender, func(v *store.RouterSeen) { v.LastLogin = now })
	if nas != sender {
		s.note(nas, func(v *store.RouterSeen) { v.LastLogin = now })
	}
	return radacct.Response(p, sender.secret)
}

func (s *Service) access(a netip.Addr) *router {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byAddr[a.Unmap()]
}

func (r *router) has(a netip.Addr) bool {
	for _, x := range r.addrs {
		if x == a.Unmap().String() {
			return true
		}
	}
	return false
}
