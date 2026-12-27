package snmp

import (
	"context"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Options configures a Subagent.
type Options struct {
	// Socket is the master's AgentX Unix socket (snmpd's agentXSocket).
	Socket string
	// Subtrees are registered with the master at priority 1, ahead of the master's own modules.
	Subtrees []OID
	// Source returns the variables; it is called at most once per MaxAge.
	Source func(ctx context.Context) ([]VarBind, error)
	// MaxAge is how long a snapshot answers requests (default 1 s).
	MaxAge time.Duration
	// Timeout is the master's wait for our responses, sent in Open (default 5 s).
	Timeout time.Duration
	// Keepalive is the interval of Ping requests (default 30 s).
	Keepalive time.Duration
	Logger    *slog.Logger
	Now       func() time.Time
}

// Subagent is a read-only AgentX subagent.
type Subagent struct {
	opts Options
	log  *slog.Logger

	mu      sync.Mutex
	tree    *Tree
	builtAt time.Time
}

// New returns a subagent; Run connects it.
func New(opts Options) *Subagent {
	if opts.MaxAge <= 0 {
		opts.MaxAge = time.Second
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Keepalive <= 0 {
		opts.Keepalive = 30 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Subagent{opts: opts, log: opts.Logger.With("component", "snmp")}
}

// Run keeps a session with the master until ctx ends, reconnecting after every failure (the
// master is absent while SNMP is off, and restarts on every configuration change).
func (s *Subagent) Run(ctx context.Context) {
	wait, connected := time.Second, false
	for ctx.Err() == nil {
		err := s.session(ctx, func() {
			wait = time.Second
			if !connected {
				s.log.Info("registered with snmpd", "socket", s.opts.Socket)
			}
			connected = true
		})
		if ctx.Err() != nil {
			return
		}
		if connected {
			s.log.Info("snmpd session ended; reconnecting", "err", err)
			connected = false
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
	}
}

// snapshot returns a tree at most MaxAge old.
func (s *Subagent) snapshot(ctx context.Context) (*Tree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now()
	if s.tree != nil && now.Sub(s.builtAt) < s.opts.MaxAge {
		return s.tree, nil
	}
	vars, err := s.opts.Source(ctx)
	if err != nil {
		return nil, err
	}
	s.tree, s.builtAt = NewTree(vars), now
	return s.tree, nil
}

// conn wraps a session's connection: whole PDUs in, serialized PDUs out.
type conn struct {
	c       net.Conn
	wmu     sync.Mutex
	packet  uint32
	session uint32
}

func (c *conn) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.c.Write(b)
	return err
}

func (c *conn) read() (header, []byte, error) {
	hb := make([]byte, headerLen)
	if _, err := io.ReadFull(c.c, hb); err != nil {
		return header{}, nil, err
	}
	h, err := parseHeader(hb)
	if err != nil {
		return h, nil, err
	}
	payload := make([]byte, h.Length)
	if _, err := io.ReadFull(c.c, payload); err != nil {
		return h, nil, err
	}
	return h, payload, nil
}

// request sends one of our own PDUs and waits for its response (only during set-up, before
// the master sends requests).
func (c *conn) request(typ uint8, payload []byte) (uint16, error) {
	c.packet++
	id := c.packet
	if err := c.write(pdu(typ, 0, c.session, 0, id, payload)); err != nil {
		return 0, err
	}
	_ = c.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = c.c.SetReadDeadline(time.Time{}) }()
	for {
		h, p, err := c.read()
		if err != nil {
			return 0, err
		}
		if h.Type != pduResponse || h.Packet != id {
			continue
		}
		d := decoder{b: p, bo: byteOrder(h.Flags)}
		d.u32() // sysUpTime
		code := d.u16()
		if typ == pduOpen {
			c.session = h.Session
		}
		return code, d.err
	}
}

func (s *Subagent) session(ctx context.Context, ready func()) error {
	nc, err := ctlsock.Dial(ctx, s.opts.Socket)
	if err != nil {
		return err
	}
	c := &conn{c: nc}
	stop := context.AfterFunc(ctx, func() {
		// Close politely, then the connection; Run returns.
		var e encoder
		e.u8(closeShutdown)
		e.u8(0)
		e.u16(0)
		_ = c.write(pdu(pduClose, 0, c.session, 0, 0, e.b))
		_ = nc.Close()
	})
	defer stop()
	defer nc.Close()

	var e encoder
	e.u8(uint8(min(s.opts.Timeout/time.Second, 255)))
	e.u8(0)
	e.u16(0)
	e.oid(OID{}, false)
	e.octets([]byte("Gencore agent: IF-MIB from the data plane (ADR-0080)"))
	if code, err := c.request(pduOpen, e.b); err != nil || code != errNoError {
		return fmt.Errorf("agentx open: code %d: %v", code, err)
	}
	for _, t := range s.opts.Subtrees {
		var e encoder
		e.u8(0) // the session's timeout
		e.u8(1) // priority: ahead of snmpd's own modules (127)
		e.u8(0)
		e.u8(0)
		e.oid(t, false)
		if code, err := c.request(pduRegister, e.b); err != nil || code != errNoError {
			return fmt.Errorf("agentx register %s: code %d: %v", t, code, err)
		}
	}
	ready()

	// Keepalive: a dead master is noticed by the failed write or the missing answer.
	pong := make(chan struct{}, 1)
	go func() {
		t := time.NewTicker(s.opts.Keepalive)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			c.wmu.Lock()
			c.packet++
			id := c.packet
			c.wmu.Unlock()
			if c.write(pdu(pduPing, 0, c.session, 0, id, nil)) != nil {
				_ = nc.Close()
				return
			}
			select {
			case <-pong:
			case <-time.After(10 * time.Second):
				s.log.Warn("snmpd did not answer a ping; reconnecting")
				_ = nc.Close()
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		h, p, err := c.read()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				return io.EOF
			}
			return err
		}
		if h.Type == pduResponse { // to our ping
			select {
			case pong <- struct{}{}:
			default:
			}
			continue
		}
		if h.Type == pduClose {
			return errors.New("closed by snmpd")
		}
		resp, send := s.handle(ctx, h, p)
		if send {
			if err := c.write(resp); err != nil {
				return err
			}
		}
	}
}

// handle answers one request PDU from the master.
func (s *Subagent) handle(ctx context.Context, h header, p []byte) ([]byte, bool) {
	reply := func(code, index uint16, vbs []VarBind) []byte {
		var e encoder
		e.u32(0) // sysUpTime: the master fills in its own
		e.u16(code)
		e.u16(index)
		for _, v := range vbs {
			e.varbind(v)
		}
		return pdu(pduResponse, 0, h.Session, h.Transaction, h.Packet, e.b)
	}
	d := decoder{b: p, bo: byteOrder(h.Flags)}
	switch h.Type {
	case pduGet, pduGetNext, pduGetBulk:
		d.skipContext(h.Flags)
		nonRep, maxRep := 0, 0
		if h.Type == pduGetBulk {
			nonRep, maxRep = int(d.u16()), int(d.u16())
		}
		ranges := d.ranges()
		if d.err != nil {
			return reply(errParseError, 0, nil), true
		}
		cctx, cancel := context.WithTimeout(ctx, s.opts.Timeout-time.Second)
		t, err := s.snapshot(cctx)
		cancel()
		if err != nil {
			s.log.Warn("snmp: reading the interfaces failed", "err", err)
			return reply(errGenErr, 1, nil), true
		}
		var out []VarBind
		switch h.Type {
		case pduGet:
			for _, r := range ranges {
				out = append(out, t.Get(r.Start))
			}
		case pduGetNext:
			for _, r := range ranges {
				out = append(out, t.Next(r))
			}
		default:
			out = t.Bulk(nonRep, maxRep, ranges)
		}
		return reply(errNoError, 0, out), true
	case pduTestSet:
		return reply(errNotWritable, 1, nil), true
	case pduCommit, pduUndo:
		return reply(errNoError, 0, nil), true
	case pduCleanup:
		return nil, false
	case pduPing:
		return reply(errNoError, 0, nil), true
	default:
		return reply(errProcessing, 0, nil), true
	}
}
