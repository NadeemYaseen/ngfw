// Package openvpn is the agent's side of the OpenVPN server (DP-20, ADR-0113): its keys and
// client profile, and the management-interface client that decides every login, reads the
// connected clients and disconnects users who are no longer admitted.
package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event is a client notification from the management interface (">CLIENT:...").
type Event struct {
	// Kind is CONNECT, REAUTH, ESTABLISHED or DISCONNECT.
	Kind string
	CID  uint64
	// KID is the key id of CONNECT and REAUTH, which the answer names.
	KID uint64
	Env map[string]string
}

// Protocol limits: OpenVPN's lines are short; anything longer is a broken peer.
const (
	maxLine     = 16 << 10
	maxEnv      = 512
	maxStatus   = 100000 // lines of one status answer
	commandWait = 10 * time.Second
)

// ErrClosed is a closed management connection.
var ErrClosed = errors.New("openvpn management: connection closed")

// Mgmt is one management connection. Notifications arrive on Events; commands are serialised.
type Mgmt struct {
	conn    net.Conn
	events  chan Event
	answers chan string
	done    chan struct{}
	err     error
	cmd     sync.Mutex
}

// Dial connects to the management socket.
func Dial(ctx context.Context, path string) (*Mgmt, error) {
	c, err := ctlsock.Dial(ctx, path)
	if err != nil {
		return nil, err
	}
	return newMgmt(c), nil
}

func newMgmt(c net.Conn) *Mgmt {
	m := &Mgmt{conn: c, events: make(chan Event, 64), answers: make(chan string, 256), done: make(chan struct{})}
	go m.read()
	return m
}

// Events delivers client notifications until the connection closes.
func (m *Mgmt) Events() <-chan Event { return m.events }

// Done is closed with the connection; Err then says why.
func (m *Mgmt) Done() <-chan struct{} { return m.done }

// Err is why the connection closed.
func (m *Mgmt) Err() error {
	select {
	case <-m.done:
		return m.err
	default:
		return nil
	}
}

// Close closes the connection.
func (m *Mgmt) Close() error { return m.conn.Close() }

func (m *Mgmt) read() {
	defer close(m.events)
	sc := bufio.NewScanner(m.conn)
	sc.Buffer(make([]byte, 4096), maxLine)
	p := &parser{}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		ev, answer, err := p.line(line)
		if err != nil {
			m.err = err
			break
		}
		if ev != nil {
			select {
			case m.events <- *ev:
			case <-time.After(commandWait):
				m.err = errors.New("openvpn management: events not consumed")
				_ = m.conn.Close()
				close(m.done)
				return
			}
		}
		if answer {
			select {
			case m.answers <- line:
			case <-time.After(commandWait): // a consumer that stopped: the connection is closing
			}
		}
	}
	if m.err == nil {
		m.err = sc.Err()
	}
	if m.err == nil {
		m.err = ErrClosed
	}
	_ = m.conn.Close()
	close(m.done)
}

// parser assembles notifications: a >CLIENT: header line is followed by its >CLIENT:ENV lines,
// ended by >CLIENT:ENV,END. Lines not starting with '>' answer the current command.
type parser struct {
	cur *Event
}

func (p *parser) line(line string) (*Event, bool, error) {
	if !strings.HasPrefix(line, ">") {
		if p.cur != nil {
			return nil, false, fmt.Errorf("openvpn management: answer inside a notification")
		}
		return nil, true, nil
	}
	rest, ok := strings.CutPrefix(line, ">CLIENT:")
	if !ok {
		return nil, false, nil // >INFO, >LOG, >STATE, >HOLD, >NOTIFY...: not ours
	}
	if env, ok := strings.CutPrefix(rest, "ENV,"); ok {
		if p.cur == nil {
			return nil, false, fmt.Errorf("openvpn management: ENV outside a notification")
		}
		if env == "END" {
			ev := p.cur
			p.cur = nil
			return ev, false, nil
		}
		if len(p.cur.Env) >= maxEnv {
			return nil, false, fmt.Errorf("openvpn management: too many ENV lines")
		}
		k, v, _ := strings.Cut(env, "=")
		p.cur.Env[k] = v
		return nil, false, nil
	}
	if p.cur != nil {
		return nil, false, fmt.Errorf("openvpn management: notification inside a notification")
	}
	f := strings.Split(rest, ",")
	ev := &Event{Kind: f[0], Env: map[string]string{}}
	switch ev.Kind {
	case "CONNECT", "REAUTH":
		if len(f) != 3 {
			return nil, false, fmt.Errorf("openvpn management: bad %s", ev.Kind)
		}
		var err1, err2 error
		ev.CID, err1 = strconv.ParseUint(f[1], 10, 64)
		ev.KID, err2 = strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, false, fmt.Errorf("openvpn management: bad %s ids", ev.Kind)
		}
	case "ESTABLISHED", "DISCONNECT":
		if len(f) != 2 {
			return nil, false, fmt.Errorf("openvpn management: bad %s", ev.Kind)
		}
		var err error
		if ev.CID, err = strconv.ParseUint(f[1], 10, 64); err != nil {
			return nil, false, fmt.Errorf("openvpn management: bad %s id", ev.Kind)
		}
	case "ADDRESS":
		return nil, false, nil // single line: the address is read from the status
	default:
		// CR_RESPONSE and future kinds: their ENV lines are read and dropped.
		ev.Kind = ""
	}
	p.cur = ev
	if ev.Kind == "" {
		ev.Env = map[string]string{}
	}
	return nil, false, nil
}

// command sends one command and returns its answer: one line, or with multi every line up to
// END.
func (m *Mgmt) command(ctx context.Context, cmd string, multi bool) ([]string, error) {
	if strings.ContainsAny(cmd, "\r\n") {
		return nil, errors.New("openvpn management: newline in a command")
	}
	m.cmd.Lock()
	defer m.cmd.Unlock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(commandWait))
	if _, err := io.WriteString(m.conn, cmd+"\n"); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, commandWait)
	defer cancel()
	var out []string
	for {
		select {
		case l := <-m.answers:
			if !multi {
				if msg, ok := strings.CutPrefix(l, "ERROR: "); ok {
					return nil, fmt.Errorf("openvpn: %s: %s", strings.Fields(cmd)[0], msg)
				}
				return []string{l}, nil
			}
			if l == "END" {
				return out, nil
			}
			if msg, ok := strings.CutPrefix(l, "ERROR: "); ok && len(out) == 0 {
				return nil, fmt.Errorf("openvpn: %s: %s", strings.Fields(cmd)[0], msg)
			}
			if len(out) >= maxStatus {
				return nil, errors.New("openvpn management: status too long")
			}
			out = append(out, l)
		case <-m.done:
			return nil, m.Err()
		case <-ctx.Done():
			// Its answer may still come and would be taken for the next command's: start over.
			_ = m.conn.Close()
			return nil, ctx.Err()
		}
	}
}

// AuthOK admits a client (no extra configuration pushed).
func (m *Mgmt) AuthOK(ctx context.Context, cid, kid uint64) error {
	_, err := m.command(ctx, fmt.Sprintf("client-auth-nt %d %d", cid, kid), false)
	return err
}

// Deny refuses a client; reason is logged by OpenVPN, the client is told only that
// authentication failed.
func (m *Mgmt) Deny(ctx context.Context, cid, kid uint64, reason string) error {
	_, err := m.command(ctx, fmt.Sprintf("client-deny %d %d %s", cid, kid, quote(reason)), false)
	return err
}

// Kill disconnects a client.
func (m *Mgmt) Kill(ctx context.Context, cid uint64) error {
	_, err := m.command(ctx, fmt.Sprintf("client-kill %d", cid), false)
	return err
}

// Status reads the connected clients ("status 3": tab separated).
func (m *Mgmt) Status(ctx context.Context) ([]Client, error) {
	lines, err := m.command(ctx, "status 3", true)
	if err != nil {
		return nil, err
	}
	return parseStatus(lines), nil
}

// quote makes a reason one quoted argument of OpenVPN's command language.
func quote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return `"` + s + `"`
}
