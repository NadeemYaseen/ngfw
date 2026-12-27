package rules

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"net"
	"time"
)

// Suricata's unix command socket (unix-command in suricata.yaml): newline-terminated JSON, a
// version handshake, then commands. The running Suricata validates a ruleset by loading it, so
// the agent never starts a second Suricata next to it (lab run 2026-11-26: a suricata -T with
// ET Open beside the running engine exhausted a 3 GB appliance, ADR-0037 addendum).

type scConn struct {
	c  net.Conn
	rd *bufio.Reader
}

func dialSC(ctx context.Context, path string) (*scConn, error) {
	c, err := ctlsock.Dial(ctx, path)
	if err != nil {
		return nil, err
	}
	s := &scConn{c: c, rd: bufio.NewReaderSize(c, 1<<20)}
	if _, err := s.call(ctx, map[string]any{"version": "0.2"}); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("handshake: %w", err)
	}
	return s, nil
}

func (s *scConn) Close() error { return s.c.Close() }

type scReply struct {
	Return  string          `json:"return"`
	Message json.RawMessage `json:"message"`
}

func (s *scConn) call(ctx context.Context, msg map[string]any) (*scReply, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = s.c.SetDeadline(dl)
	} else {
		_ = s.c.SetDeadline(time.Now().Add(5 * time.Minute))
	}
	b, _ := json.Marshal(msg)
	if _, err := s.c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := s.rd.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var r scReply
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("reply: %w", err)
	}
	if r.Return != "OK" {
		return &r, fmt.Errorf("suricata: %s", string(r.Message))
	}
	return &r, nil
}

func (s *scConn) command(ctx context.Context, cmd string) (*scReply, error) {
	return s.call(ctx, map[string]any{"command": cmd})
}

// failedRule is one entry of ruleset-failed-rules.
type failedRule struct {
	Rule     string `json:"rule"`
	Filename string `json:"filename"`
	Line     int    `json:"line"`
}
