package hasync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Session sync (AGT-11, ADR-0141): the active node sends its running connections to the
// standby over the sync link, sealed like the configuration sync. The standby's gfw v2 keeps
// them unowned until a failover brings their traffic, and judges them then.

const (
	dirSessions    = "sessions"
	dirSessionsAck = "sessions-ack"
	// sessionBatch bounds the connections in one message.
	sessionBatch = 20000
)

// Session is a connection as its opener sent it, with the opener's zone by name (zone
// indexes are local to each node).
type Session struct {
	Zone  string     `json:"z"`
	Proto uint8      `json:"p"`
	Src   netip.Addr `json:"s"`
	Dst   netip.Addr `json:"d"`
	SPort uint16     `json:"sp"`
	DPort uint16     `json:"dp"`
}

// ImportResult counts what the standby did with a batch.
type ImportResult struct {
	Imported  int `json:"imported"`
	Refreshed int `json:"refreshed"`
	Refused   int `json:"refused"`
}

// SessionTable is gfw v2's session table: Export lists the running connections it allowed
// (established TCP and UDP), Import creates them on the standby.
type SessionTable interface {
	Export(ctx context.Context) ([]Session, error)
	Import(ctx context.Context, s []Session) (ImportResult, error)
}

type sessionPush struct {
	From     string    `json:"from"`
	Full     bool      `json:"full"`
	Sessions []Session `json:"sessions"`
}

type sessionAck struct {
	ImportResult
	Error string `json:"error,omitempty"`
}

// SessionStatus is the session sync's state.
type SessionStatus struct {
	// Active node: connections known, and sent at the last step; when the last full send was.
	Known    int        `json:"known"`
	Sent     int        `json:"sent"`
	LastFull *time.Time `json:"last_full,omitempty"`
	// Standby: totals imported since the agent started.
	Received     int        `json:"received"`
	Imported     int        `json:"imported"`
	Refreshed    int        `json:"refreshed"`
	Refused      int        `json:"refused"`
	LastReceived *time.Time `json:"last_received,omitempty"`
	Error        string     `json:"error,omitempty"`
}

// SessionStatus is the node's session sync state.
func (n *Node) SessionStatus() SessionStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ss
}

func (n *Node) runSessions(ctx context.Context) {
	t := time.NewTicker(n.o.SessionInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.StepSessions(ctx)
		}
	}
}

// StepSessions sends, on the active node, the connections not sent before, and every
// SessionFull all of them (the standby moves their end; those it no longer gets end there).
func (n *Node) StepSessions(ctx context.Context) {
	cfg, _ := n.o.Running()
	if cfg == nil || cfg.HA.Mode != "active-passive" || n.o.HAState() != "active" {
		n.mu.Lock()
		n.sent, n.fullAt = nil, time.Time{}
		n.mu.Unlock()
		return
	}
	n.mu.Lock()
	s := n.seal
	n.mu.Unlock()
	if s == nil {
		return
	}
	all, err := n.o.Sessions.Export(ctx)
	if err != nil {
		n.sessionFail(err)
		return
	}
	now := n.o.Now()
	n.mu.Lock()
	full := n.sent == nil || now.Sub(n.fullAt) >= n.o.SessionFull
	known := make(map[Session]bool, len(all))
	var send []Session
	for _, x := range all {
		known[x] = true
		if full || !n.sent[x] {
			send = append(send, x)
		}
	}
	n.mu.Unlock()
	for start := 0; start < len(send) || (full && start == 0); start += sessionBatch {
		end := min(start+sessionBatch, len(send))
		if err := n.sendSessions(ctx, cfg, s, sessionPush{From: n.o.DeviceID, Full: full, Sessions: send[start:end]}); err != nil {
			n.sessionFail(err)
			return
		}
		if end == len(send) {
			break
		}
	}
	n.mu.Lock()
	n.sent = known
	if full {
		n.fullAt = now
		n.ss.LastFull = &now
	}
	n.ss.Known, n.ss.Sent, n.ss.Error = len(all), len(send), ""
	n.mu.Unlock()
}

func (n *Node) sessionFail(err error) {
	n.mu.Lock()
	n.ss.Error = err.Error()
	n.mu.Unlock()
}

func (n *Node) sendSessions(ctx context.Context, cfg *appconfig.Config, s *sealer, p sessionPush) error {
	body, err := s.seal(dirSessions, p)
	if err != nil {
		return err
	}
	peer, err := netip.ParseAddr(cfg.HA.PeerAddr)
	if err != nil {
		return err
	}
	url := "http://" + netip.AddrPortFrom(peer, appconfig.HASyncPort).String() + "/v1/sessions"
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{DialContext: n.o.Dial, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("session sync to %s: %w", cfg.HA.PeerAddr, err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("session sync to %s: %s: %s", cfg.HA.PeerAddr, resp.Status, bytes.TrimSpace(rb))
	}
	var a sessionAck
	if err := s.open(dirSessionsAck, rb, &a); err != nil {
		return fmt.Errorf("session sync to %s: %w", cfg.HA.PeerAddr, err)
	}
	if a.Error != "" {
		return fmt.Errorf("session sync to %s: %s", cfg.HA.PeerAddr, a.Error)
	}
	return nil
}

// importSessions is the standby's side of POST /v1/sessions.
func (n *Node) importSessions(ctx context.Context, p sessionPush) sessionAck {
	if n.o.Sessions == nil {
		return sessionAck{Error: "this node has no session table"}
	}
	if st := n.o.HAState(); st == "active" {
		// Both active (a split): neither takes the other's connections.
		return sessionAck{Error: "this node is active"}
	}
	r, err := n.o.Sessions.Import(ctx, p.Sessions)
	now := n.o.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ss.Received += len(p.Sessions)
	n.ss.Imported += r.Imported
	n.ss.Refreshed += r.Refreshed
	n.ss.Refused += r.Refused
	n.ss.LastReceived = &now
	if err != nil {
		n.ss.Error = err.Error()
		return sessionAck{ImportResult: r, Error: err.Error()}
	}
	n.ss.Error = ""
	return sessionAck{ImportResult: r}
}

func (n *Node) sessionsHandler(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
		return
	}
	n.mu.Lock()
	s := n.seal
	n.mu.Unlock()
	if s == nil {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	var p sessionPush
	if err := s.open(dirSessions, b, &p); err != nil {
		n.o.Logger.Warn("rejected an HA session sync message", "from", r.RemoteAddr, "err", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	out, err := s.seal(dirSessionsAck, n.importSessions(r.Context(), p))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}
